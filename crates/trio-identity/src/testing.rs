//! Test support, with the `testing` feature: an in-process OpenID Connect provider that
//! behaves as a real one does, so tests sign people in through the real flow.
//!
//! The provider serves discovery, signing keys, a token endpoint, and a logout page
//! under `/realms/test`. Its token endpoint checks the client's secret, the redirect,
//! the grant type, and the PKCE verifier before it issues an ID token. Tokens are signed
//! with one 2048-bit RSA key per test binary, generated on first use.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::Url;
use rsa::{RsaPrivateKey, pkcs8::EncodePrivateKey, traits::PublicKeyParts};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use trio_core::testing::{Call, Reply};

use crate::OidcConfig;

/// The address tests open Trio at.
pub const PUBLIC_URL: &str = "http://trio.test";
/// Trio's client ID at the test provider.
pub const CLIENT_ID: &str = "trio";
/// Trio's client secret at the test provider.
pub const CLIENT_SECRET: &str = "test-secret";
/// The administrators group at the test provider.
pub const ADMIN_GROUP: &str = "trio-administrators";
/// The ID of the provider's signing key.
pub const KEY_ID: &str = "test-key";

/// One RSA key for every test in this binary, made on first use: the encoding key and
/// the base64url modulus.
fn signing_key() -> &'static (EncodingKey, String) {
    static KEY: OnceLock<(EncodingKey, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).expect("an RSA key");
        let pem = key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("a PEM key");
        let modulus = URL_SAFE_NO_PAD.encode(key.n().to_bytes_be());
        (
            EncodingKey::from_rsa_pem(pem.as_bytes()).expect("a usable key"),
            modulus,
        )
    })
}

/// A person as the provider knows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The provider's stable subject.
    pub subject: String,
    /// The `preferred_username` claim.
    pub username: String,
    /// The `name` claim.
    pub name: String,
    /// The groups, issued as `/group` paths.
    pub groups: Vec<String>,
}

/// An account named "Test Person" with this subject, username, and groups.
pub fn account(subject: &str, username: &str, groups: &[&str]) -> Account {
    Account {
        subject: subject.to_owned(),
        username: username.to_owned(),
        name: "Test Person".to_owned(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}

/// What the provider issues for one code.
struct Issued {
    account: Account,
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

#[derive(Default)]
struct ProviderState {
    issuer: String,
    codes: HashMap<String, Issued>,
    /// Changes to the next ID token, to issue a bad one.
    tamper: Option<Value>,
}

type Shared = Arc<Mutex<ProviderState>>;

/// The in-process provider.
pub struct FakeProvider {
    state: Shared,
    key_reads: Arc<AtomicUsize>,
    next_code: AtomicUsize,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

/// Signs `claims` after applying `changes`: a claim set to `null` is removed, `kid`
/// changes the header's key ID, and `alg` set to `HS256` or `none` signs with a shared
/// secret or not at all.
fn sign(mut claims: Value, changes: Option<Value>) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KEY_ID.into());
    let mut algorithm = "RS256".to_owned();
    if let Some(Value::Object(changes)) = changes {
        for (key, value) in changes {
            match key.as_str() {
                "kid" => header.kid = value.as_str().map(str::to_owned),
                "alg" => algorithm = value.as_str().unwrap_or("none").to_owned(),
                _ if value.is_null() => {
                    if let Some(object) = claims.as_object_mut() {
                        object.remove(&key);
                    }
                }
                _ => claims[key] = value,
            }
        }
    }
    match algorithm.as_str() {
        "HS256" => {
            header.alg = Algorithm::HS256;
            encode(&header, &claims, &EncodingKey::from_secret(b"guessable")).expect("a token")
        }
        "none" => {
            let mut fields = Map::new();
            fields.insert("alg".into(), json!("none"));
            fields.insert("typ".into(), json!("JWT"));
            if let Some(kid) = header.kid {
                fields.insert("kid".into(), json!(kid));
            }
            format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(Value::Object(fields).to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            )
        }
        _ => encode(&header, &claims, &signing_key().0).expect("a token"),
    }
}

async fn discovery(State(state): State<Shared>) -> Json<Value> {
    let issuer = state.lock().expect("provider state").issuer.clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/auth"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/certs"),
        "end_session_endpoint": format!("{issuer}/logout"),
    }))
}

async fn token(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let refuse = |reason: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": reason})));
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(expected.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        );
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return refuse("unsupported_grant_type");
    }
    let mut state = state.lock().expect("provider state");
    let Some(issued) = form.get("code").and_then(|code| state.codes.remove(code)) else {
        return refuse("invalid_grant");
    };
    if form.get("redirect_uri") != Some(&issued.redirect_uri) {
        return refuse("invalid_grant");
    }
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != issued.challenge {
        return refuse("invalid_grant");
    }
    let now = now();
    let claims = json!({
        "iss": state.issuer, "aud": CLIENT_ID, "azp": CLIENT_ID,
        "sub": issued.account.subject, "iat": now, "exp": now + 300,
        "nonce": issued.nonce,
        "preferred_username": issued.account.username, "name": issued.account.name,
        "email": format!("{}@example.test", issued.account.username),
        "groups": issued.account.groups.iter().map(|group| format!("/{group}")).collect::<Vec<_>>(),
    });
    let id_token = sign(claims, state.tamper.take());
    (
        StatusCode::OK,
        Json(json!({"access_token": "unused", "token_type": "Bearer", "id_token": id_token})),
    )
}

impl FakeProvider {
    /// Starts the provider on a free loopback port.
    pub async fn start() -> FakeProvider {
        let state: Shared = Arc::default();
        let key_reads = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a free port");
        let issuer = format!(
            "http://{}/realms/test",
            listener.local_addr().expect("a bound address")
        );
        state.lock().expect("provider state").issuer = issuer;
        let reads = key_reads.clone();
        let app = Router::new()
            .route(
                "/realms/test/.well-known/openid-configuration",
                get(discovery),
            )
            .route(
                "/realms/test/certs",
                get(move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    async {
                        Json(json!({"keys": [{
                            "kty": "RSA", "kid": KEY_ID, "alg": "RS256", "use": "sig",
                            "n": signing_key().1, "e": "AQAB",
                        }]}))
                    }
                }),
            )
            .route("/realms/test/token", post(token))
            .route(
                "/realms/test/logout",
                get(|| async { Json(json!({"status": "signed_out"})) }),
            )
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("the test provider serves")
        });
        Self {
            state,
            key_reads,
            next_code: AtomicUsize::new(0),
        }
    }

    /// The provider's issuer.
    pub fn issuer(&self) -> String {
        self.state.lock().expect("provider state").issuer.clone()
    }

    /// Trio's configuration for this provider: client `trio`, secret `test-secret`,
    /// administrators group `trio-administrators`.
    pub fn config(&self, public_url: &str) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            public_url: public_url.into(),
            admin_group: ADMIN_GROUP.into(),
        }
    }

    /// How often Trio has read the signing keys.
    pub fn key_reads(&self) -> usize {
        self.key_reads.load(Ordering::SeqCst)
    }

    /// Changes the next ID token, as [`FakeProvider::access_token`] describes.
    pub fn tamper_next_id_token(&self, changes: Value) {
        self.state.lock().expect("provider state").tamper = Some(changes);
    }

    /// An access token as a program gets it with its client credentials: audience Trio's
    /// client and `account`, issued to `client_id`, valid for 300 seconds. In
    /// `changes`, a claim set to `null` is removed, `kid` changes the key ID, and `alg`
    /// set to `HS256` or `none` signs it with a shared secret or not at all.
    pub fn access_token(&self, client_id: &str, changes: Value) -> String {
        let now = now();
        let claims = json!({
            "iss": self.issuer(), "aud": [CLIENT_ID, "account"], "azp": client_id,
            "sub": format!("service-account-{client_id}"), "iat": now, "exp": now + 300,
        });
        sign(claims, Some(changes))
    }

    /// Starts signing in through `app` and plays the provider's part for `account`:
    /// returns the callback path and the `Cookie` header value of the attempt cookie
    /// the browser would send with it.
    pub async fn authorize(&self, app: &Router, account: &Account) -> (String, String) {
        self.authorize_at(app, "/auth/sign-in", account).await
    }

    /// As [`FakeProvider::authorize`], starting at `sign_in_path`, such as
    /// `/auth/sign-in?return_to=/somewhere`.
    pub async fn authorize_at(
        &self,
        app: &Router,
        sign_in_path: &str,
        account: &Account,
    ) -> (String, String) {
        let started = Call::get(sign_in_path).send(app).await;
        assert_eq!(started.status, StatusCode::SEE_OTHER, "{}", started.body);
        let url = Url::parse(&started.location()).expect("a provider URL");
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["scope"], "openid profile email");
        let state = query["state"].clone();
        let attempt = started.cookie("trio_sign_in").expect("an attempt cookie");
        assert_eq!(attempt, state);
        let code = format!(
            "code-{}-{}",
            account.subject,
            self.next_code.fetch_add(1, Ordering::SeqCst)
        );
        self.state.lock().expect("provider state").codes.insert(
            code.clone(),
            Issued {
                account: account.clone(),
                nonce: query["nonce"].clone(),
                challenge: query["code_challenge"].clone(),
                redirect_uri: query["redirect_uri"].clone(),
            },
        );
        (
            format!("/auth/callback?code={code}&state={state}"),
            format!("trio_sign_in={attempt}"),
        )
    }

    /// Signs `account` in through `app`. Returns the `Cookie` header value of the
    /// session, `trio_session=...`, or the callback's reply when no session opened.
    pub async fn sign_in(&self, app: &Router, account: &Account) -> Result<String, Reply> {
        let (callback, attempt) = self.authorize(app, account).await;
        let finished = Call::get(callback)
            .header("cookie", &attempt)
            .send(app)
            .await;
        match finished.cookie(trio_core::SESSION_COOKIE) {
            Some(token) if !token.is_empty() && finished.status == StatusCode::SEE_OTHER => {
                Ok(format!("{}={token}", trio_core::SESSION_COOKIE))
            }
            _ => Err(finished),
        }
    }
}
