//! The OpenID Connect client that signs people in and checks service accounts' tokens.
//!
//! Trio is a confidential client using the authorization code flow with PKCE (S256).
//! It reads the provider's endpoints from its discovery document, exchanges the code
//! over the back channel, and accepts an ID token only when its signature verifies
//! against the provider's published keys and its issuer, audience, lifetime, and nonce
//! match. Tokens never reach the browser.

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::SessionPolicy;

/// The variable naming the provider's issuer, such as
/// `https://sso.example.com/realms/acme`, after the profile's prefix and `_`. Required:
/// Trio does not start without it.
pub const ISSUER_VARIABLE: &str = "OIDC_ISSUER";
/// The variable naming the application's client ID at the provider, after the
/// profile's prefix and `_`. Required.
pub const CLIENT_ID_VARIABLE: &str = "OIDC_CLIENT_ID";
/// The variable holding the application's client secret at the provider, after the
/// profile's prefix and `_`. Required.
pub const CLIENT_SECRET_VARIABLE: &str = "OIDC_CLIENT_SECRET";
/// The variable naming the address people open the application at, such as
/// `https://app.example.com`, after the profile's prefix and `_`. Sign-in returns
/// there. Required.
pub const PUBLIC_URL_VARIABLE: &str = "PUBLIC_URL";
/// The variable naming the provider group whose members are administrators, after the
/// profile's prefix and `_`. Required.
pub const ADMIN_GROUP_VARIABLE: &str = "ADMIN_GROUP";

/// The full name of a variable: the profile's prefix, `_`, and the variable.
pub fn variable_name(prefix: &str, variable: &str) -> String {
    format!("{prefix}_{variable}")
}

/// The longest subject OpenID Connect allows.
pub(crate) const MAX_SUBJECT_CHARS: usize = 255;
/// The longest name Trio keeps from an ID token, as the `name` columns allow.
pub(crate) const MAX_NAME_CHARS: usize = 200;
/// The longest email address there can be.
const MAX_EMAIL_CHARS: usize = 254;

/// How Trio reaches the OpenID Connect provider. Its `Debug` output hides the client
/// secret.
#[derive(Clone)]
pub struct OidcConfig {
    /// The provider's issuer, without a trailing slash.
    pub issuer: String,
    /// Trio's client ID at the provider.
    pub client_id: String,
    /// Trio's client secret at the provider.
    pub client_secret: String,
    /// The address people open Trio at, without a trailing slash.
    pub public_url: String,
    /// The provider group whose members are administrators.
    pub admin_group: String,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<hidden>")
            .field("public_url", &self.public_url)
            .field("admin_group", &self.admin_group)
            .finish()
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl OidcConfig {
    /// Reads the configuration from the environment variables that start with
    /// `prefix` and `_`. Without an issuer Trio refuses to start: it serves nobody who
    /// has not signed in, in development too.
    pub fn from_env(prefix: &str) -> io::Result<OidcConfig> {
        Self::from_variables(prefix, |name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(error) => Err(invalid(format!("{name} is not valid: {error}"))),
        })
    }

    /// Reads the configuration through `read`, which returns a variable's value, by
    /// its full name, or `None` when it is not set.
    pub fn from_variables(
        prefix: &str,
        read: impl Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<OidcConfig> {
        let name = |variable: &str| variable_name(prefix, variable);
        let read = |variable: &str| {
            let name = name(variable);
            match read(&name)? {
                Some(value) if value.trim().is_empty() => {
                    Err(invalid(format!("{name} cannot be empty")))
                }
                other => Ok(other.map(|value| value.trim().to_owned())),
            }
        };
        let required = |variable: &str, what: &str| {
            read(variable)?.ok_or_else(|| invalid(format!("set {} to {what}", name(variable))))
        };
        let issuer = match read(ISSUER_VARIABLE) {
            Ok(Some(issuer)) => issuer,
            Ok(None) | Err(_) => {
                return Err(invalid(format!(
                    "set {} to the OpenID Connect issuer people sign in through; Trio \
                     serves nobody who has not signed in, in development too",
                    name(ISSUER_VARIABLE)
                )));
            }
        };
        let client_id = required(
            CLIENT_ID_VARIABLE,
            "the application's client ID at the provider",
        )?;
        let client_secret = required(
            CLIENT_SECRET_VARIABLE,
            "the application's client secret at the provider",
        )?;
        let admin_group = required(
            ADMIN_GROUP_VARIABLE,
            "the provider group whose members are administrators",
        )?;
        let public_url = required(
            PUBLIC_URL_VARIABLE,
            "the address people open the application at, such as https://app.example.com",
        )?;
        let config = Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            client_id,
            client_secret,
            public_url: public_url.trim().trim_end_matches('/').to_owned(),
            admin_group,
        };
        if !valid_client_id(&config.client_id) {
            return Err(invalid(format!(
                "{} must be 1 to 255 printable ASCII characters",
                name(CLIENT_ID_VARIABLE)
            )));
        }
        for (variable, url) in [
            (ISSUER_VARIABLE, &config.issuer),
            (PUBLIC_URL_VARIABLE, &config.public_url),
        ] {
            let parsed = Url::parse(url)
                .map_err(|error| invalid(format!("{} is not a URL: {error}", name(variable))))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(invalid(format!(
                    "{} must be an http or https URL",
                    name(variable)
                )));
            }
        }
        Ok(config)
    }

    /// Where the provider sends the browser back after sign-in.
    pub fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.public_url)
    }

    /// Whether people reach Trio over HTTPS, so cookies are marked `Secure`.
    pub fn secure(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    /// The origin browsers send with requests from Trio's own pages.
    pub fn origin(&self) -> String {
        Url::parse(&self.public_url).map_or_else(
            |_| self.public_url.clone(),
            |url| url.origin().ascii_serialization(),
        )
    }
}

/// Why talking to the provider failed. The details go to the log, never to the caller.
#[derive(Debug)]
pub(crate) enum OidcError {
    /// The provider could not be reached or answered nonsense.
    Unavailable(String),
    /// The provider refused, or its answer did not verify.
    Refused(String),
}

impl OidcError {
    pub(crate) fn detail(&self) -> &str {
        match self {
            Self::Unavailable(detail) | Self::Refused(detail) => detail,
        }
    }
}

impl From<reqwest::Error> for OidcError {
    fn from(error: reqwest::Error) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<jsonwebtoken::errors::Error> for OidcError {
    fn from(error: jsonwebtoken::errors::Error) -> Self {
        Self::Refused(error.to_string())
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
}

/// What Trio reads from a verified access token.
#[derive(Deserialize)]
struct AccessClaims {
    /// The client the token was issued to.
    azp: Option<String>,
}

/// Whether `client` can name a client: 1 to 255 printable ASCII characters.
pub(crate) fn valid_client_id(client: &str) -> bool {
    !client.is_empty()
        && client.len() <= MAX_SUBJECT_CHARS
        && client.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `text` is 1 to `max_chars` characters without control characters.
pub(crate) fn plain_text(text: &str, max_chars: usize) -> bool {
    let count = text.chars().count();
    (1..=max_chars).contains(&count) && !text.chars().any(char::is_control)
}

/// What Trio reads from a verified ID token.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Claims {
    pub(crate) sub: String,
    nonce: Option<String>,
    azp: Option<String>,
    pub(crate) preferred_username: Option<String>,
    name: Option<String>,
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

impl Claims {
    /// The person's name, unless it is not plain text or is too long.
    pub(crate) fn display_name(&self) -> Option<String> {
        self.name
            .clone()
            .filter(|name| plain_text(name, MAX_NAME_CHARS))
    }

    /// The person's email address, unless it is not plain text, too long, or lacks `@`.
    pub(crate) fn email_address(&self) -> Option<String> {
        self.email
            .clone()
            .filter(|email| plain_text(email, MAX_EMAIL_CHARS) && email.contains('@'))
    }

    /// The person's groups without the leading `/` of a group path, sorted and without
    /// duplicates. An empty group name, or one with control characters, is dropped.
    pub(crate) fn groups(&self) -> Vec<String> {
        let mut groups: Vec<String> = self
            .groups
            .iter()
            .map(|group| group.trim_start_matches('/').to_owned())
            .filter(|group| !group.is_empty() && !group.chars().any(char::is_control))
            .collect();
        groups.sort();
        groups.dedup();
        groups
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

/// The error answer of a token endpoint, as OAuth 2.0 defines it.
#[derive(Deserialize)]
struct TokenError {
    error: String,
}

/// Whether `code` is an OAuth 2.0 error code: printable ASCII without `"` or `\`.
fn oauth_error_code(code: &str) -> bool {
    !code.is_empty()
        && code
            .bytes()
            .all(|byte| matches!(byte, 0x20..=0x7E) && byte != b'"' && byte != b'\\')
}

/// The secrets of one sign-in attempt: the state that ties the provider's answer to the
/// browser, the nonce that ties the ID token to the attempt, and the PKCE verifier.
pub(crate) struct Attempt {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: String,
}

impl Attempt {
    pub(crate) fn new() -> Result<Self, OidcError> {
        Ok(Self {
            state: random_token()?,
            nonce: random_token()?,
            verifier: random_token()?,
        })
    }
}

/// 32 random bytes from the operating system, base64url encoded.
pub(crate) fn random_token() -> Result<String, OidcError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| OidcError::Unavailable(format!("no randomness: {error}")))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The SHA-256 digest of `text` in lowercase hexadecimal, as stored for secrets the
/// browser holds.
pub(crate) fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The provider as Trio uses it, with its discovery document and keys cached.
pub(crate) struct Provider {
    pub(crate) config: OidcConfig,
    http: reqwest::Client,
    key_lifetime: Duration,
    key_min_refresh: Duration,
    leeway: Duration,
    metadata: Mutex<Option<Arc<Metadata>>>,
    keys: Mutex<Option<(Arc<JwkSet>, Instant)>>,
}

impl Provider {
    pub(crate) fn new(config: OidcConfig, policy: &SessionPolicy) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(policy.provider_request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("could not build the HTTP client: {error}"))?;
        Ok(Self {
            config,
            http,
            key_lifetime: policy.provider_key_lifetime,
            key_min_refresh: policy.provider_key_min_refresh,
            leeway: policy.token_clock_leeway,
            metadata: Mutex::new(None),
            keys: Mutex::new(None),
        })
    }

    /// The provider's discovery document, read once and kept.
    pub(crate) async fn metadata(&self) -> Result<Arc<Metadata>, OidcError> {
        let mut cached = self.metadata.lock().await;
        if let Some(metadata) = cached.as_ref() {
            return Ok(metadata.clone());
        }
        let url = format!("{}/.well-known/openid-configuration", self.config.issuer);
        let metadata: Metadata = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if metadata.issuer != self.config.issuer {
            return Err(OidcError::Unavailable(format!(
                "the provider names its issuer {}, not {}",
                metadata.issuer, self.config.issuer
            )));
        }
        let metadata = Arc::new(metadata);
        *cached = Some(metadata.clone());
        Ok(metadata)
    }

    /// Where to send the browser to sign in.
    pub(crate) fn authorization_url(
        &self,
        metadata: &Metadata,
        attempt: &Attempt,
    ) -> Result<String, OidcError> {
        let url = Url::parse_with_params(
            &metadata.authorization_endpoint,
            [
                ("response_type", "code"),
                ("client_id", self.config.client_id.as_str()),
                ("redirect_uri", self.config.redirect_uri().as_str()),
                ("scope", "openid profile email"),
                ("state", attempt.state.as_str()),
                ("nonce", attempt.nonce.as_str()),
                ("code_challenge", challenge(&attempt.verifier).as_str()),
                ("code_challenge_method", "S256"),
            ],
        )
        .map_err(|error| {
            OidcError::Unavailable(format!("the authorization endpoint is not a URL: {error}"))
        })?;
        Ok(url.into())
    }

    /// Exchanges an authorization code for a verified ID token and its raw form.
    pub(crate) async fn redeem(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<(Claims, String), OidcError> {
        let metadata = self.metadata().await?;
        let redirect_uri = self.config.redirect_uri();
        let response = self
            .http
            .post(&metadata.token_endpoint)
            .basic_auth(&self.config.client_id, Some(&self.config.client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            // Only the error code OAuth 2.0 defines is kept from the body, not the body
            // itself, which can be anything the provider sends.
            let error = response
                .json::<TokenError>()
                .await
                .ok()
                .map(|body| body.error)
                .filter(|error| oauth_error_code(error));
            let detail = match error {
                Some(error) => format!("the token endpoint returned {status}: {error}"),
                None => format!("the token endpoint returned {status}"),
            };
            // A refused code is the caller's failure; a broken provider is not.
            return Err(if status.is_client_error() {
                OidcError::Refused(detail)
            } else {
                OidcError::Unavailable(detail)
            });
        }
        let tokens: TokenResponse = response.json().await?;
        let claims = self.verify(&metadata, &tokens.id_token, nonce).await?;
        Ok((claims, tokens.id_token))
    }

    async fn verify(
        &self,
        metadata: &Metadata,
        id_token: &str,
        nonce: &str,
    ) -> Result<Claims, OidcError> {
        let claims: Claims = self.decode(metadata, id_token, "ID token").await?;
        // OpenID Connect allows a subject of up to 255 ASCII characters; anything else
        // cannot name an account.
        if !valid_client_id(&claims.sub) {
            return Err(OidcError::Refused(
                "the ID token's subject is not usable".into(),
            ));
        }
        if claims.nonce.as_deref() != Some(nonce) {
            return Err(OidcError::Refused(
                "the ID token's nonce does not match".into(),
            ));
        }
        if claims
            .azp
            .as_deref()
            .is_some_and(|azp| azp != self.config.client_id)
        {
            return Err(OidcError::Refused(
                "the ID token was issued to another client".into(),
            ));
        }
        Ok(claims)
    }

    /// Verifies an access token a program obtained with its client credentials, sent as
    /// `Authorization: Bearer`, and returns the client it was issued to. The token must
    /// be signed by the provider, unexpired, and meant for Trio: its audience names
    /// Trio's own client.
    pub(crate) async fn verify_access_token(&self, token: &str) -> Result<String, OidcError> {
        let metadata = self.metadata().await?;
        let claims: AccessClaims = self.decode(&metadata, token, "access token").await?;
        let client = claims
            .azp
            .filter(|client| valid_client_id(client))
            .ok_or_else(|| OidcError::Refused("the access token names no usable client".into()))?;
        if client == self.config.client_id {
            return Err(OidcError::Refused(
                "the access token was issued to Trio itself".into(),
            ));
        }
        Ok(client)
    }

    /// Checks a token's signature, issuer, audience, and lifetime, and reads its claims.
    async fn decode<T: serde::de::DeserializeOwned>(
        &self,
        metadata: &Metadata,
        token: &str,
        kind: &str,
    ) -> Result<T, OidcError> {
        let header = decode_header(token)?;
        // Only asymmetric signatures: a shared-secret or unsigned token proves nothing.
        if !matches!(
            header.alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
                | Algorithm::ES256
                | Algorithm::ES384
        ) {
            return Err(OidcError::Refused(format!(
                "the {kind} uses the unaccepted algorithm {:?}",
                header.alg
            )));
        }
        let kid = header
            .kid
            .ok_or_else(|| OidcError::Refused(format!("the {kind} names no key")))?;
        let key = self.key(metadata, &kid).await?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        validation.leeway = self.leeway.as_secs();
        Ok(decode::<T>(token, &key, &validation)?.claims)
    }

    /// The provider's key with this ID. Keys are read again when they are
    /// [`SessionPolicy::provider_key_lifetime`] old, or when the ID is unknown, but at
    /// most once every [`SessionPolicy::provider_key_min_refresh`].
    async fn key(&self, metadata: &Metadata, kid: &str) -> Result<DecodingKey, OidcError> {
        let mut cached = self.keys.lock().await;
        if let Some((keys, read_at)) = cached.as_ref() {
            let age = read_at.elapsed();
            if age < self.key_lifetime {
                if let Some(jwk) = keys.find(kid) {
                    return Ok(DecodingKey::from_jwk(jwk)?);
                }
                if age < self.key_min_refresh {
                    return Err(OidcError::Refused(format!("unknown key {kid}")));
                }
            }
        }
        let keys: JwkSet = self
            .http
            .get(&metadata.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let keys = Arc::new(keys);
        *cached = Some((keys.clone(), Instant::now()));
        let jwk = keys
            .find(kid)
            .ok_or_else(|| OidcError::Refused(format!("unknown key {kid}")))?;
        Ok(DecodingKey::from_jwk(jwk)?)
    }

    /// Where to send the browser to end the provider's session too, if the provider
    /// says.
    pub(crate) async fn end_session_url(&self, id_token: &str) -> Option<String> {
        let metadata = self.metadata().await.ok()?;
        let endpoint = metadata.end_session_endpoint.as_ref()?;
        let after = format!("{}/auth/signed-out", self.config.public_url);
        Url::parse_with_params(
            endpoint,
            [
                ("id_token_hint", id_token),
                ("post_logout_redirect_uri", after.as_str()),
                ("client_id", self.config.client_id.as_str()),
            ],
        )
        .ok()
        .map(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn read(variables: &[(&str, &str)]) -> impl Fn(&str) -> io::Result<Option<String>> + use<> {
        let variables: HashMap<String, String> = variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |name| Ok(variables.get(name).cloned())
    }

    const PUBLIC: &str = "http://127.0.0.1:4321";
    const PREFIX: &str = "ACME";

    fn from(variables: &[(&str, &str)]) -> io::Result<OidcConfig> {
        let named: Vec<(String, &str)> = variables
            .iter()
            .map(|(variable, value)| (variable_name(PREFIX, variable), *value))
            .collect();
        let named: Vec<(&str, &str)> = named
            .iter()
            .map(|(name, value)| (name.as_str(), *value))
            .collect();
        OidcConfig::from_variables(PREFIX, read(&named))
    }

    const REQUIRED: [(&str, &str); 5] = [
        (ISSUER_VARIABLE, "https://sso.example.com/realms/acme/"),
        (CLIENT_ID_VARIABLE, "acme"),
        (CLIENT_SECRET_VARIABLE, "secret"),
        (ADMIN_GROUP_VARIABLE, "acme-administrators"),
        (PUBLIC_URL_VARIABLE, PUBLIC),
    ];

    #[test]
    fn debug_output_hides_the_client_secret() {
        let mut variables = REQUIRED.to_vec();
        variables.retain(|(variable, _)| *variable != CLIENT_SECRET_VARIABLE);
        variables.push((CLIENT_SECRET_VARIABLE, "made-up-client-secret"));
        let config = from(&variables).unwrap();
        let printed = format!("{config:?}");
        assert!(!printed.contains("made-up-client-secret"), "{printed}");
        assert!(printed.contains("client_secret: \"<hidden>\""), "{printed}");
        assert!(printed.contains("acme-administrators"), "{printed}");
    }

    #[test]
    fn the_issuer_client_administrators_group_and_public_url_are_required() {
        for variables in [&[][..], &[(ISSUER_VARIABLE, " ")][..]] {
            let error = from(variables).unwrap_err();
            assert!(
                error.to_string().starts_with("set ACME_OIDC_ISSUER to"),
                "{error}"
            );
            assert!(error.to_string().contains("in development too"));
        }
        for missing in [
            CLIENT_ID_VARIABLE,
            CLIENT_SECRET_VARIABLE,
            ADMIN_GROUP_VARIABLE,
            PUBLIC_URL_VARIABLE,
        ] {
            let variables: Vec<(&str, &str)> = REQUIRED
                .iter()
                .copied()
                .filter(|(variable, _)| *variable != missing)
                .collect();
            let error = from(&variables).unwrap_err();
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("set ACME_{missing} to")),
                "{missing}: {error}"
            );
        }
    }

    #[test]
    fn the_public_url_and_trailing_slashes() {
        let config = from(&REQUIRED).unwrap();
        assert_eq!(config.issuer, "https://sso.example.com/realms/acme");
        assert_eq!(config.client_id, "acme");
        assert_eq!(config.admin_group, "acme-administrators");
        assert_eq!(config.public_url, PUBLIC);
        assert_eq!(config.redirect_uri(), format!("{PUBLIC}/auth/callback"));
        assert!(!config.secure());
        assert_eq!(config.origin(), PUBLIC);

        let mut variables: Vec<(&str, &str)> = REQUIRED
            .iter()
            .copied()
            .filter(|(name, _)| *name != PUBLIC_URL_VARIABLE)
            .collect();
        variables.push((PUBLIC_URL_VARIABLE, "https://app.example.com/"));
        let config = from(&variables).unwrap();
        assert!(config.secure());
        assert_eq!(config.origin(), "https://app.example.com");
    }

    #[test]
    fn empty_variables_and_bad_urls_are_refused() {
        for (variable, value, expected) in [
            (CLIENT_ID_VARIABLE, "", "cannot be empty"),
            (ADMIN_GROUP_VARIABLE, "  ", "cannot be empty"),
            (PUBLIC_URL_VARIABLE, "app.example.com", "is not a URL"),
            (
                PUBLIC_URL_VARIABLE,
                "ftp://app.example.com",
                "http or https",
            ),
            (CLIENT_ID_VARIABLE, "two words", "printable ASCII"),
            (ISSUER_VARIABLE, "file:///etc", "http or https"),
        ] {
            let mut variables: Vec<(&str, &str)> = REQUIRED
                .iter()
                .copied()
                .filter(|(name, _)| *name != variable)
                .collect();
            variables.push((variable, value));
            let error = from(&variables).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "{variable}={value}: {error}"
            );
        }
    }

    #[test]
    fn claims_are_cleaned() {
        let claims: Claims = serde_json::from_value(serde_json::json!({
            "sub": "s", "name": "Ada\u{7}", "email": "not-an-address",
            "groups": ["/b", "a", "/a", "bad\ngroup", "/", "x".repeat(300)],
        }))
        .unwrap();
        assert_eq!(
            claims.groups(),
            vec!["a".to_owned(), "b".to_owned(), "x".repeat(300)]
        );
        assert_eq!(claims.display_name(), None);
        assert_eq!(claims.email_address(), None);
        assert_eq!(digest("abc").len(), 64);
        assert_ne!(random_token().unwrap(), random_token().unwrap());
        assert!(oauth_error_code("invalid_grant"));
        assert!(!oauth_error_code(""));
        assert!(!oauth_error_code("bad\ncode"));
        assert!(!oauth_error_code("quote\""));
        assert!(valid_client_id("robot-1"));
        assert!(!valid_client_id("robot 1"));
        assert!(!valid_client_id(""));
    }
}
