//! Sign-in, sessions, and service accounts through the real flow, against an in-process
//! OpenID Connect provider and a fresh PostgreSQL database, composed with App::start.

use std::{collections::HashMap, net::Ipv4Addr};

use axum::{
    Router,
    http::{Method, StatusCode},
    routing::get,
};
use reqwest::Url;
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy};
use trio_core::{
    App, Component, Module, Schema, Status, Store,
    testing::{Call, Reply, TestDatabase},
};
use trio_identity::{
    Identity, OidcConfig, SessionPolicy,
    testing::{Account, FakeProvider, PUBLIC_URL, account},
};

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    api_prefix: Some("/api/v1/greetings"),
};

/// The audit trail's schema, standing in for the audit component.
struct AuditStorage;

impl Component for AuditStorage {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: trio_audit::SCHEMA_NAME.into(),
            sql: trio_audit::SCHEMA_SQL,
        })
    }
}

/// Identity with the made-up test policy, recording in the audit trail of `store`.
fn identity(store: &Store, config: OidcConfig) -> Identity {
    let audit = Audit::new(store.clone(), AuditPolicy::for_tests()).unwrap();
    Identity::new(store.clone(), config, audit, SessionPolicy::for_tests()).unwrap()
}

/// A duration as a PostgreSQL interval literal.
fn interval(duration: std::time::Duration) -> String {
    format!("interval '{} seconds'", duration.as_secs())
}

struct Trio {
    app: Router,
    provider: FakeProvider,
    store: Store,
    _database: TestDatabase,
}

async fn trio() -> Trio {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let identity = identity(&store, provider.config(PUBLIC_URL));
    let app = App::new()
        .module(
            GREETINGS,
            Router::new().route("/", get(|| async { "hello" }).post(|| async { "posted" })),
        )
        .component(identity)
        .component(AuditStorage)
        .start(&store)
        .await
        .unwrap();
    Trio {
        app,
        provider,
        store,
        _database: database,
    }
}

fn ada() -> Account {
    account("sub-ada", "ada", &["trio-administrators", "staff"])
}

fn ben() -> Account {
    account("sub-ben", "ben", &["staff"])
}

impl Trio {
    async fn sign_in(&self, account: &Account) -> String {
        self.provider.sign_in(&self.app, account).await.unwrap()
    }

    async fn get(&self, path: &str, cookie: &str) -> Reply {
        Call::get(path)
            .header("cookie", cookie)
            .send(&self.app)
            .await
    }

    async fn bearer(&self, method: Method, path: &str, token: &str) -> Reply {
        Call::new(method, path)
            .header("authorization", &format!("Bearer {token}"))
            .send(&self.app)
            .await
    }

    async fn execute(&self, statement: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(self.store.pool())
            .await
            .unwrap();
    }

    /// The audit events with this action: actor, target, outcome, detail.
    async fn events(&self, action: &str) -> Vec<(String, Option<String>, String, Value)> {
        sqlx::query_as(
            "SELECT actor_id, target, outcome, detail FROM trio_audit.events
             WHERE action = $1 ORDER BY position",
        )
        .bind(action)
        .fetch_all(self.store.pool())
        .await
        .unwrap()
    }

    /// Signs `account` in with the next ID token changed, and returns the refusal.
    async fn refused(&self, changes: Value) -> Reply {
        self.provider.tamper_next_id_token(changes);
        self.provider.sign_in(&self.app, &ben()).await.unwrap_err()
    }
}

#[tokio::test]
async fn administrators_come_from_the_provider_group() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let member = trio.sign_in(&ben()).await;

    let me = trio.get("/api/v1/trio/identity/me", &admin).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    let expires_at = me.body["session_expires_at"].as_str().unwrap().to_owned();
    assert!(
        expires_at.ends_with('Z') && expires_at.len() == 24,
        "{expires_at}"
    );
    assert_eq!(
        me.body,
        json!({
            "id": "ada", "kind": "person", "name": "Test Person", "role": "administrator",
            "groups": ["staff", "trio-administrators"], "email": "ada@example.test",
            "session_expires_at": expires_at,
        })
    );
    let me = trio.get("/api/v1/trio/identity/me", &member).await;
    assert_eq!(me.body["role"], "member");
    assert_eq!(me.body["groups"], json!(["staff"]));

    // Members use modules and the catalog, but not the administrators' endpoints.
    assert_eq!(trio.get("/api/v1/greetings", &member).await.body, "hello");
    assert_eq!(
        trio.get("/api/v1/modules", &member).await.status,
        StatusCode::OK
    );
    let refused = trio.get("/api/v1/trio/identity/people", &member).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "administrators_only");

    let people = trio.get("/api/v1/trio/identity/people", &admin).await;
    assert_eq!(people.status, StatusCode::OK);
    assert_eq!(people.body.as_array().unwrap().len(), 2);
    assert_eq!(people.body[0]["person_id"], "ada");
    assert_eq!(people.body[0]["open_sessions"], 1);
    assert_eq!(people.body[1]["email"], "ben@example.test");

    // The browser holds the token; the database holds only its digest.
    let digests: Vec<String> =
        sqlx::query_scalar("SELECT token_digest FROM trio_identity.sessions")
            .fetch_all(trio.store.pool())
            .await
            .unwrap();
    assert_eq!(digests.len(), 2);
    for digest in digests {
        assert_eq!(digest.len(), 64);
        assert!(!admin.contains(&digest) && !member.contains(&digest));
    }
    // The session cookie is HttpOnly and lasts eight hours at most.
    let (callback, attempt) = trio.provider.authorize(&trio.app, &ben()).await;
    let finished = Call::get(callback)
        .header("cookie", &attempt)
        .send(&trio.app)
        .await;
    assert_eq!(finished.location(), "/api/v1/trio/identity/me");
    let set = finished.set_cookie("trio_session").unwrap();
    let lifetime = SessionPolicy::for_tests().session_lifetime.as_secs();
    assert!(
        set.ends_with(&format!(
            "; Path=/; HttpOnly; SameSite=Lax; Max-Age={lifetime}"
        )),
        "{set}"
    );
    assert_eq!(finished.cookie("trio_sign_in").as_deref(), Some(""));

    let signed_in = trio.events("identity.sign_in").await;
    assert_eq!(signed_in.len(), 3);
    assert_eq!(signed_in[0].0, "ada");
    assert_eq!(signed_in[0].1.as_deref(), Some("ada"));
    assert_eq!(signed_in[0].2, "changed");
}

#[tokio::test]
async fn usernames_that_cannot_be_person_ids_are_replaced_and_conflicts_refused() {
    let trio = trio().await;
    let odd = account("sub-odd", "odd name", &[]);
    let session = trio.sign_in(&odd).await;
    let me = trio.get("/api/v1/trio/identity/me", &session).await;
    let id = me.body["id"].as_str().unwrap();
    assert!(id.starts_with("person-") && id.len() == 19, "{id}");
    // Signing in again finds the same person by subject.
    let again = trio.sign_in(&odd).await;
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &again).await.body["id"],
        id
    );

    trio.sign_in(&ben()).await;
    let impostor = account("sub-other", "ben", &[]);
    let refused = trio
        .provider
        .sign_in(&trio.app, &impostor)
        .await
        .unwrap_err();
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.code(), "account_conflict");
}

#[tokio::test]
async fn concurrent_first_sign_ins_of_one_person_both_succeed() {
    let trio = trio().await;
    let ben = ben();
    let (one, two) = tokio::join!(
        trio.provider.sign_in(&trio.app, &ben),
        trio.provider.sign_in(&trio.app, &ben)
    );
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_ne!(one, two);
    for session in [one, two] {
        assert_eq!(
            trio.get("/api/v1/trio/identity/me", &session).await.body["id"],
            "ben"
        );
    }
}

#[tokio::test]
async fn bad_id_tokens_are_refused() {
    let trio = trio().await;
    // A good sign-in reads the keys once.
    trio.sign_in(&ada()).await;
    assert_eq!(trio.provider.key_reads(), 1);
    let past = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3600;
    for changes in [
        json!({"nonce": "other"}),
        json!({"nonce": null}),
        json!({"iss": "http://evil.test/realms/test"}),
        json!({"aud": "someone-else"}),
        json!({"azp": "someone-else"}),
        json!({"exp": past, "iat": past - 300}),
        json!({"exp": null}),
        json!({"sub": "with space"}),
        json!({"kid": "unknown-key"}),
        json!({"kid": null}),
        json!({"alg": "none"}),
        json!({"alg": "HS256"}),
    ] {
        let refused = trio.refused(changes.clone()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{changes}");
        assert_eq!(refused.code(), "sign_in_failed", "{changes}");
        assert_eq!(
            refused.cookie("trio_sign_in").as_deref(),
            Some(""),
            "{changes}"
        );
        assert!(refused.cookie("trio_session").is_none(), "{changes}");
    }
    // An unknown key ID does not make Trio read the keys again within
    // the policy's `provider_key_min_refresh` of the last read.
    assert_eq!(trio.provider.key_reads(), 1);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM trio_identity.sessions")
        .fetch_one(trio.store.pool())
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn sign_in_attempts_are_single_use_and_tied_to_the_browser() {
    let trio = trio().await;
    let expired = |reply: &Reply| {
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
        assert_eq!(reply.code(), "sign_in_expired");
        assert_eq!(reply.cookie("trio_sign_in").as_deref(), Some(""));
    };

    // A replayed answer finds no attempt.
    let (callback, attempt) = trio.provider.authorize(&trio.app, &ben()).await;
    let first = Call::get(&callback)
        .header("cookie", &attempt)
        .send(&trio.app)
        .await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    expired(
        &Call::get(&callback)
            .header("cookie", &attempt)
            .send(&trio.app)
            .await,
    );

    // Without the attempt cookie, or with another attempt's, the answer is refused.
    let (callback, _) = trio.provider.authorize(&trio.app, &ben()).await;
    expired(&Call::get(&callback).send(&trio.app).await);
    let (_, other) = trio.provider.authorize(&trio.app, &ben()).await;
    expired(
        &Call::get(&callback)
            .header("cookie", &other)
            .send(&trio.app)
            .await,
    );

    // An attempt older than the policy's attempt lifetime has expired.
    let lifetime = SessionPolicy::for_tests().sign_in_attempt_lifetime;
    let (callback, attempt) = trio.provider.authorize(&trio.app, &ben()).await;
    trio.execute(&format!(
        "UPDATE trio_identity.pending_sign_ins SET started_at = now() - {}",
        interval(lifetime + std::time::Duration::from_secs(1))
    ))
    .await;
    expired(
        &Call::get(&callback)
            .header("cookie", &attempt)
            .send(&trio.app)
            .await,
    );
    // Starting a new attempt deletes the old ones.
    trio.provider.authorize(&trio.app, &ben()).await;
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM trio_identity.pending_sign_ins")
        .fetch_one(trio.store.pool())
        .await
        .unwrap();
    assert_eq!(pending, 1, "only the new attempt remains");

    // The provider's own refusals.
    let (_, attempt) = trio.provider.authorize(&trio.app, &ben()).await;
    let state = attempt.trim_start_matches("trio_sign_in=");
    for (query, status, code) in [
        (
            "error=access_denied",
            StatusCode::FORBIDDEN,
            "sign_in_cancelled",
        ),
        (
            "error=server_error",
            StatusCode::BAD_REQUEST,
            "sign_in_failed",
        ),
        (
            "code=x&code=y&state=z",
            StatusCode::BAD_REQUEST,
            "sign_in_failed",
        ),
        ("state=only", StatusCode::BAD_REQUEST, "sign_in_failed"),
    ] {
        let reply = Call::get(format!("/auth/callback?{query}"))
            .header("cookie", &attempt)
            .send(&trio.app)
            .await;
        assert_eq!(reply.status, status, "{query}");
        assert_eq!(reply.code(), code, "{query}");
        assert_eq!(reply.cookie("trio_sign_in").as_deref(), Some(""), "{query}");
    }
    // A code the provider does not know is refused by the provider.
    let reply = Call::get(format!("/auth/callback?code=forged&state={state}"))
        .header("cookie", &attempt)
        .send(&trio.app)
        .await;
    assert_eq!(reply.code(), "sign_in_failed");
}

#[tokio::test]
async fn sign_in_returns_to_a_page_of_this_application() {
    let trio = trio().await;
    let (callback, attempt) = trio
        .provider
        .authorize_at(
            &trio.app,
            "/auth/sign-in?return_to=/api/v1/greetings",
            &ben(),
        )
        .await;
    let finished = Call::get(callback)
        .header("cookie", &attempt)
        .send(&trio.app)
        .await;
    assert_eq!(finished.status, StatusCode::SEE_OTHER);
    assert_eq!(finished.location(), "/api/v1/greetings");

    for bad in [
        "https://evil.test/",
        "//evil.test/",
        "/%5Cevil.test",
        "/auth/sign-out",
        "/a%0Ab",
    ] {
        let reply = Call::get(format!("/auth/sign-in?return_to={bad}"))
            .send(&trio.app)
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(reply.code(), "invalid_return_to", "{bad}");
    }
    let max = SessionPolicy::for_tests().max_return_to_chars;
    let long = format!("/{}", "a".repeat(max));
    let reply = Call::get(format!("/auth/sign-in?return_to={long}"))
        .send(&trio.app)
        .await;
    assert_eq!(reply.code(), "invalid_return_to");
    assert_eq!(reply.body["error"]["details"]["max"], max);
    let reply = Call::get("/auth/sign-in?next=/").send(&trio.app).await;
    assert_eq!(reply.code(), "invalid_query");
}

#[tokio::test]
async fn sessions_end_when_idle_or_old() {
    let trio = trio().await;
    let session = trio.sign_in(&ben()).await;
    let policy = SessionPolicy::for_tests();
    let second = std::time::Duration::from_secs(1);
    // A request moves the last use forward once half the idle timeout has passed. A
    // session last used just inside the idle timeout is still open.
    trio.execute(&format!(
        "UPDATE trio_identity.sessions SET last_seen_at = now() - {}",
        interval(policy.idle_timeout - 5 * second)
    ))
    .await;
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &session).await.status,
        StatusCode::OK
    );
    let recent: bool = sqlx::query_scalar(
        "SELECT last_seen_at > now() - interval '1 minute' FROM trio_identity.sessions",
    )
    .fetch_one(trio.store.pool())
    .await
    .unwrap();
    assert!(recent);

    // Past the idle timeout it is closed.
    trio.execute(&format!(
        "UPDATE trio_identity.sessions SET last_seen_at = now() - {}",
        interval(policy.idle_timeout + second)
    ))
    .await;
    let idle = trio.get("/api/v1/trio/identity/me", &session).await;
    assert_eq!(idle.status, StatusCode::UNAUTHORIZED);
    assert_eq!(idle.code(), "unauthenticated");

    let session = trio.sign_in(&ben()).await;
    trio.execute("UPDATE trio_identity.sessions SET expires_at = now() - interval '1 second'")
        .await;
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &session).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn signing_out_ends_the_session_here_and_at_the_provider() {
    let trio = trio().await;
    let session = trio.sign_in(&ben()).await;

    // Signing out changes data, so it must come from this application's origin.
    let refused = Call::new(Method::POST, "/auth/sign-out")
        .header("cookie", &session)
        .header("origin", "http://evil.test")
        .send(&trio.app)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "cross_origin_request");

    let out = Call::new(Method::POST, "/auth/sign-out")
        .header("cookie", &session)
        .header("origin", PUBLIC_URL)
        .send(&trio.app)
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    let logout = Url::parse(&out.location()).unwrap();
    assert!(logout.path().ends_with("/realms/test/logout"), "{logout}");
    let query: HashMap<String, String> = logout.query_pairs().into_owned().collect();
    assert_eq!(
        query["post_logout_redirect_uri"],
        "http://trio.test/auth/signed-out"
    );
    assert_eq!(query["client_id"], "trio");
    assert!(!query["id_token_hint"].is_empty());
    assert_eq!(
        out.set_cookie("trio_session").unwrap(),
        "trio_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    );
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &session).await.status,
        StatusCode::UNAUTHORIZED
    );
    let events = trio.events("identity.sign_out").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "ben");

    // Signing out again, or without a session, goes straight to the signed-out page.
    let again = Call::new(Method::POST, "/auth/sign-out")
        .header("cookie", &session)
        .send(&trio.app)
        .await;
    assert_eq!(again.location(), "/auth/signed-out");
    assert_eq!(trio.events("identity.sign_out").await.len(), 1);
    let page = Call::get("/auth/signed-out").send(&trio.app).await;
    assert_eq!(page.body, json!({"status": "signed_out"}));
}

#[tokio::test]
async fn administrators_revoke_sessions_at_once() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let first = trio.sign_in(&ben()).await;
    let second = trio.sign_in(&ben()).await;

    let path = "/api/v1/trio/identity/people/ben/sessions";
    let refused = Call::new(Method::DELETE, path)
        .header("cookie", &first)
        .send(&trio.app)
        .await;
    assert_eq!(refused.code(), "administrators_only");

    let revoked = Call::new(Method::DELETE, path)
        .header("cookie", &admin)
        .from(Ipv4Addr::new(192, 0, 2, 9).into())
        .send(&trio.app)
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    assert_eq!(
        revoked.body,
        json!({"person_id": "ben", "revoked_sessions": 2})
    );
    for session in [&first, &second] {
        assert_eq!(
            trio.get("/api/v1/greetings", session).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        trio.get("/api/v1/greetings", &admin).await.status,
        StatusCode::OK
    );
    let events = trio.events("identity.revoke_sessions").await;
    assert_eq!(
        events,
        vec![(
            "ada".into(),
            Some("ben".into()),
            "changed".into(),
            json!({"revoked_sessions": 2})
        )]
    );
    let address: Option<String> = sqlx::query_scalar(
        "SELECT client_address FROM trio_audit.events WHERE action = 'identity.revoke_sessions'",
    )
    .fetch_one(trio.store.pool())
    .await
    .unwrap();
    assert_eq!(address.as_deref(), Some("192.0.2.9"));

    let unknown = Call::new(
        Method::DELETE,
        "/api/v1/trio/identity/people/nobody/sessions",
    )
    .header("cookie", &admin)
    .send(&trio.app)
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "person_not_found");
}

#[tokio::test]
async fn service_accounts_act_as_members_once_registered() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let member = trio.sign_in(&ben()).await;
    let token = trio.provider.access_token("robot", json!({}));

    let unknown = trio.bearer(Method::GET, "/api/v1/greetings", &token).await;
    assert_eq!(unknown.status, StatusCode::FORBIDDEN);
    assert_eq!(unknown.code(), "service_account_unknown");

    let put = |cookie: &str, client: &str, body: Value| {
        Call::new(
            Method::PUT,
            format!("/api/v1/trio/identity/service-accounts/{client}"),
        )
        .header("cookie", cookie)
        .json(body)
    };
    assert_eq!(
        put(&member, "robot", json!({"name": "Robot"}))
            .send(&trio.app)
            .await
            .code(),
        "administrators_only"
    );
    for (client, body, code) in [
        ("trio", json!({"name": "Robot"}), "client_id_reserved"),
        ("two%20words", json!({"name": "Robot"}), "client_id_invalid"),
        (
            "robot",
            json!({"name": " "}),
            "service_account_name_invalid",
        ),
        (
            "robot",
            json!({"name": "a\u{1}b"}),
            "service_account_name_invalid",
        ),
        (
            "robot",
            json!({"name": "x".repeat(201)}),
            "service_account_name_invalid",
        ),
        (
            "robot",
            json!({"name": "Robot", "role": "administrator"}),
            "invalid_body",
        ),
    ] {
        let reply = put(&admin, client, body).send(&trio.app).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{client}");
        assert_eq!(reply.code(), code, "{client}");
    }

    let registered = put(&admin, "robot", json!({"name": " Robot "}))
        .send(&trio.app)
        .await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    assert_eq!(registered.body["client_id"], "robot");
    assert_eq!(registered.body["actor_id"], "service:robot");
    assert_eq!(registered.body["name"], "Robot");
    assert_eq!(registered.body["created_by"], "ada");
    assert_eq!(registered.body["last_used_at"], Value::Null);

    let me = trio
        .bearer(Method::GET, "/api/v1/trio/identity/me", &token)
        .await;
    assert_eq!(
        me.body,
        json!({"id": "service:robot", "kind": "service", "name": "Robot", "role": "member",
               "groups": [], "email": null, "session_expires_at": null})
    );
    // A bearer token takes precedence over a session cookie.
    let both = Call::get("/api/v1/trio/identity/me")
        .header("cookie", &admin)
        .header("authorization", &format!("Bearer {token}"))
        .send(&trio.app)
        .await;
    assert_eq!(both.body["id"], "service:robot");
    // Service accounts are never administrators.
    assert_eq!(
        trio.bearer(Method::GET, "/api/v1/trio/identity/people", &token)
            .await
            .code(),
        "administrators_only"
    );
    let listed = trio
        .get("/api/v1/trio/identity/service-accounts", &admin)
        .await;
    assert_eq!(listed.body.as_array().unwrap().len(), 1);
    assert!(
        listed.body[0]["last_used_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    // The last use is written again only once the policy's precision has passed.
    let precision = SessionPolicy::for_tests().service_account_use_precision;
    let second = std::time::Duration::from_secs(1);
    for (age, written) in [(precision - 5 * second, false), (precision + second, true)] {
        trio.execute(&format!(
            "UPDATE trio_identity.service_accounts SET last_used_at = now() - {}",
            interval(age)
        ))
        .await;
        trio.bearer(Method::GET, "/api/v1/trio/identity/me", &token)
            .await;
        let recent: bool = sqlx::query_scalar(
            "SELECT last_used_at > now() - interval '2 seconds' FROM trio_identity.service_accounts",
        )
        .fetch_one(trio.store.pool())
        .await
        .unwrap();
        assert_eq!(recent, written, "{age:?}");
    }

    let renamed = put(&admin, "robot", json!({"name": "Robot two"}))
        .send(&trio.app)
        .await;
    assert_eq!(renamed.body["name"], "Robot two");
    assert_eq!(renamed.body["created_by"], "ada");

    let past = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3600;
    for bad in [
        trio.provider
            .access_token("robot", json!({"exp": past, "iat": past - 60})),
        trio.provider
            .access_token("robot", json!({"aud": "account"})),
        trio.provider
            .access_token("robot", json!({"iss": "http://evil.test"})),
        trio.provider.access_token("trio", json!({})),
        trio.provider.access_token("robot", json!({"azp": null})),
        trio.provider.access_token("robot", json!({"alg": "none"})),
        trio.provider.access_token("robot", json!({"alg": "HS256"})),
        "not-a-token".to_owned(),
    ] {
        let reply = trio.bearer(Method::GET, "/api/v1/greetings", &bad).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{bad}");
        assert_eq!(reply.code(), "access_token_invalid");
    }
    for header in ["Bearer ", "Basic cm9ib3Q6eA==", "bearer x"] {
        let reply = Call::get("/api/v1/greetings")
            .header("authorization", header)
            .send(&trio.app)
            .await;
        assert_eq!(reply.code(), "access_token_invalid", "{header}");
    }

    let removed = Call::new(
        Method::DELETE,
        "/api/v1/trio/identity/service-accounts/robot",
    )
    .header("cookie", &admin)
    .send(&trio.app)
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        trio.bearer(Method::GET, "/api/v1/greetings", &token)
            .await
            .code(),
        "service_account_unknown"
    );
    let again = Call::new(
        Method::DELETE,
        "/api/v1/trio/identity/service-accounts/robot",
    )
    .header("cookie", &admin)
    .send(&trio.app)
    .await;
    assert_eq!(again.code(), "service_account_not_found");

    let put_events = trio.events("identity.put_service_account").await;
    assert_eq!(put_events.len(), 2);
    assert_eq!(put_events[0].1.as_deref(), Some("robot"));
    assert_eq!(put_events[0].3, json!({"name": "Robot"}));
    assert_eq!(
        trio.events("identity.delete_service_account").await.len(),
        1
    );
}

#[tokio::test]
async fn changes_from_other_origins_are_refused() {
    let trio = trio().await;
    let session = trio.sign_in(&ben()).await;
    let post = |origin: Option<&str>| {
        let call = Call::new(Method::POST, "/api/v1/greetings").header("cookie", &session);
        match origin {
            Some(origin) => call.header("origin", origin),
            None => call,
        }
    };
    let refused = post(Some("http://evil.test")).send(&trio.app).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "cross_origin_request");
    assert_eq!(post(Some(PUBLIC_URL)).send(&trio.app).await.body, "posted");
    assert_eq!(post(None).send(&trio.app).await.body, "posted");
    // Reading from another origin is not a change.
    let read = Call::get("/api/v1/greetings")
        .header("cookie", &session)
        .header("origin", "http://evil.test")
        .send(&trio.app)
        .await;
    assert_eq!(read.status, StatusCode::OK);
}

#[tokio::test]
async fn nobody_is_served_without_signing_in() {
    let trio = trio().await;
    for path in [
        "/api/v1/modules",
        "/api/v1/modules/greetings",
        "/api/v1/greetings",
        "/api/v1/trio/identity/me",
        "/api/v1/trio/identity/people",
        "/api/v1/trio/identity/service-accounts",
        "/api/v1/trio/audit/events",
        "/",
        "/nothing",
        "/auth",
        "/health",
    ] {
        for cookie in [None, Some("trio_session=forged")] {
            let mut call = Call::get(path);
            if let Some(cookie) = cookie {
                call = call.header("cookie", cookie);
            }
            let reply = call.send(&trio.app).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path} {cookie:?}");
            assert_eq!(reply.code(), "unauthenticated", "{path}");
        }
    }
    assert_eq!(
        Call::get("/health/live").send(&trio.app).await.status,
        StatusCode::OK
    );
    let signed_out = Call::get("/auth/signed-out")
        .header("cookie", "trio_session=forged")
        .send(&trio.app)
        .await;
    assert_eq!(signed_out.status, StatusCode::OK);
    let started = Call::get("/auth/sign-in").send(&trio.app).await;
    assert_eq!(started.status, StatusCode::SEE_OTHER);
    assert!(started.location().starts_with(&trio.provider.issuer()));
    let set = started.set_cookie("trio_sign_in").unwrap();
    let lifetime = SessionPolicy::for_tests()
        .sign_in_attempt_lifetime
        .as_secs();
    assert!(
        set.ends_with(&format!(
            "; Path=/auth; HttpOnly; SameSite=Lax; Max-Age={lifetime}"
        )),
        "{set}"
    );
    // Unknown paths answer 404 once signed in.
    let session = trio.sign_in(&ben()).await;
    assert_eq!(trio.get("/nothing", &session).await.code(), "not_found");
}

#[tokio::test]
async fn an_unreachable_provider_makes_sign_in_unavailable() {
    let database = TestDatabase::new().await;
    let store = database.store().await;
    // A port nothing listens on.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}/realms/none", closed.local_addr().unwrap());
    drop(closed);
    let config = OidcConfig {
        issuer,
        client_id: "trio".into(),
        client_secret: "secret".into(),
        public_url: "https://trio.test".into(),
        admin_group: "trio-administrators".into(),
    };
    let app = App::new()
        .component(identity(&store, config))
        .component(AuditStorage)
        .start(&store)
        .await
        .unwrap();
    let reply = Call::get("/auth/sign-in").send(&app).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.code(), "sign_in_unavailable");
    let reply = Call::get("/api/v1/modules")
        .header("authorization", "Bearer x.y.z")
        .send(&app)
        .await;
    assert_eq!(reply.code(), "access_token_invalid");
}

#[tokio::test]
async fn cookies_are_secure_over_https() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let app = App::new()
        .component(identity(&store, provider.config("https://trio.test")))
        .component(AuditStorage)
        .start(&store)
        .await
        .unwrap();
    let started = Call::get("/auth/sign-in").send(&app).await;
    let set = started.set_cookie("trio_sign_in").unwrap();
    assert!(set.contains("; Secure;"), "{set}");
}

#[tokio::test]
async fn a_policy_that_does_not_hold_together_is_refused() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let audit = Audit::new(store.clone(), AuditPolicy::for_tests()).unwrap();
    let policy = SessionPolicy::for_tests();
    let broken = SessionPolicy {
        idle_timeout: policy.session_lifetime + std::time::Duration::from_secs(1),
        ..policy
    };
    let error = Identity::new(store, provider.config(PUBLIC_URL), audit, broken)
        .err()
        .unwrap();
    assert!(error.contains("idle_timeout"), "{error}");
}
