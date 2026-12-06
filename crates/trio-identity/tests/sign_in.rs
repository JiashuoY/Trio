//! Sign-in, sessions, and service accounts through the real flow, against an in-process
//! OpenID Connect provider and the embedded adapter, composed with App::start.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{Method, StatusCode, request::Parts},
    routing::get,
};
use reqwest::Url;
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy};
use trio_core::{
    App, Delegator, Module, READINESS_PATH, ReadinessPolicy, SESSION_COOKIE, Status,
    testing::{Call, Reply},
};
use trio_embedded::{Embedded, EmbeddedPolicy, testing::now};
use trio_identity::{
    Identity, OidcConfig, OidcPolicy, SessionPolicy, SignIn, SignInConfig,
    testing::{Account, FakeProvider, PUBLIC_URL, account},
};

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

/// Identity with the made-up test policy, recording in the audit trail of `store`.
fn identity(store: &Embedded, config: OidcConfig) -> Identity {
    let audit = Audit::new(
        store.store(),
        Arc::new(store.clone()),
        AuditPolicy::for_tests(),
    )
    .unwrap();
    Identity::new(
        store.store(),
        Arc::new(store.clone()),
        audit,
        SessionPolicy::for_tests(),
        SignIn::oidc_for_tests(),
        SignInConfig::OpenIdConnect(config),
    )
    .unwrap()
}

/// Whether a kept time is within `within` of now.
fn recent(time: &Value, within: Duration) -> bool {
    time.as_i64().unwrap() > now() - i64::try_from(within.as_millis()).unwrap()
}

struct Trio {
    app: Router,
    provider: FakeProvider,
    store: Embedded,
    /// The delegator the last request to `/api/v1/greetings/delegate` carried.
    delegator: Arc<Mutex<Option<Delegator>>>,
}

/// Starts a program on behalf of whoever asks, as a module would: keeps the request's
/// delegator and opens a delegated session through it.
async fn delegate(
    State(kept): State<Arc<Mutex<Option<Delegator>>>>,
    request: Parts,
) -> Json<Value> {
    let Some(delegator) = request.extensions.get::<Delegator>().cloned() else {
        return Json(json!({"delegator": false}));
    };
    *kept.lock().unwrap() = Some(delegator.clone());
    let token = delegator.0.open(&request).await.unwrap();
    Json(json!({"delegator": true, "token": token}))
}

/// The parts of a request carrying these headers.
fn parts(headers: &[(&str, &str)]) -> Parts {
    let mut request = axum::http::Request::builder();
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(()).unwrap().into_parts().0
}

async fn trio() -> Trio {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let identity = identity(&store, provider.config(PUBLIC_URL));
    let delegator = Arc::default();
    let app = App::new()
        .module(
            GREETINGS,
            Router::new()
                .route("/", get(|| async { "hello" }).post(|| async { "posted" }))
                .route("/delegate", get(delegate))
                .with_state(Arc::clone(&delegator)),
        )
        .component(identity)
        .serve_readiness(ReadinessPolicy {
            check_timeout: Duration::from_millis(750),
            show_failed_checks: true,
        })
        .start(&store.store())
        .await
        .unwrap();
    Trio {
        app,
        provider,
        store,
        delegator,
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

    /// The audit events with this action: actor, target, outcome, detail.
    async fn events(&self, action: &str) -> Vec<(String, Option<String>, String, Value)> {
        self.store
            .events()
            .into_iter()
            .filter(|(_, event)| event["action"] == action)
            .map(|(_, event)| {
                (
                    event["actor_id"].as_str().unwrap().to_owned(),
                    event["target"].as_str().map(str::to_owned),
                    event["outcome"].as_str().unwrap().to_owned(),
                    event["detail"].clone(),
                )
            })
            .collect()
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

    // The browser holds the token; the storage holds only its digest.
    let digests: Vec<String> = trio
        .store
        .records("trio_identity.sessions")
        .into_iter()
        .map(|(digest, _)| digest)
        .collect();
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
    assert_eq!(trio.store.records("trio_identity.sessions").len(), 1);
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
    let lifetime = OidcPolicy::for_tests().sign_in_attempt_lifetime;
    let (callback, attempt) = trio.provider.authorize(&trio.app, &ben()).await;
    trio.store
        .set_time(
            "trio_identity.pending_sign_ins",
            "started_at",
            lifetime + Duration::from_secs(1),
        )
        .await;
    expired(
        &Call::get(&callback)
            .header("cookie", &attempt)
            .send(&trio.app)
            .await,
    );
    // Starting a new attempt deletes the old ones.
    trio.provider.authorize(&trio.app, &ben()).await;
    let pending = trio.store.records("trio_identity.pending_sign_ins").len();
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
    assert_eq!(reply.body["error"]["parameters"]["max"], max);
    let reply = Call::get("/auth/sign-in?next=/").send(&trio.app).await;
    assert_eq!(reply.code(), "invalid_query");
    assert_eq!(reply.body["error"]["key"], "trio.invalid_query");
    // The detail is what the query reader reported, and the message shows it.
    assert_eq!(
        reply.body["error"]["parameters"]["detail"],
        "Failed to deserialize query string: next: unknown field `next`, expected `return_to`"
    );
    assert_eq!(
        reply.body["error"]["message"],
        "The query string is not valid: Failed to deserialize query string: next: unknown field `next`, expected `return_to`."
    );
}

#[tokio::test]
async fn sessions_end_when_idle_or_old() {
    let trio = trio().await;
    let session = trio.sign_in(&ben()).await;
    let policy = SessionPolicy::for_tests();
    let second = Duration::from_secs(1);
    // A request moves the last use forward once half the idle timeout has passed. A
    // session last used just inside the idle timeout is still open.
    trio.store
        .set_time(
            "trio_identity.sessions",
            "last_seen_at",
            policy.idle_timeout - 5 * second,
        )
        .await;
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &session).await.status,
        StatusCode::OK
    );
    let sessions = trio.store.records("trio_identity.sessions");
    assert!(recent(
        &sessions[0].1["last_seen_at"],
        Duration::from_secs(60)
    ));

    // Past the idle timeout it is closed.
    trio.store
        .set_time(
            "trio_identity.sessions",
            "last_seen_at",
            policy.idle_timeout + second,
        )
        .await;
    let idle = trio.get("/api/v1/trio/identity/me", &session).await;
    assert_eq!(idle.status, StatusCode::UNAUTHORIZED);
    assert_eq!(idle.code(), "unauthenticated");

    let session = trio.sign_in(&ben()).await;
    trio.store
        .set_time("trio_identity.sessions", "expires_at", second)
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
    let events = trio.store.events();
    let (_, revoked) = events
        .iter()
        .find(|(_, event)| event["action"] == "identity.revoke_sessions")
        .unwrap();
    assert_eq!(revoked["client_address"], "192.0.2.9");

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
async fn a_person_s_session_is_delegated_to_a_program_they_start() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let opened = trio.get("/api/v1/greetings/delegate", &admin).await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    assert_eq!(opened.body["delegator"], true);
    let token = opened.body["token"].as_str().unwrap().to_owned();
    let delegated = format!("{SESSION_COOKIE}={token}");
    assert_ne!(delegated, admin);

    // The delegated session is the same person, with the groups and role of the session
    // it came from.
    let me = trio.get("/api/v1/trio/identity/me", &delegated).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert_eq!(me.body["id"], "ada");
    assert_eq!(me.body["role"], "administrator");
    assert_eq!(me.body["groups"], json!(["staff", "trio-administrators"]));
    assert_eq!(trio.store.records("trio_identity.sessions").len(), 2);
    assert_eq!(
        trio.events("identity.session_delegated").await,
        vec![(
            "ada".into(),
            Some("ada".into()),
            "changed".into(),
            json!({})
        )]
    );

    // It ends when the session it came from would have ended, so a delegated session,
    // or one delegated from it, never outlives that session.
    let expires_at =
        trio.get("/api/v1/trio/identity/me", &admin).await.body["session_expires_at"].clone();
    assert_eq!(me.body["session_expires_at"], expires_at);
    let again = trio.get("/api/v1/greetings/delegate", &delegated).await;
    let again = format!("{SESSION_COOKIE}={}", again.body["token"].as_str().unwrap());
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &again).await.body["session_expires_at"],
        expires_at
    );
    trio.store
        .set_time(
            "trio_identity.sessions",
            "expires_at",
            Duration::from_secs(1),
        )
        .await;
    for session in [&admin, &delegated, &again] {
        assert_eq!(
            trio.get("/api/v1/trio/identity/me", session).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn a_delegated_session_ends_on_its_own() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let opened = trio.get("/api/v1/greetings/delegate", &admin).await;
    let token = opened.body["token"].as_str().unwrap().to_owned();
    let delegated = format!("{SESSION_COOKIE}={token}");

    // Ending it leaves the person's own session open and is recorded; ending it again
    // does nothing.
    let delegator = trio.delegator.lock().unwrap().clone().unwrap();
    delegator.0.end(&token).await;
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &delegated)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &admin).await.status,
        StatusCode::OK
    );
    delegator.0.end(&token).await;
    assert_eq!(trio.store.records("trio_identity.sessions").len(), 1);
    assert_eq!(
        trio.events("identity.delegated_session_ended").await,
        vec![(
            "ada".into(),
            Some("ada".into()),
            "changed".into(),
            json!({})
        )]
    );

    // A storage failure while ending it is logged, not raised, and leaves it open.
    let opened = trio.get("/api/v1/greetings/delegate", &admin).await;
    let token = opened.body["token"].as_str().unwrap().to_owned();
    trio.store.break_storage();
    delegator.0.end(&token).await;
    trio.store.mend_storage();
    let delegated = format!("{SESSION_COOKIE}={token}");
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &delegated)
            .await
            .status,
        StatusCode::OK
    );

    // Signing out with it ends only that session: not the person's own, and not their
    // session at the provider.
    let out = Call::new(Method::POST, "/auth/sign-out")
        .header("cookie", &delegated)
        .header("origin", PUBLIC_URL)
        .send(&trio.app)
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), "/auth/signed-out");
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &delegated)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        trio.get("/api/v1/trio/identity/me", &admin).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn only_a_live_session_of_a_person_is_delegated() {
    let trio = trio().await;
    let admin = trio.sign_in(&ada()).await;
    let member = trio.sign_in(&ben()).await;
    assert_eq!(
        trio.get("/api/v1/greetings/delegate", &member).await.body["delegator"],
        true
    );
    let delegator = trio.delegator.lock().unwrap().take().unwrap();

    // Nobody signed in reaches no module, so no delegator either.
    let anonymous = Call::get("/api/v1/greetings/delegate")
        .send(&trio.app)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // A service account's request carries no delegator, even beside a person's cookie.
    let robot = Call::new(Method::PUT, "/api/v1/trio/identity/service-accounts/robot")
        .header("cookie", &admin)
        .json(json!({"name": "Robot"}))
        .send(&trio.app)
        .await;
    assert_eq!(robot.status, StatusCode::OK, "{}", robot.body);
    let access = trio.provider.access_token("robot", json!({}));
    let program = Call::get("/api/v1/greetings/delegate")
        .header("authorization", &format!("Bearer {access}"))
        .header("cookie", &member)
        .send(&trio.app)
        .await;
    assert_eq!(program.status, StatusCode::OK, "{}", program.body);
    assert_eq!(program.body, json!({"delegator": false}));
    assert!(trio.delegator.lock().unwrap().is_none());

    // Asked directly, the delegation opens nothing without a person's live session.
    let bearer = format!("Bearer {access}");
    for headers in [
        vec![],
        vec![("cookie", format!("{SESSION_COOKIE}=forged"))],
        vec![("cookie", member.clone()), ("authorization", bearer)],
    ] {
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        assert_eq!(delegator.0.open(&parts(&headers)).await.unwrap(), None);
    }
    assert!(
        delegator
            .0
            .open(&parts(&[("cookie", &member)]))
            .await
            .unwrap()
            .is_some()
    );
    trio.store
        .set_time(
            "trio_identity.sessions",
            "expires_at",
            Duration::from_secs(1),
        )
        .await;
    assert_eq!(
        delegator
            .0
            .open(&parts(&[("cookie", &member)]))
            .await
            .unwrap(),
        None
    );
    assert_eq!(trio.events("identity.session_delegated").await.len(), 2);

    // A storage failure is refused as such.
    trio.store.break_storage();
    let refused = delegator
        .0
        .open(&parts(&[("cookie", &member)]))
        .await
        .unwrap_err();
    assert_eq!(refused.envelope()["error"]["code"], "storage_error");
    trio.store.mend_storage();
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
    let precision = OidcPolicy::for_tests().service_account_use_precision;
    let second = Duration::from_secs(1);
    for (age, written) in [(precision - 5 * second, false), (precision + second, true)] {
        trio.store
            .set_time("trio_identity.service_accounts", "last_used_at", age)
            .await;
        trio.bearer(Method::GET, "/api/v1/trio/identity/me", &token)
            .await;
        let accounts = trio.store.records("trio_identity.service_accounts");
        let used = recent(&accounts[0].1["last_used_at"], Duration::from_secs(2));
        assert_eq!(used, written, "{age:?}");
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
    // Readiness answers anybody and reads no credential, so a forged one is no matter.
    for (header, value) in [
        ("x-none", "none"),
        ("cookie", "trio_session=forged"),
        ("authorization", "Bearer forged"),
    ] {
        let ready = Call::get(READINESS_PATH)
            .header(header, value)
            .send(&trio.app)
            .await;
        assert_eq!(ready.status, StatusCode::OK, "{header}");
        assert_eq!(ready.body, json!({"status": "ready"}));
    }
    let signed_out = Call::get("/auth/signed-out")
        .header("cookie", "trio_session=forged")
        .send(&trio.app)
        .await;
    assert_eq!(signed_out.status, StatusCode::OK);
    let started = Call::get("/auth/sign-in").send(&trio.app).await;
    assert_eq!(started.status, StatusCode::SEE_OTHER);
    assert!(started.location().starts_with(&trio.provider.issuer()));
    let set = started.set_cookie("trio_sign_in").unwrap();
    let lifetime = OidcPolicy::for_tests().sign_in_attempt_lifetime.as_secs();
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
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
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
        .start(&store.store())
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
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let app = App::new()
        .component(identity(&store, provider.config("https://trio.test")))
        .start(&store.store())
        .await
        .unwrap();
    let started = Call::get("/auth/sign-in").send(&app).await;
    let set = started.set_cookie("trio_sign_in").unwrap();
    assert!(set.contains("; Secure;"), "{set}");
}

#[tokio::test]
async fn a_policy_that_does_not_hold_together_is_refused() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let audit = Audit::new(
        store.store(),
        Arc::new(store.clone()),
        AuditPolicy::for_tests(),
    )
    .unwrap();
    let policy = SessionPolicy::for_tests();
    let broken = SessionPolicy {
        idle_timeout: policy.session_lifetime + Duration::from_secs(1),
        ..policy
    };
    let error = Identity::new(
        store.store(),
        Arc::new(store.clone()),
        audit.clone(),
        broken,
        SignIn::oidc_for_tests(),
        SignInConfig::OpenIdConnect(provider.config(PUBLIC_URL)),
    )
    .err()
    .unwrap();
    assert!(error.contains("idle_timeout"), "{error}");
    // The configuration must be of the way the profile chose.
    let error = Identity::new(
        store.store(),
        Arc::new(store),
        audit,
        SessionPolicy::for_tests(),
        SignIn::local_for_tests(),
        SignInConfig::OpenIdConnect(provider.config(PUBLIC_URL)),
    )
    .err()
    .unwrap();
    assert!(error.contains("not for the way"), "{error}");
}
