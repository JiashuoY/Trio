//! The whole hardened core end to end: `trio::hardened` composing identity, audit, and
//! guard around a sample module, against a fresh PostgreSQL database and an in-process
//! OpenID Connect provider. The last tests run the command a profile's `main` hands
//! over to, with a made-up environment.

use std::{collections::HashMap, io, process::ExitCode, time::Duration};

use axum::{
    Json, Router,
    extract::Query,
    http::{Method, StatusCode, header::RETRY_AFTER},
    routing::get,
};
use serde_json::{Value, json};
use trio::{Config, PoolPolicy, Profile, ServicePolicy};
use trio_audit::{Audit, AuditPolicy, Change};
use trio_core::{
    Actor, ApiError, App, ClientAddress, MAX_MODULE_ID_CHARS, Module, StartError, Status,
    StorageError, Store,
    testing::{Call, Reply, TestDatabase},
};
use trio_guard::GuardPolicy;
use trio_identity::SessionPolicy;
use trio_identity::testing::{Account, FakeProvider, PUBLIC_URL, account};

/// A profile for these tests alone, with every protection on and made-up values from
/// each engine's test policy. The values are not a recommendation; an application
/// chooses its own.
#[derive(Clone, Copy, Debug)]
struct TestProfile;

impl Profile for TestProfile {
    fn name(&self) -> &str {
        "Trio test"
    }

    fn env_prefix(&self) -> &str {
        "TRIO_TEST"
    }

    fn app(&self) -> App {
        App::new()
    }

    fn audit_policy(&self) -> AuditPolicy {
        AuditPolicy::for_tests()
    }

    fn session_policy(&self) -> SessionPolicy {
        SessionPolicy::for_tests()
    }

    fn guard_policy(&self) -> GuardPolicy {
        GuardPolicy::for_tests()
    }

    fn service_policy(&self) -> ServicePolicy {
        ServicePolicy {
            max_request_body_bytes: 3_210,
            database: PoolPolicy::for_tests(),
        }
    }
}

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello and keeps the greetings it was sent.",
    status: Status::Active,
    requirements: &[],
    api_prefix: Some("/api/v1/greetings"),
};

const GREETINGS_SQL: &str = "CREATE TABLE greetings (text text NOT NULL);";

// The module reaches its schema the way every module does under `serve`: through
// the `Store` extractor the hardened core attaches to each request, with no store of its
// own.
async fn list(store: Store) -> Json<Value> {
    let texts: Vec<String> = sqlx::query_scalar("SELECT text FROM greetings.greetings")
        .fetch_all(store.pool())
        .await
        .unwrap();
    Json(json!({"greetings": texts}))
}

/// Stores a greeting and its audit record in one transaction; `?fail` rolls both back.
async fn send(
    store: Store,
    audit: Audit,
    actor: Actor,
    ClientAddress(address): ClientAddress,
    Query(query): Query<HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let storage = |error: sqlx::Error| ApiError::storage(&error);
    let mut transaction = store.pool().begin().await.map_err(storage)?;
    sqlx::query("INSERT INTO greetings.greetings (text) VALUES ('hello')")
        .execute(&mut *transaction)
        .await
        .map_err(storage)?;
    audit
        .record(
            &mut transaction,
            &actor,
            address,
            Change {
                action: "greetings.send",
                target: Some("hello"),
                detail: json!({}),
            },
        )
        .await
        .map_err(storage)?;
    if query.contains_key("fail") {
        return Err(ApiError::conflict("greeting_refused", "Not this one."));
    }
    transaction.commit().await.map_err(storage)?;
    Ok(StatusCode::CREATED)
}

async fn slow() -> StatusCode {
    tokio::time::sleep(Duration::from_secs(3)).await;
    StatusCode::NO_CONTENT
}

fn application(sql: &'static str) -> App {
    let routes = Router::new()
        .route("/", get(list).post(send))
        .route("/slow", get(slow));
    App::new()
        .module(GREETINGS, routes)
        .storage("greetings", sql)
}

fn ada() -> Account {
    account("sub-ada", "ada", &["trio-administrators"])
}

fn ben() -> Account {
    account("sub-ben", "ben", &["staff"])
}

struct Trio {
    router: Router,
    provider: FakeProvider,
    store: Store,
    _database: TestDatabase,
}

async fn trio() -> Trio {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let router = trio::hardened(
        &TestProfile,
        application(GREETINGS_SQL),
        store.clone(),
        provider.config(PUBLIC_URL),
    )
    .await
    .unwrap();
    Trio {
        router,
        provider,
        store,
        _database: database,
    }
}

impl Trio {
    async fn sign_in(&self, account: &Account) -> String {
        self.provider.sign_in(&self.router, account).await.unwrap()
    }

    async fn call(&self, method: Method, path: &str, cookie: &str, body: Option<Value>) -> Reply {
        let mut call = Call::new(method, path).header("cookie", cookie);
        if let Some(body) = body {
            call = call.json(body);
        }
        call.send(&self.router).await
    }

    async fn get(&self, path: &str, cookie: &str) -> Reply {
        self.call(Method::GET, path, cookie, None).await
    }

    async fn put(&self, path: &str, cookie: &str, body: Value) -> Reply {
        self.call(Method::PUT, path, cookie, Some(body)).await
    }

    async fn limits(&self, cookie: &str, per_minute: u32, timeout: u32) {
        let changed = self
            .put(
                "/api/v1/trio/guard/limits",
                cookie,
                json!({
                    "protection": "on", "requests_per_minute": per_minute,
                    "request_timeout_seconds": timeout, "refusal_wait_seconds": 0,
                }),
            )
            .await;
        assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    }
}

#[tokio::test]
async fn nobody_is_served_without_signing_in() {
    let trio = trio().await;
    let live = Call::get("/health/live").send(&trio.router).await;
    assert_eq!(live.status, StatusCode::OK);
    for path in [
        "/api/v1/modules",
        "/api/v1/greetings",
        "/api/v1/trio/identity/me",
        "/api/v1/trio/audit/events",
        "/api/v1/trio/guard/switched-off",
        "/nowhere",
    ] {
        let reply = Call::get(path).send(&trio.router).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.code(), "unauthenticated", "{path}");
    }
    let forged = trio.get("/api/v1/greetings", "trio_session=forged").await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);

    // A person who signed in reaches the module, the catalog, and gets 404 elsewhere.
    let ben = trio.sign_in(&ben()).await;
    assert!(ben.starts_with("trio_session="));
    let me = trio.get("/api/v1/trio/identity/me", &ben).await;
    assert_eq!(me.body["role"], "member", "{}", me.body);
    let sent = trio
        .call(Method::POST, "/api/v1/greetings", &ben, None)
        .await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);
    let listed = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));
    let catalog = trio.get("/api/v1/modules", &ben).await;
    assert_eq!(catalog.status, StatusCode::OK);
    assert_eq!(catalog.body[0]["id"], "greetings");
    assert_eq!(
        trio.get("/nowhere", &ben).await.status,
        StatusCode::NOT_FOUND
    );

    // A member is no administrator of the hardened core.
    for path in [
        "/api/v1/trio/audit/events",
        "/api/v1/trio/guard/switches",
        "/api/v1/trio/identity/people",
    ] {
        let refused = trio.get(path, &ben).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.code(), "administrators_only", "{path}");
    }
}

#[tokio::test]
async fn administrators_switch_modules_off_and_lock_down() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let ben = trio.sign_in(&ben()).await;
    let me = trio.get("/api/v1/trio/identity/me", &ada).await;
    assert_eq!(me.body["role"], "administrator", "{}", me.body);

    let switched = trio
        .put(
            "/api/v1/trio/guard/switches/greetings",
            &ada,
            json!({"state": "off", "reason": "Counting the greetings"}),
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);

    let refused = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "module_switched_off");
    assert_eq!(
        refused.body["error"]["message"],
        "The Greetings module is switched off: Counting the greetings"
    );
    assert_eq!(
        refused.body["error"]["details"],
        json!({"module_id": "greetings", "reason": "Counting the greetings"})
    );
    let refused_post = trio
        .call(Method::POST, "/api/v1/greetings", &ben, None)
        .await;
    assert_eq!(refused_post.status, StatusCode::FORBIDDEN);
    assert_eq!(
        trio.get("/api/v1/greetings", &ada).await.status,
        StatusCode::OK
    );

    let view = trio.get("/api/v1/trio/guard/switched-off", &ben).await;
    assert_eq!(view.status, StatusCode::OK);
    assert_eq!(view.body["applies_to_you"], true);
    assert_eq!(view.body["modules"][0]["module_id"], "greetings");

    // The audit trail has the switch and the member's refused change, not the read.
    let switches = trio
        .get("/api/v1/trio/audit/events?action=guard.switch_module", &ada)
        .await;
    assert_eq!(switches.status, StatusCode::OK, "{}", switches.body);
    let switches = switches.body.as_array().unwrap();
    assert_eq!(switches.len(), 1);
    assert_eq!(switches[0]["actor_id"], "ada");
    assert_eq!(switches[0]["target"], "greetings");
    assert_eq!(switches[0]["outcome"], "changed");
    assert_eq!(
        switches[0]["detail"],
        json!({"state": "off", "reason": "Counting the greetings"})
    );
    let refusals = trio
        .get("/api/v1/trio/audit/events?outcome=refused", &ada)
        .await;
    let refusals = refusals.body.as_array().unwrap();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0]["actor_id"], "ben");
    assert_eq!(refusals[0]["action"], "POST /api/v1/greetings");
    assert_eq!(refusals[0]["detail"]["code"], "module_switched_off");
    assert_eq!(refusals[0]["client_address"], "127.0.0.1");

    // Switched back on, then lockdown refuses every module while Trio's own routes stay.
    let on = trio
        .put(
            "/api/v1/trio/guard/switches/greetings",
            &ada,
            json!({"state": "on", "reason": "Counted"}),
        )
        .await;
    assert_eq!(on.status, StatusCode::OK);
    assert_eq!(
        trio.get("/api/v1/greetings", &ben).await.status,
        StatusCode::OK
    );
    let locked = trio
        .put(
            "/api/v1/trio/guard/lockdown",
            &ada,
            json!({"state": "on", "reason": "Investigating an incident"}),
        )
        .await;
    assert_eq!(locked.status, StatusCode::OK, "{}", locked.body);
    let refused = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "lockdown");
    assert_eq!(
        refused.body["error"]["message"],
        "Lockdown is in force: Investigating an incident"
    );
    assert_eq!(
        trio.get("/api/v1/greetings", &ada).await.status,
        StatusCode::OK
    );
    for path in [
        "/api/v1/trio/identity/me",
        "/api/v1/modules",
        "/api/v1/trio/guard/switched-off",
        "/health/live",
    ] {
        assert_eq!(trio.get(path, &ben).await.status, StatusCode::OK, "{path}");
    }
    let lockdowns = trio
        .get("/api/v1/trio/audit/events?action=guard.lockdown", &ada)
        .await;
    assert_eq!(lockdowns.body.as_array().unwrap().len(), 1);

    // Signing out ends the session.
    let signed_out = trio.call(Method::POST, "/auth/sign-out", &ben, None).await;
    assert_eq!(signed_out.status, StatusCode::SEE_OTHER);
    let after = trio.get("/api/v1/trio/identity/me", &ben).await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn floods_get_429_and_slow_requests_408() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let ben = trio.sign_in(&ben()).await;
    let carl = trio.sign_in(&account("sub-carl", "carl", &[])).await;
    // Four a minute is a burst of one, refilled every fifteen seconds.
    trio.limits(&ada, 4, 1).await;

    let first = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let flooded = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(flooded.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(flooded.code(), "too_many_requests");
    let wait: u64 = flooded.headers[RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=16).contains(&wait), "{wait}");
    assert_eq!(
        flooded.body["error"]["details"]["retry_after_seconds"],
        wait
    );

    // Anonymous floods are refused before authentication; liveness is never limited.
    let mut anonymous = Call::get("/api/v1/modules").send(&trio.router).await;
    for _ in 0..3 {
        anonymous = Call::get("/api/v1/modules").send(&trio.router).await;
    }
    assert_eq!(anonymous.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(anonymous.headers.contains_key(RETRY_AFTER));
    for _ in 0..50 {
        let live = Call::get("/health/live").send(&trio.router).await;
        assert_eq!(live.status, StatusCode::OK);
    }

    // The one-second timeout stops a slow route.
    let slow = trio.get("/api/v1/greetings/slow", &carl).await;
    assert_eq!(slow.status, StatusCode::REQUEST_TIMEOUT, "{}", slow.body);
    assert_eq!(slow.code(), "request_timed_out");

    // An administrator lifts the limits, which applies at once.
    let lifted = trio
        .put(
            "/api/v1/trio/guard/limits",
            &ada,
            json!({
                "protection": "off", "requests_per_minute": 6,
                "request_timeout_seconds": 1, "refusal_wait_seconds": 0,
            }),
        )
        .await;
    assert_eq!(lifted.status, StatusCode::OK, "{}", lifted.body);
    for _ in 0..5 {
        assert_eq!(
            trio.get("/api/v1/greetings", &ben).await.status,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn service_accounts_must_be_registered() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let token = trio.provider.access_token("reporting", json!({}));
    let bearer =
        |path: &'static str| Call::get(path).header("authorization", &format!("Bearer {token}"));

    let unknown = bearer("/api/v1/greetings").send(&trio.router).await;
    assert_eq!(unknown.status, StatusCode::FORBIDDEN);
    assert_eq!(unknown.code(), "service_account_unknown");

    let registered = trio
        .put(
            "/api/v1/trio/identity/service-accounts/reporting",
            &ada,
            json!({"name": "Nightly report"}),
        )
        .await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
    let me = bearer("/api/v1/trio/identity/me").send(&trio.router).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert_eq!(me.body["id"], "service:reporting");
    assert_eq!(me.body["kind"], "service");
    assert_eq!(me.body["role"], "member");
    let reached = bearer("/api/v1/greetings").send(&trio.router).await;
    assert_eq!(reached.status, StatusCode::OK);
    let refused = bearer("/api/v1/trio/guard/switches")
        .send(&trio.router)
        .await;
    assert_eq!(refused.code(), "administrators_only");
}

#[tokio::test]
async fn restarting_is_idempotent_and_changed_sql_is_refused() {
    let trio = trio().await;
    let ben = trio.sign_in(&ben()).await;
    trio.call(Method::POST, "/api/v1/greetings", &ben, None)
        .await;

    // A restarted process on the same database keeps the records and the session.
    let store = trio._database.store().await;
    let restarted = trio::hardened(
        &TestProfile,
        application(GREETINGS_SQL),
        store.clone(),
        trio.provider.config(PUBLIC_URL),
    )
    .await
    .unwrap();
    let listed = Call::get("/api/v1/greetings")
        .header("cookie", &ben)
        .send(&restarted)
        .await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));

    let changed = trio::hardened(
        &TestProfile,
        application("CREATE TABLE greetings (body text NOT NULL);"),
        store.clone(),
        trio.provider.config(PUBLIC_URL),
    )
    .await;
    match changed {
        Err(StartError::Storage(StorageError::Mismatch { schema })) => {
            assert_eq!(schema, "greetings");
        }
        other => panic!("expected a mismatch, got {:?}", other.err()),
    }
}

#[tokio::test]
async fn a_module_writes_its_schema_and_the_audit_trail_in_one_transaction() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let ben = trio.sign_in(&ben()).await;
    let sent = trio
        .call(Method::POST, "/api/v1/greetings", &ben, None)
        .await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);
    let failed = trio
        .call(Method::POST, "/api/v1/greetings?fail", &ben, None)
        .await;
    assert_eq!(failed.status, StatusCode::CONFLICT);
    assert_eq!(failed.code(), "greeting_refused");

    // The failed request rolled back its greeting and its audit record together.
    let listed = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));
    let events = trio
        .get("/api/v1/trio/audit/events?action=greetings.send", &ada)
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    let events = events.body.as_array().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["actor_id"], "ben");
    assert_eq!(events[0]["target"], "hello");
    assert_eq!(events[0]["outcome"], "changed");
    assert_eq!(events[0]["client_address"], "127.0.0.1");
}

#[tokio::test]
async fn the_liveness_check_reads_no_credential() {
    let trio = trio().await;
    trio.limits(&trio.sign_in(&ada()).await, 4, 60).await;
    // Without the database, any credential check would fail; the liveness check does
    // not make one, however many forged cookies or stray headers it is sent.
    trio.store.pool().close().await;
    for _ in 0..100 {
        let live = Call::get("/health/live")
            .header("cookie", "trio_session=forged")
            .send(&trio.router)
            .await;
        assert_eq!(live.status, StatusCode::OK, "{}", live.body);
    }
    for authorization in ["Basic YWRhOnNlY3JldA==", "Bearer forged"] {
        let live = Call::get("/health/live")
            .header("authorization", authorization)
            .send(&trio.router)
            .await;
        assert_eq!(live.status, StatusCode::OK, "{authorization}");
    }
    // The same forged cookie anywhere else does reach the database.
    let elsewhere = trio
        .get("/api/v1/trio/identity/me", "trio_session=forged")
        .await;
    assert_eq!(elsewhere.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A profile whose policies are the test profile's, unless replaced.
struct Custom {
    prefix: &'static str,
    audit: AuditPolicy,
    session: SessionPolicy,
    guard: GuardPolicy,
    service: ServicePolicy,
}

impl Custom {
    fn new() -> Custom {
        Custom {
            prefix: "ACME",
            audit: TestProfile.audit_policy(),
            session: TestProfile.session_policy(),
            guard: TestProfile.guard_policy(),
            service: TestProfile.service_policy(),
        }
    }
}

impl Profile for Custom {
    fn name(&self) -> &str {
        "Acme"
    }

    fn env_prefix(&self) -> &str {
        self.prefix
    }

    fn app(&self) -> App {
        application(GREETINGS_SQL)
    }

    fn audit_policy(&self) -> AuditPolicy {
        self.audit.clone()
    }

    fn session_policy(&self) -> SessionPolicy {
        self.session.clone()
    }

    fn guard_policy(&self) -> GuardPolicy {
        self.guard.clone()
    }

    fn service_policy(&self) -> ServicePolicy {
        self.service.clone()
    }
}

/// Reads variables from `variables` alone.
fn environment(variables: &[(&str, &str)]) -> impl Fn(&str) -> io::Result<Option<String>> + use<> {
    let variables: HashMap<String, String> = variables
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    move |name| Ok(variables.get(name).cloned())
}

fn arguments(arguments: &[&str]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect()
}

#[test]
fn the_command_refuses_to_serve_without_an_issuer() {
    let read = environment(&[
        ("ACME_DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio"),
        ("ACME_DATABASE_MAX_CONNECTIONS", "2"),
        ("ACME_BIND_ADDR", "127.0.0.1:0"),
    ]);
    let error = Config::from_variables("ACME", &read).unwrap_err();
    assert!(
        error.to_string().starts_with("set ACME_OIDC_ISSUER to"),
        "{error}"
    );
    let error = trio::serve(&Custom::new(), &read).unwrap_err();
    assert!(error.to_string().contains("ACME_OIDC_ISSUER"), "{error}");
    assert_eq!(
        trio::run(&Custom::new(), &arguments(&["serve"]), &read),
        ExitCode::FAILURE
    );
}

#[test]
fn the_command_refuses_to_serve_without_a_database_or_an_address() {
    let issuer = ("ACME_OIDC_ISSUER", "http://127.0.0.1:1/realms/acme");
    let url = ("ACME_DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio");
    let pool = ("ACME_DATABASE_MAX_CONNECTIONS", "2");
    let bind = ("ACME_BIND_ADDR", "127.0.0.1:0");
    let log = ("ACME_LOG", "warn");
    for (variables, missing) in [
        (vec![issuer, pool, bind, log], "ACME_DATABASE_URL"),
        (
            vec![issuer, url, bind, log],
            "ACME_DATABASE_MAX_CONNECTIONS",
        ),
        (vec![issuer, url, pool, log], "ACME_BIND_ADDR"),
        (vec![issuer, url, pool, bind], "ACME_LOG"),
        (
            vec![
                issuer,
                url,
                ("ACME_DATABASE_MAX_CONNECTIONS", "0"),
                bind,
                log,
            ],
            "ACME_DATABASE_MAX_CONNECTIONS",
        ),
        (
            vec![issuer, ("ACME_DATABASE_URL", "not a url"), pool, bind, log],
            "ACME_DATABASE_URL",
        ),
        (vec![issuer, url, pool, bind, ("ACME_LOG", "[")], "ACME_LOG"),
    ] {
        let error = Config::from_variables("ACME", &environment(&variables)).unwrap_err();
        assert!(error.to_string().contains(missing), "{missing}: {error}");
    }
    let config =
        Config::from_variables("ACME", &environment(&[issuer, url, pool, bind, log])).unwrap();
    assert_eq!(config.database_max_connections, 2);
    assert_eq!(config.bind.to_string(), "127.0.0.1:0");
    assert_eq!(config.log, "warn");
}

#[test]
fn a_profile_that_does_not_hold_together_serves_nothing() {
    let broken = Custom {
        session: SessionPolicy {
            idle_timeout: Duration::ZERO,
            ..TestProfile.session_policy()
        },
        ..Custom::new()
    };
    let error = trio::validate(&broken).unwrap_err();
    assert!(error.contains("idle_timeout"), "{error}");
    // It is refused before the environment is read.
    let error = trio::serve(&broken, &environment(&[])).unwrap_err();
    assert!(error.to_string().contains("idle_timeout"), "{error}");
    for prefix in ["", "acme", "1ACME", "AC-ME"] {
        let profile = Custom {
            prefix,
            ..Custom::new()
        };
        assert!(trio::validate(&profile).is_err(), "{prefix:?}");
    }
    assert_eq!(trio::validate(&Custom::new()), Ok(()));
    assert_eq!(trio::validate(&TestProfile), Ok(()));
    for (broken, expected) in [
        (
            Custom {
                service: ServicePolicy {
                    max_request_body_bytes: 0,
                    ..TestProfile.service_policy()
                },
                ..Custom::new()
            },
            "max_request_body_bytes",
        ),
        (
            Custom {
                service: ServicePolicy {
                    database: PoolPolicy {
                        acquire_timeout: Duration::ZERO,
                        ..PoolPolicy::for_tests()
                    },
                    ..TestProfile.service_policy()
                },
                ..Custom::new()
            },
            "acquire_timeout",
        ),
    ] {
        let error = trio::validate(&broken).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn the_audit_trail_must_have_room_for_the_hardened_cores_own_events() {
    // Targets too short for a module ID leave no room for the guard's switches, nor for
    // a person ID or a client ID.
    let short = Custom {
        audit: AuditPolicy {
            max_target_chars: MAX_MODULE_ID_CHARS - 1,
            ..TestProfile.audit_policy()
        },
        ..Custom::new()
    };
    let error = trio::validate(&short).unwrap_err();
    assert!(error.contains("guard.switch_module"), "{error}");
    assert!(error.contains("identity.sign_in"), "{error}");
    // Details too small for the longest switch reason.
    let reasons = Custom {
        guard: GuardPolicy {
            switches: Some(trio_guard::SwitchPolicy {
                max_reason_chars: TestProfile.audit_policy().max_detail_bytes,
                ..trio_guard::SwitchPolicy::for_tests()
            }),
            ..TestProfile.guard_policy()
        },
        ..Custom::new()
    };
    let error = trio::validate(&reasons).unwrap_err();
    assert!(error.contains("guard.switch_module"), "{error}");
    assert!(error.contains("max_detail_bytes"), "{error}");
}

#[tokio::test]
async fn a_body_over_the_profiles_limit_is_refused() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let max = TestProfile.service_policy().max_request_body_bytes;
    let large = trio
        .put(
            "/api/v1/trio/guard/limits",
            &ada,
            json!({"padding": "x".repeat(max)}),
        )
        .await;
    assert_eq!(
        large.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        large.body
    );
    assert_eq!(large.code(), "body_too_large");
}

#[tokio::test]
async fn hardened_refuses_a_profile_that_does_not_hold_together() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let broken = Custom {
        audit: AuditPolicy {
            max_detail_bytes: 0,
            ..TestProfile.audit_policy()
        },
        ..Custom::new()
    };
    let started = trio::hardened(
        &broken,
        application(GREETINGS_SQL),
        store.clone(),
        provider.config(PUBLIC_URL),
    )
    .await;
    match started {
        Err(StartError::Component { component, message }) => {
            assert_eq!(component, "profile");
            assert!(message.contains("max_detail_bytes"), "{message}");
        }
        other => panic!("expected a refused profile, got {:?}", other.err()),
    }
    // Nothing touched the database.
    let schemas: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE 'trio_%'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(schemas, 0);
}

#[tokio::test]
async fn without_limits_or_switches_only_sign_in_and_the_audit_trail_remain() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let bare = Custom {
        guard: GuardPolicy {
            limits: None,
            switches: None,
        },
        ..Custom::new()
    };
    let router = trio::hardened(
        &bare,
        application(GREETINGS_SQL),
        store.clone(),
        provider.config(PUBLIC_URL),
    )
    .await
    .unwrap();
    // Sign-in is still mandatory.
    let anonymous = Call::get("/api/v1/greetings").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    for _ in 0..30 {
        let sent = Call::new(Method::POST, "/api/v1/greetings")
            .header("cookie", &ada)
            .send(&router)
            .await;
        assert_eq!(sent.status, StatusCode::CREATED);
    }
    let limits = Call::get("/api/v1/trio/guard/limits")
        .header("cookie", &ada)
        .send(&router)
        .await;
    assert_eq!(limits.status, StatusCode::NOT_FOUND);
    let events = Call::get("/api/v1/trio/audit/events?action=greetings.send")
        .header("cookie", &ada)
        .send(&router)
        .await;
    assert_eq!(events.status, StatusCode::OK);
    assert_eq!(events.body.as_array().unwrap().len(), 30);
}

#[test]
fn the_command_explains_its_usage() {
    let profile = Custom::new();
    let read = environment(&[]);
    assert_eq!(
        trio::run(&profile, &arguments(&["--help"]), &read),
        ExitCode::SUCCESS
    );
    assert_eq!(
        trio::run(&profile, &arguments(&["--version"]), &read),
        ExitCode::SUCCESS
    );
    assert_eq!(
        trio::run(&profile, &arguments(&["launch"]), &read),
        ExitCode::from(2)
    );
    assert_eq!(trio::run(&profile, &[], &read), ExitCode::from(2));
    let usage = trio::usage(&profile);
    assert!(usage.starts_with("Acme on Trio"), "{usage}");
    for variable in [
        "ACME_OIDC_ISSUER",
        "ACME_OIDC_CLIENT_ID",
        "ACME_OIDC_CLIENT_SECRET",
        "ACME_ADMIN_GROUP",
        "ACME_DATABASE_URL",
        "ACME_DATABASE_MAX_CONNECTIONS",
        "ACME_BIND_ADDR",
        "ACME_PUBLIC_URL",
        "ACME_LOG",
    ] {
        assert!(usage.contains(variable), "{variable}: {usage}");
    }
}
