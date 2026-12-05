//! The whole service end to end: `trio::build` composing identity, the audit trail, and
//! the guard around a sample module, on the embedded adapter (and a few times on a fresh
//! PostgreSQL database) and an in-process OpenID Connect provider, with each hardening
//! option on or off, or keeping the components an application brings itself, and
//! resetting the modules' storage.
//! Other tests run the command a profile's `main` hands over to, with a made-up
//! environment.

use std::{
    collections::HashMap, io, net::SocketAddr, process::ExitCode, sync::Mutex, time::Duration,
};

use axum::{
    Json, Router,
    extract::{Query, Request},
    http::{Method, StatusCode, header::RETRY_AFTER},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use trio::{
    AssembleFuture, Assembly, Components, Config, ForwardedFor, Listen, PoolPolicy, Profile,
    RefusedRoles, ServicePolicy, SignIn, SignInConfig, SignInKind, Storage, StorageConfig,
    TrioComponents,
};
use trio_audit::{Audit, AuditPolicy, Change};
use trio_core::{
    Actor, ApiError, App, Catalog, ClientAddress, Component, MAX_MODULE_ID_CHARS, Module, Stage,
    StartError, Status, StorageError, is_public,
    testing::{Call, Reply, member},
};
use trio_embedded::{Embedded, EmbeddedPolicy};
use trio_guard::GuardPolicy;
use trio_identity::SessionPolicy;
use trio_identity::testing::{Account, FakeProvider, PUBLIC_URL, account};
use trio_postgres::{
    Postgres,
    testing::{self, TestDatabase},
};

/// Trio's components with OpenID Connect, every hardening option on, and the made-up
/// values of each component's test policy.
fn test_components() -> TrioComponents {
    let guard = GuardPolicy::for_tests();
    TrioComponents {
        sign_in: SignIn::oidc_for_tests(),
        sessions: SessionPolicy::for_tests(),
        audit: Some(AuditPolicy::for_tests()),
        limits: guard.limits,
        switches: guard.switches,
        lockdown: guard.lockdown,
    }
}

/// The sign-in configuration of `provider`.
fn signing_in(provider: &FakeProvider) -> Option<SignInConfig> {
    Some(SignInConfig::OpenIdConnect(provider.config(PUBLIC_URL)))
}

/// A profile for these tests alone, with every hardening option on and made-up values
/// from each component's test policy. The values are not a recommendation; an application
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

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(App::new()) })
    }

    fn storage(&self) -> Storage {
        Storage::Embedded(EmbeddedPolicy::for_tests())
    }

    fn components(&self) -> Components {
        Components::Trio(test_components())
    }

    fn service_policy(&self) -> ServicePolicy {
        ServicePolicy {
            max_request_body_bytes: 3_210,
            listen: Listen::AnyAddress,
            forwarded_for: ForwardedFor::TrustedProxies,
        }
    }
}

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello and keeps the greetings it was sent.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

const GREETINGS_TABLE: &str = "greetings.greetings";

const GREETINGS_SQL: &str = "CREATE TABLE greetings (text text NOT NULL);";

/// The change a greeting records.
fn greeting() -> Change<'static> {
    Change {
        action: "greetings.send",
        target: Some("hello"),
        detail: json!({}),
    }
}

// The module reaches its records the way every module does under `serve`: through its
// adapter's extractor, from the store Trio attaches to each request, with
// no store of its own.
async fn list(embedded: Embedded) -> Result<Json<Value>, ApiError> {
    let read = embedded.read().map_err(ApiError::storage)?;
    let texts: Vec<(String, String)> = read
        .entries(GREETINGS_TABLE, "")
        .map_err(ApiError::storage)?;
    let texts: Vec<String> = texts.into_iter().map(|(_, text)| text).collect();
    Ok(Json(json!({"greetings": texts})))
}

/// Stores a greeting and its audit record in one transaction; `?fail` rolls both back.
async fn send(
    embedded: Embedded,
    audit: Audit,
    actor: Actor,
    ClientAddress(address): ClientAddress,
    Query(query): Query<HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = embedded.write().await.map_err(ApiError::storage)?;
    let sent = transaction
        .entries::<String>(GREETINGS_TABLE, "")
        .map_err(ApiError::storage)?
        .len();
    transaction
        .put(GREETINGS_TABLE, &format!("{sent:06}"), &"hello")
        .map_err(ApiError::storage)?;
    audit
        .record(&mut transaction, &actor, address, greeting())
        .await
        .map_err(ApiError::storage)?;
    if query.contains_key("fail") {
        return Err(ApiError::conflict("greeting_refused", "Not this one."));
    }
    transaction.commit().await.map_err(ApiError::storage)?;
    Ok(StatusCode::CREATED)
}

async fn slow() -> StatusCode {
    tokio::time::sleep(Duration::from_secs(3)).await;
    StatusCode::NO_CONTENT
}

/// The greetings module on the embedded adapter, with its table.
fn application() -> App {
    let routes = Router::new()
        .route("/", get(list).post(send))
        .route("/slow", get(slow));
    App::new()
        .module(GREETINGS, routes)
        .embedded_tables("greetings", &["greetings"])
}

async fn list_in_postgres(postgres: Postgres) -> Result<Json<Value>, ApiError> {
    let texts: Vec<String> =
        trio_postgres::sqlx::query_scalar("SELECT text FROM greetings.greetings")
            .fetch_all(postgres.pool())
            .await
            .map_err(ApiError::storage)?;
    Ok(Json(json!({"greetings": texts})))
}

async fn send_in_postgres(
    postgres: Postgres,
    audit: Audit,
    actor: Actor,
    ClientAddress(address): ClientAddress,
) -> Result<StatusCode, ApiError> {
    let mut transaction = postgres.begin().await.map_err(ApiError::storage)?;
    trio_postgres::sqlx::query("INSERT INTO greetings.greetings (text) VALUES ('hello')")
        .execute(&mut *transaction)
        .await
        .map_err(ApiError::storage)?;
    audit
        .record(&mut transaction, &actor, address, greeting())
        .await
        .map_err(ApiError::storage)?;
    transaction.commit().await.map_err(ApiError::storage)?;
    Ok(StatusCode::CREATED)
}

/// The greetings module on PostgreSQL, with its schema created from `sql`.
fn postgres_application(sql: &'static str) -> App {
    let routes = Router::new().route("/", get(list_in_postgres).post(send_in_postgres));
    App::new()
        .module(GREETINGS, routes)
        .postgres_sql("greetings", sql)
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
    store: Embedded,
}

async fn trio() -> Trio {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &TestProfile,
        application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    Trio {
        router,
        provider,
        store,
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

    // A member is no administrator of Trio.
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
async fn restarting_keeps_the_records_and_the_sessions() {
    let trio = trio().await;
    let ben = trio.sign_in(&ben()).await;
    trio.call(Method::POST, "/api/v1/greetings", &ben, None)
        .await;

    // A restarted process on the same storage keeps the records and the session.
    let restarted = trio::build(
        &TestProfile,
        application(),
        trio.store.store(),
        signing_in(&trio.provider),
    )
    .await
    .unwrap();
    let listed = Call::get("/api/v1/greetings")
        .header("cookie", &ben)
        .send(&restarted)
        .await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));

    // The embedded adapter keeps no SQL, so a module that brings only SQL is refused.
    let sql_only = trio::build(
        &TestProfile,
        postgres_application(GREETINGS_SQL),
        trio.store.store(),
        signing_in(&trio.provider),
    )
    .await;
    match sql_only {
        Err(StartError::Storage(StorageError::Unsupported(message))) => assert_eq!(
            message,
            "schema greetings declares no tables, which the embedded adapter keeps; a module \
             declares its tables with App::embedded_tables"
        ),
        other => panic!("expected the SQL to be refused, got {:?}", other.err()),
    }
}

#[tokio::test]
async fn on_postgresql_restarting_is_idempotent_and_changed_sql_is_refused() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let started = || async {
        trio::build(
            &TestProfile,
            postgres_application(GREETINGS_SQL),
            store.clone(),
            signing_in(&provider),
        )
        .await
        .unwrap()
    };
    let router = started().await;
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let sent = Call::new(Method::POST, "/api/v1/greetings")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);

    // A restarted process on the same database keeps the records and the session.
    let restarted = started().await;
    let listed = Call::get("/api/v1/greetings")
        .header("cookie", &ben)
        .send(&restarted)
        .await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));
    let ada = provider.sign_in(&restarted, &ada()).await.unwrap();
    let events = Call::get("/api/v1/trio/audit/events?action=greetings.send")
        .header("cookie", &ada)
        .send(&restarted)
        .await;
    assert_eq!(events.body.as_array().unwrap().len(), 1, "{}", events.body);

    let changed = trio::build(
        &TestProfile,
        postgres_application("CREATE TABLE greetings (body text NOT NULL);"),
        store.clone(),
        signing_in(&provider),
    )
    .await;
    match changed {
        Err(StartError::Storage(error @ StorageError::Mismatch { .. })) => assert_eq!(
            error.to_string(),
            "schema greetings in the storage was made from a different declaration than the one \
             the application brings; Trio is pre-alpha and has no migrations, so start again \
             with new storage"
        ),
        other => panic!("expected a mismatch, got {:?}", other.err()),
    }
}

/// Sends a greeting as the person signed in with `cookie`, resets the modules' storage
/// through `store`, and checks that the greetings are gone while Trio's records stay:
/// the session, the audit trail, and lockdown. A restart on the same store follows.
async fn reset_keeps_trios_records(
    provider: &FakeProvider,
    store: &trio_core::Store,
    app: impl Fn() -> App,
) {
    let router = trio::build(&TestProfile, app(), store.clone(), signing_in(provider))
        .await
        .unwrap();
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    let call = |method: Method, path: &str| Call::new(method, path).header("cookie", &ada);
    let sent = call(Method::POST, "/api/v1/greetings").send(&router).await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);
    let listed = call(Method::GET, "/api/v1/greetings").send(&router).await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));
    assert_eq!(store.resettable(), ["greetings"]);

    store.reset().await.unwrap();

    // The module's records are gone, and Trio's stay: the same session still signs in,
    // the greeting's audit event remains, and lockdown reads.
    let listed = call(Method::GET, "/api/v1/greetings").send(&router).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body, json!({"greetings": []}));
    let events = call(
        Method::GET,
        "/api/v1/trio/audit/events?action=greetings.send",
    )
    .send(&router)
    .await;
    assert_eq!(events.body.as_array().unwrap().len(), 1, "{}", events.body);
    let lockdown = call(Method::GET, "/api/v1/trio/guard/lockdown")
        .send(&router)
        .await;
    assert_eq!(lockdown.status, StatusCode::OK, "{}", lockdown.body);
    // The module keeps working.
    let sent = call(Method::POST, "/api/v1/greetings").send(&router).await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);

    // A restart on the same store succeeds and keeps the records and the session.
    let restarted = trio::build(&TestProfile, app(), store.clone(), signing_in(provider))
        .await
        .unwrap();
    let listed = call(Method::GET, "/api/v1/greetings")
        .send(&restarted)
        .await;
    assert_eq!(listed.body, json!({"greetings": ["hello"]}));
    assert_eq!(store.resettable(), ["greetings"]);
}

#[tokio::test]
async fn resetting_empties_the_modules_and_keeps_trios_records() {
    let provider = FakeProvider::start().await;
    let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    // The store handed to trio::build remembers the modules' schemas; one made anew
    // from the adapter remembers nothing.
    let store = embedded.store();
    reset_keeps_trios_records(&provider, &store, application).await;
    assert!(embedded.store().resettable().is_empty());
    assert_eq!(
        embedded.declared(),
        std::collections::BTreeMap::from([("greetings".to_owned(), vec!["greetings".to_owned()])])
    );
}

#[tokio::test]
async fn on_postgresql_resetting_keeps_trios_records() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    reset_keeps_trios_records(&provider, &postgres.store(), || {
        postgres_application(GREETINGS_SQL)
    })
    .await;
    assert_eq!(
        testing::schemas(postgres.pool()).await,
        ["greetings", "trio_audit", "trio_guard", "trio_identity"]
    );
}

const OWNERS: Module = Module {
    id: "owners",
    name: "Owners",
    summary: "Keeps who owns the notes.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/owners"),
};

const NOTES: Module = Module {
    id: "notes",
    name: "Notes",
    summary: "Keeps notes, each with its owner.",
    status: Status::Active,
    requirements: &[],
    requires: &["owners"],
    api_prefix: Some("/api/v1/notes"),
};

/// Routes that answer with a module's ID at its prefix.
fn routes_of(module: Module) -> Router {
    Router::new().route("/", get(move || async move { module.id }))
}

#[tokio::test]
async fn trio_starts_with_no_modules() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &TestProfile,
        App::new(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let live = Call::get("/health/live").send(&router).await;
    assert_eq!(live.status, StatusCode::OK);
    assert_eq!(live.body, json!({"status": "live"}));
    let anonymous = Call::get("/api/v1/modules").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.code(), "unauthenticated");
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let catalog = Call::get("/api/v1/modules")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(catalog.status, StatusCode::OK, "{}", catalog.body);
    assert_eq!(catalog.body, json!([]));

    // Trio keeps its own records, and nothing else: no module declared a table.
    let tables = store.table_names();
    assert!(!tables.is_empty());
    assert!(
        tables.iter().all(|table| table.starts_with("trio_")),
        "{tables:?}"
    );
    assert!(store.declared().is_empty());
}

#[tokio::test]
async fn on_postgresql_trio_starts_with_no_modules() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let router = trio::build(
        &TestProfile,
        App::new(),
        postgres.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let catalog = Call::get("/api/v1/modules")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(catalog.body, json!([]));
    assert_eq!(
        testing::schemas(postgres.pool()).await,
        ["trio_audit", "trio_guard", "trio_identity"]
    );
}

#[tokio::test]
async fn on_postgresql_a_refused_role_stops_the_open_in_its_own_words() {
    let database = TestDatabase::new().await;
    let (rolsuper, rolbypassrls): (bool, bool) = trio_postgres::sqlx::query_as(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(database.postgres().await.pool())
    .await
    .unwrap();
    let storage = Storage::Postgres(PoolPolicy {
        refused_roles: RefusedRoles {
            superuser: true,
            bypass_row_level_security: true,
        },
        ..PoolPolicy::for_tests()
    });
    let config = StorageConfig::Postgres {
        options: Box::new(database.options()),
        max_connections: 2,
    };
    let opened = config.open(&storage).await;
    // The test role decides which branch runs: CI connects as a superuser, and a local
    // ordinary role is not refused.
    if rolsuper || rolbypassrls {
        let error = opened.unwrap_err().to_string();
        assert!(error.starts_with("the database role "), "{error}");
        assert!(
            error.contains("which bypasses row-level security; the profile refuses it"),
            "{error}"
        );
    } else {
        assert_eq!(opened.unwrap().name(), "PostgreSQL");
    }
}

#[tokio::test]
async fn a_missing_required_module_stops_the_start() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let started = trio::build(
        &TestProfile,
        App::new().module(NOTES, routes_of(NOTES)),
        store.store(),
        signing_in(&provider),
    )
    .await;
    match started {
        Err(StartError::App(error)) => assert_eq!(
            error.problems,
            ["module notes requires module owners, which the application does not have"]
        ),
        other => panic!("expected the modules to be refused, got {:?}", other.err()),
    }
    // Nothing was applied, and no component started.
    assert!(store.table_names().is_empty(), "{:?}", store.table_names());
}

#[tokio::test]
async fn a_cycle_of_requirements_stops_the_start() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let owners = Module {
        requires: &["notes"],
        ..OWNERS
    };
    let started = trio::build(
        &TestProfile,
        App::new()
            .module(NOTES, routes_of(NOTES))
            .module(owners, routes_of(owners)),
        store.store(),
        signing_in(&provider),
    )
    .await;
    match started {
        Err(StartError::App(error)) => assert_eq!(
            error.problems,
            ["modules require each other in a cycle: notes -> owners -> notes"]
        ),
        other => panic!("expected the modules to be refused, got {:?}", other.err()),
    }
    // Nothing was applied, and no component started.
    assert!(store.table_names().is_empty(), "{:?}", store.table_names());
}

#[tokio::test]
async fn on_postgresql_schemas_follow_the_modules_dependencies() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    // Notes come first in the catalog, but their table refers to the owners' table, so
    // the start succeeds only if the owners' schema is created first.
    let app = App::new()
        .module(NOTES, routes_of(NOTES))
        .module(OWNERS, routes_of(OWNERS))
        .postgres_sql(
            "notes",
            "CREATE TABLE notes (\
                text text NOT NULL, \
                owner_id text NOT NULL REFERENCES owners.owners (owner_id)\
            );",
        )
        .postgres_sql("owners", "CREATE TABLE owners (owner_id text PRIMARY KEY);");
    let router = trio::build(&TestProfile, app, postgres.store(), signing_in(&provider))
        .await
        .unwrap();
    assert_eq!(
        testing::schemas(postgres.pool()).await,
        [
            "notes",
            "owners",
            "trio_audit",
            "trio_guard",
            "trio_identity"
        ]
    );
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let catalog = Call::get("/api/v1/modules")
        .header("cookie", &ben)
        .send(&router)
        .await;
    let ids: Vec<&str> = catalog
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|module| module["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["notes", "owners"]);
    assert_eq!(catalog.body[0]["requires"], json!(["owners"]));
    assert_eq!(catalog.body[1]["requires"], json!([]));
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
    // Without the storage, any credential check would fail; the liveness check does
    // not make one, however many forged cookies or stray headers it is sent.
    trio.store.break_storage();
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
    // The same forged cookie anywhere else does reach the storage.
    let elsewhere = trio
        .get("/api/v1/trio/identity/me", "trio_session=forged")
        .await;
    assert_eq!(elsewhere.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A profile whose policies are the test profile's, unless replaced.
struct Custom {
    prefix: &'static str,
    storage: Storage,
    sign_in: SignIn,
    audit: Option<AuditPolicy>,
    session: SessionPolicy,
    guard: GuardPolicy,
    service: ServicePolicy,
}

impl Custom {
    fn new() -> Custom {
        Custom {
            prefix: "ACME",
            storage: Storage::Embedded(EmbeddedPolicy::for_tests()),
            sign_in: SignIn::oidc_for_tests(),
            audit: Some(AuditPolicy::for_tests()),
            session: SessionPolicy::for_tests(),
            guard: GuardPolicy::for_tests(),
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

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(application()) })
    }

    fn storage(&self) -> Storage {
        self.storage.clone()
    }

    fn components(&self) -> Components {
        Components::Trio(TrioComponents {
            sign_in: self.sign_in.clone(),
            sessions: self.session.clone(),
            audit: self.audit.clone(),
            limits: self.guard.limits.clone(),
            switches: self.guard.switches.clone(),
            lockdown: self.guard.lockdown.clone(),
        })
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

/// The OpenID Connect variables of the `ACME` prefix.
const OIDC: [(&str, &str); 5] = [
    ("ACME_OIDC_ISSUER", "http://127.0.0.1:1/realms/acme"),
    ("ACME_OIDC_CLIENT_ID", "acme"),
    ("ACME_OIDC_CLIENT_SECRET", "acme-secret"),
    ("ACME_ADMIN_GROUP", "acme-administrators"),
    ("ACME_PUBLIC_URL", "http://127.0.0.1:1"),
];

#[test]
fn the_command_refuses_to_serve_without_an_issuer() {
    let read = environment(&[
        ("ACME_DATABASE_FILE", "/var/lib/acme/records.redb"),
        ("ACME_BIND_ADDR", "127.0.0.1:0"),
        ("ACME_LOG", "warn"),
    ]);
    let error = Config::from_variables(&Custom::new(), &read).unwrap_err();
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
fn the_command_refuses_to_serve_without_its_storage_or_an_address() {
    let url = ("ACME_DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio");
    let pool = ("ACME_DATABASE_MAX_CONNECTIONS", "2");
    let bind = ("ACME_BIND_ADDR", "127.0.0.1:0");
    let log = ("ACME_LOG", "warn");
    let with = |rest: &[(&'static str, &'static str)]| {
        let mut variables = OIDC.to_vec();
        variables.extend_from_slice(rest);
        environment(&variables)
    };
    let postgres = Custom {
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        ..Custom::new()
    };
    for (variables, missing) in [
        (vec![pool, bind, log], "ACME_DATABASE_URL"),
        (vec![url, bind, log], "ACME_DATABASE_MAX_CONNECTIONS"),
        (vec![url, pool, log], "ACME_BIND_ADDR"),
        (vec![url, pool, bind], "ACME_LOG"),
        (
            vec![url, ("ACME_DATABASE_MAX_CONNECTIONS", "0"), bind, log],
            "ACME_DATABASE_MAX_CONNECTIONS",
        ),
        (
            vec![("ACME_DATABASE_URL", "not a url"), pool, bind, log],
            "ACME_DATABASE_URL",
        ),
        (vec![url, pool, bind, ("ACME_LOG", "[")], "ACME_LOG"),
    ] {
        let error = Config::from_variables(&postgres, &with(&variables)).unwrap_err();
        assert!(error.to_string().contains(missing), "{missing}: {error}");
    }
    let config = Config::from_variables(&postgres, &with(&[url, pool, bind, log])).unwrap();
    assert!(
        matches!(
            config.storage,
            StorageConfig::Postgres {
                max_connections: 2,
                ..
            }
        ),
        "{config:?}"
    );
    assert!(
        matches!(&config.sign_in, Some(SignInConfig::OpenIdConnect(oidc)) if oidc.client_id == "acme"),
        "{config:?}"
    );
    assert_eq!(config.bind.to_string(), "127.0.0.1:0");
    assert_eq!(config.log, "warn");

    // The embedded adapter reads the file instead, and no database URL.
    let file = ("ACME_DATABASE_FILE", "/var/lib/acme/records.redb");
    let error = Config::from_variables(&Custom::new(), &with(&[url, pool, bind, log])).unwrap_err();
    assert!(error.to_string().contains("ACME_DATABASE_FILE"), "{error}");
    let config = Config::from_variables(&Custom::new(), &with(&[file, bind, log])).unwrap();
    match config.storage {
        StorageConfig::Embedded { file } => {
            assert_eq!(file.to_str(), Some("/var/lib/acme/records.redb"));
        }
        other => panic!("expected the embedded adapter, got {other:?}"),
    }

    // Local accounts read the public address alone, and none of the provider's
    // variables.
    let local = Custom {
        sign_in: SignIn::local_for_tests(),
        ..Custom::new()
    };
    let error = Config::from_variables(&local, &environment(&[file, bind, log])).unwrap_err();
    assert!(
        error.to_string().starts_with("set ACME_PUBLIC_URL to"),
        "{error}"
    );
    let config = Config::from_variables(
        &local,
        &environment(&[("ACME_PUBLIC_URL", "https://acme.test/"), file, bind, log]),
    )
    .unwrap();
    match config.sign_in {
        Some(SignInConfig::LocalAccounts(local)) => {
            assert_eq!(local.public_url, "https://acme.test");
        }
        other => panic!("expected local accounts, got {other:?}"),
    }

    // An application that brings its own components reads no sign-in variable.
    let config = Config::from_variables(
        &OwnCore(None),
        &environment(&[
            ("OWN_CORE_DATABASE_FILE", "/var/lib/own/records.redb"),
            ("OWN_CORE_BIND_ADDR", "127.0.0.1:0"),
            ("OWN_CORE_LOG", "warn"),
        ]),
    )
    .unwrap();
    assert!(config.sign_in.is_none());
}

#[test]
fn a_profile_may_refuse_the_trusted_proxies_and_hide_them_from_the_help() {
    let file = ("ACME_DATABASE_FILE", "/var/lib/acme/records.redb");
    let bind = ("ACME_BIND_ADDR", "127.0.0.1:0");
    let log = ("ACME_LOG", "warn");
    let proxies = ("ACME_TRUSTED_PROXIES", "10.0.0.1");
    let mut variables = OIDC.to_vec();
    variables.extend([file, bind, log, proxies]);
    let believing = Custom::new();
    let config = Config::from_variables(&believing, &environment(&variables)).unwrap();
    assert_ne!(config.trusted_proxies, trio_core::TrustedProxies::default());
    assert!(trio::usage(&believing).contains("ACME_TRUSTED_PROXIES"));
    let refusing = Custom {
        service: ServicePolicy {
            forwarded_for: ForwardedFor::Refused,
            ..TestProfile.service_policy()
        },
        ..Custom::new()
    };
    let error = Config::from_variables(&refusing, &environment(&variables)).unwrap_err();
    assert!(
        error.to_string().starts_with("ACME_TRUSTED_PROXIES is set"),
        "{error}"
    );
    let error = trio::serve(&refusing, &environment(&variables)).unwrap_err();
    assert!(
        error.to_string().contains("ACME_TRUSTED_PROXIES"),
        "{error}"
    );
    assert!(!trio::usage(&refusing).contains("TRUSTED_PROXIES"));
    // Unset, it is no matter.
    variables.pop();
    let config = Config::from_variables(&refusing, &environment(&variables)).unwrap();
    assert_eq!(config.trusted_proxies, trio_core::TrustedProxies::default());
}

#[test]
fn a_profile_that_does_not_hold_together_serves_nothing() {
    let broken = Custom {
        session: SessionPolicy {
            idle_timeout: Duration::ZERO,
            ..SessionPolicy::for_tests()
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
                storage: Storage::Postgres(PoolPolicy {
                    acquire_timeout: Duration::ZERO,
                    ..PoolPolicy::for_tests()
                }),
                ..Custom::new()
            },
            "acquire_timeout",
        ),
        (
            Custom {
                storage: Storage::Embedded(EmbeddedPolicy {
                    write_wait_timeout: Duration::ZERO,
                }),
                ..Custom::new()
            },
            "write_wait_timeout",
        ),
    ] {
        let error = trio::validate(&broken).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn the_audit_trail_must_have_room_for_trios_own_events() {
    // Targets too short for a module ID leave no room for the guard's switches, nor for
    // a person ID or a client ID.
    let short = Custom {
        audit: Some(AuditPolicy {
            max_target_chars: MAX_MODULE_ID_CHARS - 1,
            ..AuditPolicy::for_tests()
        }),
        ..Custom::new()
    };
    let error = trio::validate(&short).unwrap_err();
    assert!(error.contains("guard.switch_module"), "{error}");
    assert!(error.contains("identity.sign_in"), "{error}");
    // Details too small for the longest switch reason.
    let reasons = Custom {
        guard: GuardPolicy {
            switches: Some(trio_guard::SwitchPolicy {
                max_reason_chars: AuditPolicy::for_tests().max_detail_bytes,
                ..trio_guard::SwitchPolicy::for_tests()
            }),
            ..GuardPolicy::for_tests()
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
async fn build_refuses_a_profile_that_does_not_hold_together() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let broken = Custom {
        audit: Some(AuditPolicy {
            max_detail_bytes: 0,
            ..AuditPolicy::for_tests()
        }),
        ..Custom::new()
    };
    let started = trio::build(&broken, application(), store.store(), signing_in(&provider)).await;
    match started {
        Err(StartError::Component { component, message }) => {
            assert_eq!(component, "profile");
            assert!(message.contains("max_detail_bytes"), "{message}");
        }
        other => panic!("expected a refused profile, got {:?}", other.err()),
    }
    // Nothing touched the storage.
    assert!(trio_tables(&store).is_empty());
}

#[tokio::test]
async fn without_limits_or_switches_only_sign_in_and_the_audit_trail_remain() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let bare = Custom {
        guard: GuardPolicy {
            limits: None,
            switches: None,
            lockdown: None,
        },
        ..Custom::new()
    };
    let router = trio::build(&bare, application(), store.store(), signing_in(&provider))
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
        "ACME_DATABASE_FILE",
        "ACME_BIND_ADDR",
        "ACME_PUBLIC_URL",
        "ACME_LOG",
    ] {
        assert!(usage.contains(variable), "{variable}: {usage}");
    }
    // The help lists the variables of the storage the profile chose, and no others.
    assert!(!usage.contains("ACME_DATABASE_URL"), "{usage}");
    let postgres = Custom {
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        ..Custom::new()
    };
    let usage = trio::usage(&postgres);
    for variable in ["ACME_DATABASE_URL", "ACME_DATABASE_MAX_CONNECTIONS"] {
        assert!(usage.contains(variable), "{variable}: {usage}");
    }
    assert!(!usage.contains("ACME_DATABASE_FILE"), "{usage}");
}

/// The header the made-up sign-in below trusts: the ID of the member acting.
const MADE_UP_PERSON: &str = "x-made-up-person";

/// A component for these tests alone, standing in for an application's own sign-in: it
/// trusts the `x-made-up-person` header and answers 401 without it, except on public
/// paths.
struct HeaderAuthentication;

impl Component for HeaderAuthentication {
    fn name(&self) -> &'static str {
        "header-authentication"
    }

    fn stages(&self) -> &'static [Stage] {
        &[Stage::Authentication]
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        match stage {
            Stage::Authentication => router.layer(middleware::from_fn(header_authenticate)),
            _ => router,
        }
    }
}

async fn header_authenticate(mut request: Request, next: Next) -> Response {
    let person = request
        .headers()
        .get(MADE_UP_PERSON)
        .and_then(|value| value.to_str().ok())
        .map(member);
    match person {
        Some(actor) => {
            request.extensions_mut().insert(actor);
        }
        None if is_public(request.uri().path()) => {}
        None => return ApiError::unauthenticated().into_response(),
    }
    next.run(request).await
}

/// A profile whose application brings its own components, and asks Trio to read the
/// configuration of this way of signing in, if any.
struct OwnCore(Option<SignInKind>);

impl Profile for OwnCore {
    fn name(&self) -> &str {
        "Own core"
    }

    fn env_prefix(&self) -> &str {
        "OWN_CORE"
    }

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(application().component(HeaderAuthentication)) })
    }

    fn storage(&self) -> Storage {
        Storage::Embedded(EmbeddedPolicy::for_tests())
    }

    fn components(&self) -> Components {
        Components::Application { sign_in: self.0 }
    }

    fn service_policy(&self) -> ServicePolicy {
        TestProfile.service_policy()
    }
}

/// The tables of Trio's own components in `store`. `trio_storage.schemas`, which
/// records the modules' declared tables, is not one of them.
fn trio_tables(store: &Embedded) -> Vec<String> {
    store
        .table_names()
        .into_iter()
        .filter(|name| name.starts_with("trio_") && !name.starts_with("trio_storage."))
        .collect()
}

/// What a profile assembles, handed a store, no sign-in configuration, and a made-up
/// address.
async fn assembled<P: Profile>(profile: &P, store: &Embedded) -> App {
    let assembly = Assembly::new(store.store(), None, "127.0.0.1:1".parse().unwrap());
    profile.assemble(&assembly).await.unwrap()
}

fn fallback() -> axum::routing::MethodRouter {
    get(|| async { "the application's fallback" })
}

#[tokio::test]
async fn an_application_may_bring_its_own_components() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let app = assembled(&OwnCore(None), &store)
        .await
        .fallback_service(fallback());
    let router = trio::build(&OwnCore(None), app, store.store(), None)
        .await
        .unwrap();

    // Its own sign-in decides who is served.
    let anonymous = Call::get("/api/v1/greetings").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let listed = Call::get("/api/v1/greetings")
        .header(MADE_UP_PERSON, "ben")
        .send(&router)
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body, json!({"greetings": []}));
    let catalog = Call::get("/api/v1/modules")
        .header(MADE_UP_PERSON, "ben")
        .send(&router)
        .await;
    assert_eq!(catalog.body[0]["id"], "greetings");
    assert_eq!(
        Call::get("/health/live").send(&router).await.status,
        StatusCode::OK
    );

    // The fallback answers unclaimed paths, outside Trio's prefixes, to whom the
    // application's sign-in lets through.
    let page = Call::get("/reports/weekly")
        .header(MADE_UP_PERSON, "ben")
        .send(&router)
        .await;
    assert_eq!(page.body, json!("the application's fallback"));
    let refused = Call::get("/reports/weekly").send(&router).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    for path in ["/auth/x", "/health/x", "/api/v1/trio/x"] {
        let reply = Call::get(path)
            .header(MADE_UP_PERSON, "ben")
            .send(&router)
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.code(), "not_found", "{path}");
    }

    // Trio built none of its engines, so none of their tables exist.
    assert!(trio_tables(&store).is_empty());
    // Trio's identity endpoints are not there either.
    let me = Call::get("/api/v1/trio/identity/me")
        .header(MADE_UP_PERSON, "ben")
        .send(&router)
        .await;
    assert_eq!(me.status, StatusCode::NOT_FOUND);
}

#[test]
fn an_application_with_its_own_components_may_have_trio_read_its_sign_in() {
    let oidc = [
        ("OWN_CORE_OIDC_ISSUER", "http://127.0.0.1:1/realms/own"),
        ("OWN_CORE_OIDC_CLIENT_ID", "own"),
        ("OWN_CORE_OIDC_CLIENT_SECRET", "own-secret"),
        ("OWN_CORE_ADMIN_GROUP", "own-administrators"),
        ("OWN_CORE_PUBLIC_URL", "http://127.0.0.1:1"),
    ];
    let rest = [
        ("OWN_CORE_DATABASE_FILE", "/var/lib/own/records.redb"),
        ("OWN_CORE_BIND_ADDR", "127.0.0.1:0"),
        ("OWN_CORE_LOG", "warn"),
    ];
    let reads_oidc = OwnCore(Some(SignInKind::OpenIdConnect));

    // Trio reads, checks, and lists the variables of the way the application names.
    let usage = trio::usage(&reads_oidc);
    for (variable, _) in oidc {
        assert!(usage.contains(variable), "{variable}: {usage}");
    }
    assert!(!usage.contains("add-administrator"), "{usage}");
    let error = Config::from_variables(&reads_oidc, &environment(&rest)).unwrap_err();
    assert!(
        error.to_string().contains("OWN_CORE_OIDC_ISSUER"),
        "{error}"
    );
    let error = trio::serve(&reads_oidc, &environment(&rest)).unwrap_err();
    assert!(
        error.to_string().contains("OWN_CORE_OIDC_ISSUER"),
        "{error}"
    );
    let mut variables = oidc.to_vec();
    variables.extend(rest);
    let config = Config::from_variables(&reads_oidc, &environment(&variables)).unwrap();
    match config.sign_in {
        Some(SignInConfig::OpenIdConnect(oidc)) => {
            assert_eq!(oidc.client_id, "own");
            assert_eq!(oidc.admin_group, "own-administrators");
        }
        other => panic!("expected the OpenID Connect configuration, got {other:?}"),
    }
    let reads_local = OwnCore(Some(SignInKind::LocalAccounts));
    let config = Config::from_variables(&reads_local, &environment(&variables)).unwrap();
    assert!(matches!(
        config.sign_in,
        Some(SignInConfig::LocalAccounts(_))
    ));

    // Without a way, Trio reads and lists none of the sign-in variables.
    let usage = trio::usage(&OwnCore(None));
    for (variable, _) in oidc {
        assert!(!usage.contains(variable), "{variable}: {usage}");
    }
    let config = Config::from_variables(&OwnCore(None), &environment(&rest)).unwrap();
    assert!(config.sign_in.is_none());
    // Trio keeps no accounts for an application that signs people in itself.
    let refused = trio::add_administrator(
        &reads_local,
        "ada",
        "Ada",
        "a long password".to_owned(),
        &environment(&variables),
    )
    .unwrap_err();
    assert!(
        refused.to_string().contains("its own components"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_application_core_without_sign_in_serves_nothing() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let started = trio::build(&OwnCore(None), application(), store.store(), None).await;
    match started {
        Err(StartError::App(error)) => assert!(
            error.to_string().contains("authenticates requests"),
            "{error}"
        ),
        other => panic!("expected a refused application, got {:?}", other.err()),
    }
}

#[tokio::test]
async fn trios_engines_do_not_mix_with_an_applications_own_components() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let started = trio::build(
        &TestProfile,
        application().component(HeaderAuthentication),
        store.store(),
        signing_in(&provider),
    )
    .await;
    match started {
        Err(StartError::Component { component, message }) => {
            assert_eq!(component, "profile");
            assert!(message.contains("Components::Application"), "{message}");
        }
        other => panic!("expected a refused application, got {:?}", other.err()),
    }
    assert!(trio_tables(&store).is_empty());
}

#[tokio::test]
async fn with_trios_engines_the_fallback_is_behind_sign_in() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &TestProfile,
        application().fallback_service(fallback()),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let anonymous = Call::get("/reports/weekly").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.code(), "unauthenticated");
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let page = Call::get("/reports/weekly")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(page.body, json!("the application's fallback"));
    for path in ["/auth/x", "/health/x", "/api/v1/trio/x"] {
        let reply = Call::get(path).header("cookie", &ben).send(&router).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.code(), "not_found", "{path}");
    }
    let tables = trio_tables(&store);
    for engine in ["trio_audit.", "trio_guard.", "trio_identity."] {
        assert!(
            tables.iter().any(|table| table.starts_with(engine)),
            "{engine}: {tables:?}"
        );
    }
}

/// What a profile saw when it assembled its application: whether the store answered,
/// the issuer, and the address.
type Seen = (bool, String, SocketAddr);

/// A profile that records what it was handed, then refuses to assemble.
struct Refusing {
    seen: Mutex<Option<Seen>>,
}

impl Profile for Refusing {
    fn name(&self) -> &str {
        "Refusing"
    }

    fn env_prefix(&self) -> &str {
        "REFUSING"
    }

    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async move {
            let answered = assembly
                .store()
                .adapter::<Embedded>()
                .is_some_and(|embedded| embedded.read().is_ok());
            let issuer = match assembly.sign_in() {
                Some(SignInConfig::OpenIdConnect(config)) => config.issuer.clone(),
                other => panic!("expected OpenID Connect, got {other:?}"),
            };
            *self.seen.lock().unwrap() = Some((answered, issuer, assembly.address()));
            Err("the made-up records could not be loaded".to_owned())
        })
    }

    fn storage(&self) -> Storage {
        Storage::Embedded(EmbeddedPolicy::for_tests())
    }

    fn components(&self) -> Components {
        TestProfile.components()
    }

    fn service_policy(&self) -> ServicePolicy {
        TestProfile.service_policy()
    }
}

/// The environment of a service with this prefix, the storage variables `storage`
/// (named without the prefix), and this bind address.
fn service_environment(
    prefix: &str,
    storage: &[(&str, &str)],
    bind: &str,
) -> impl Fn(&str) -> io::Result<Option<String>> + use<> {
    let variables: Vec<(String, String)> = [
        ("OIDC_ISSUER", "http://127.0.0.1:1/realms/made-up"),
        ("OIDC_CLIENT_ID", "made-up"),
        ("OIDC_CLIENT_SECRET", "made-up-secret"),
        ("ADMIN_GROUP", "made-up-administrators"),
        ("PUBLIC_URL", "http://127.0.0.1:1"),
        ("BIND_ADDR", bind),
        ("LOG", "warn"),
    ]
    .iter()
    .chain(storage)
    .map(|(name, value)| (format!("{prefix}_{name}"), (*value).to_owned()))
    .collect();
    let variables: Vec<(&str, &str)> = variables
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    environment(&variables)
}

/// Set in the copy of the test process that
/// [`the_profile_assembles_on_the_started_service_and_may_refuse`] starts to watch its
/// standard output.
const REFUSING_CHILD_VARIABLE: &str = "TRIO_TEST_REFUSING_CHILD";

#[test]
fn the_profile_assembles_on_the_started_service_and_may_refuse() {
    if std::env::var_os(REFUSING_CHILD_VARIABLE).is_some() {
        assembly_refusal_stops_the_start();
        return;
    }
    // Run the start in a copy of this test process, so its standard output can show
    // that no banner was printed.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "the_profile_assembles_on_the_started_service_and_may_refuse",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(REFUSING_CHILD_VARIABLE, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    assert!(!stdout.contains("listening at"), "{stdout}");
}

fn assembly_refusal_stops_the_start() {
    let profile = Refusing {
        seen: Mutex::new(None),
    };
    let directory = std::env::temp_dir().join(format!("trio-refusing-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    let read = service_environment(
        "REFUSING",
        &[("DATABASE_FILE", file.to_str().unwrap())],
        "127.0.0.1:0",
    );
    let error = trio::serve(&profile, &read).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("the made-up records could not be loaded"),
        "{error}"
    );
    let (store_answered, issuer, address) = profile.seen.lock().unwrap().clone().unwrap();
    assert!(store_answered);
    assert_eq!(issuer, "http://127.0.0.1:1/realms/made-up");
    // The bound address, with the port the system chose.
    assert_eq!(address.ip().to_string(), "127.0.0.1");
    assert_ne!(address.port(), 0);
    assert_eq!(
        trio::run(&profile, &arguments(&["serve"]), &read),
        ExitCode::FAILURE
    );
    // The file was created when the storage was opened.
    assert!(file.exists());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_loopback_profile_refuses_any_other_bind_address() {
    let profile = Custom {
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        service: ServicePolicy {
            listen: Listen::Loopback,
            ..TestProfile.service_policy()
        },
        ..Custom::new()
    };
    // Nothing listens on port 1, so reaching the database would fail differently.
    let unreachable = [
        ("DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio"),
        ("DATABASE_MAX_CONNECTIONS", "2"),
    ];
    let unreachable = &unreachable[..];
    for bind in ["0.0.0.0:0", "[::]:0", "192.0.2.1:8000"] {
        let error =
            trio::serve(&profile, &service_environment("ACME", unreachable, bind)).unwrap_err();
        let error = error.to_string();
        assert!(error.contains("ACME_BIND_ADDR"), "{bind}: {error}");
        assert!(error.contains("loopback"), "{bind}: {error}");
    }
    // A loopback address passes the check: the service listens and goes on to the
    // database, which nothing answers.
    let error = trio::serve(
        &profile,
        &service_environment("ACME", unreachable, "127.0.0.1:0"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.starts_with("could not connect to PostgreSQL"),
        "{error}"
    );
    // A host without IPv6 cannot listen on ::1; either way the check let it through.
    let error = trio::serve(
        &profile,
        &service_environment("ACME", unreachable, "[::1]:0"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.starts_with("could not connect to PostgreSQL")
            || error.starts_with("cannot listen on [::1]:0"),
        "{error}"
    );
    assert_eq!(
        Listen::Loopback.check("[::ffff:127.0.0.1]:80".parse().unwrap(), "ACME_BIND_ADDR"),
        Ok(())
    );
    assert_eq!(
        Listen::AnyAddress.check("0.0.0.0:80".parse().unwrap(), "ACME_BIND_ADDR"),
        Ok(())
    );
}

#[tokio::test]
async fn with_every_hardening_option_off_only_sign_in_remains() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let core = Custom {
        audit: None,
        guard: GuardPolicy {
            limits: None,
            switches: None,
            lockdown: None,
        },
        ..Custom::new()
    };
    assert_eq!(trio::validate(&core), Ok(()));
    let router = trio::build(&core, application(), store.store(), signing_in(&provider))
        .await
        .unwrap();
    let anonymous = Call::get("/api/v1/greetings").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    // The module records its change the same way, and the change is kept.
    let sent = Call::new(Method::POST, "/api/v1/greetings")
        .header("cookie", &ada)
        .send(&router)
        .await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);
    assert_eq!(store.records(GREETINGS_TABLE).len(), 1);
    for path in [
        "/api/v1/trio/audit/events",
        "/api/v1/trio/guard/limits",
        "/api/v1/trio/guard/switches",
        "/api/v1/trio/guard/lockdown",
    ] {
        let missing = Call::get(path).header("cookie", &ada).send(&router).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{path}");
    }
    // Neither the audit trail nor the guard keeps anything.
    assert!(store.events().is_empty());
    assert!(
        trio_tables(&store)
            .iter()
            .all(|table| table.starts_with("trio_identity.")),
        "{:?}",
        trio_tables(&store)
    );
}

#[test]
fn the_first_administrator_comes_from_the_command_line() {
    let local = Custom {
        sign_in: SignIn::local_for_tests(),
        ..Custom::new()
    };
    let directory = std::env::temp_dir().join(format!("trio-administrator-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    // Nothing is served, so the address and the log filter are not needed.
    let needed = [
        ("ACME_PUBLIC_URL", "http://127.0.0.1:1"),
        ("ACME_DATABASE_FILE", file.to_str().unwrap()),
    ];
    let read = environment(&needed);
    let usage = trio::usage(&local);
    assert!(
        usage.contains("add-administrator <person-id> <name>"),
        "{usage}"
    );
    assert!(usage.contains("ACME_PUBLIC_URL"), "{usage}");
    assert!(!usage.contains("OIDC"), "{usage}");
    assert!(!trio::usage(&Custom::new()).contains("add-administrator"));

    trio::add_administrator(&local, "ada", "Ada", "a long password".to_owned(), &read).unwrap();
    let again = trio::add_administrator(&local, "ada", "Ada", "a long password".to_owned(), &read)
        .unwrap_err();
    assert!(again.to_string().contains("exists already"), "{again}");
    let short =
        trio::add_administrator(&local, "bob", "Bob", "short".to_owned(), &read).unwrap_err();
    assert!(short.to_string().contains("characters"), "{short}");
    // With OpenID Connect, the provider names the administrators.
    let error = trio::add_administrator(
        &Custom::new(),
        "ada",
        "Ada",
        "a long password".to_owned(),
        &read,
    )
    .unwrap_err();
    assert!(error.to_string().contains("OpenID Connect"), "{error}");
    // The command refuses before it asks for the password.
    assert_eq!(
        trio::run(
            &Custom::new(),
            &arguments(&["add-administrator", "ada", "Ada"]),
            &read
        ),
        ExitCode::FAILURE
    );
    let unset = trio::add_administrator(
        &local,
        "bob",
        "Bob",
        "a long password".to_owned(),
        &environment(&needed[..1]),
    )
    .unwrap_err();
    assert!(unset.to_string().contains("ACME_DATABASE_FILE"), "{unset}");

    // The account was kept, and its creation recorded, by the command line, which no
    // person ID can be.
    assert!(!trio_identity::valid_person_id(trio::COMMAND_LINE_ACTOR_ID));
    let store = Embedded::open(&file, &EmbeddedPolicy::for_tests()).unwrap();
    let accounts = store.records("trio_identity.accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].0, "ada");
    assert_eq!(accounts[0].1["administrator"], true);
    let events = store.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1["action"], "identity.create_account");
    assert_eq!(events[0].1["actor_id"], trio::COMMAND_LINE_ACTOR_ID);

    // The administrator signs in through the form.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut variables = needed.to_vec();
        variables.extend([("ACME_BIND_ADDR", "127.0.0.1:0"), ("ACME_LOG", "warn")]);
        let config = Config::from_variables(&local, &environment(&variables)).unwrap();
        let router = trio::build(&local, application(), store.store(), config.sign_in)
            .await
            .unwrap();
        let signed_in = Call::new(Method::POST, "/auth/sign-in")
            .form(&[("person_id", "ada"), ("password", "a long password")])
            .send(&router)
            .await;
        assert_eq!(
            signed_in.status,
            StatusCode::SEE_OTHER,
            "{}",
            signed_in.body
        );
        let session = format!("trio_session={}", signed_in.cookie("trio_session").unwrap());
        let me = Call::get("/api/v1/trio/identity/me")
            .header("cookie", &session)
            .send(&router)
            .await;
        assert_eq!(me.body["role"], "administrator");
    });
    drop(store);
    std::fs::remove_dir_all(&directory).unwrap();
}
