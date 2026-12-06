//! The whole service end to end: `trio::build` composing identity, the audit trail, and
//! the guard around a sample module, on the embedded adapter (and a few times on a fresh
//! PostgreSQL database) and an in-process OpenID Connect provider, with each hardening
//! option on or off, or keeping the components an application brings itself, resetting
//! the modules' storage, and claiming the storage for the profile.
//! Other tests run the command a profile's `main` hands over to, with made-up
//! variables, declared settings, and build stamps.

use std::{
    collections::HashMap,
    net::SocketAddr,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Query, Request},
    http::{Method, StatusCode, header::RETRY_AFTER},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use trio::{
    AssembleFuture, Assembly, BuildReport, BuildReportAccess, BuildStamp, Components, Config,
    Configuration, DevTool, DevToolsAccess, DevToolsPolicy, ForwardedFor, InRelease, Kind, Listen,
    Messages, PoolPolicy, Presence, Profile, ReadinessPolicy, RefusedRoles, ReportedOption,
    ReportedSeal, ReportedSetting, ReportedTrio, Seal, SealMode, SealPolicy, Sealing,
    ServicePolicy, Setting, SettingValues, SignIn, SignInConfig, SignInKind, Storage,
    StorageConfig, TrioComponents, UnknownVariablePolicy, Variables,
    trio_i18n::{Owner, PackPolicy, PackSet, PackSource},
};
use trio_audit::{Audit, AuditPolicy, Change};
use trio_core::{
    Actor, ApiError, App, Catalog, ClientAddress, Component, MAX_MODULE_ID_CHARS, Module,
    OwnerStore, Reason, Stage, StartError, Status, StorageError, is_public, owner_refusal,
    testing::{Call, Reply, member},
    utc_text,
};
use trio_embedded::{Embedded, EmbeddedPolicy};
use trio_guard::{GuardPolicy, LimitPolicy};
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

/// Declarations with this prefix and no settings, unknown variables and sealing off.
const fn plain(env_prefix: &'static str) -> Configuration {
    Configuration {
        env_prefix,
        settings: &[],
        unknown_variables: None,
        sealing: None,
    }
}

static TEST_CONFIGURATION: Configuration = plain("TRIO_TEST");

/// The test profiles' core packs: made-up texts under `test.*`, in English, the base
/// language, and French.
static TEST_PACKS: &[PackSet] = &[PackSet {
    owner: Owner::Core,
    packs: &[
        PackSource {
            language: "en",
            json: include_str!("packs/en.json"),
        },
        PackSource {
            language: "fr",
            json: include_str!("packs/fr.json"),
        },
    ],
}];

/// Made-up pack limits for these tests alone; not a recommendation.
const TEST_PACK_POLICY: PackPolicy = PackPolicy {
    max_pack_bytes: 4096,
    max_text_chars: 120,
    max_name_chars: 30,
    max_language_chars: 20,
    refuse_bidi_controls: true,
};

/// Each reason's key in the test packs: `test.` and the reason's name in snake case.
fn test_refusal_key(reason: Reason) -> &'static str {
    match reason {
        Reason::Unauthenticated => "test.unauthenticated",
        Reason::AdministratorsOnly => "test.administrators_only",
        Reason::NothingServed => "test.nothing_served",
        Reason::ModuleNotFound => "test.module_not_found",
        Reason::Internal => "test.internal",
        Reason::StorageUnavailable => "test.storage_unavailable",
        Reason::UnsupportedMediaType => "test.unsupported_media_type",
        Reason::BodyTooLarge => "test.body_too_large",
        Reason::InvalidBody => "test.invalid_body",
        Reason::InvalidQuery => "test.invalid_query",
        Reason::InvalidForm => "test.invalid_form",
        Reason::TooManyRequests => "test.too_many_requests",
        Reason::RequestTimedOut => "test.request_timed_out",
        Reason::Lockdown => "test.lockdown",
        Reason::ModuleSwitchedOff => "test.module_switched_off",
        Reason::ModulePlanned => "test.module_planned",
        Reason::ReasonRequired => "test.reason_required",
        Reason::ReasonTooLong => "test.reason_too_long",
        Reason::RequestsPerMinuteOutOfRange => "test.requests_per_minute_out_of_range",
        Reason::RequestTimeoutOutOfRange => "test.request_timeout_out_of_range",
        Reason::RefusalWaitOutOfRange => "test.refusal_wait_out_of_range",
        Reason::QueryBeforeTooSmall => "test.query_before_too_small",
        Reason::QueryLimitOutOfRange => "test.query_limit_out_of_range",
        Reason::InvalidReturnTo => "test.invalid_return_to",
        Reason::SignInUnavailable => "test.sign_in_unavailable",
        Reason::SignInFailed => "test.sign_in_failed",
        Reason::SignInExpired => "test.sign_in_expired",
        Reason::SignInCancelled => "test.sign_in_cancelled",
        Reason::AccountConflict => "test.account_conflict",
        Reason::CrossOriginRequest => "test.cross_origin_request",
        Reason::AccessTokenInvalid => "test.access_token_invalid",
        Reason::ServiceAccountUnknown => "test.service_account_unknown",
        Reason::PasswordLength => "test.password_length",
        Reason::AccountNotFound => "test.account_not_found",
        Reason::PersonIdInvalid => "test.person_id_invalid",
        Reason::AccountNameInvalid => "test.account_name_invalid",
        Reason::EmailInvalid => "test.email_invalid",
        Reason::AccountExists => "test.account_exists",
        Reason::SignInRefused => "test.sign_in_refused",
        Reason::PersonNotFound => "test.person_not_found",
        Reason::ClientIdInvalid => "test.client_id_invalid",
        Reason::ClientIdReserved => "test.client_id_reserved",
        Reason::ServiceAccountNameInvalid => "test.service_account_name_invalid",
        Reason::ServiceAccountNotFound => "test.service_account_not_found",
        Reason::DevToolsRefused => "test.dev_tools_refused",
        Reason::DevToolsLoopbackOnly => "test.dev_tools_loopback_only",
        Reason::DevToolsNeedSession => "test.dev_tools_need_session",
        Reason::DevToolUnknown => "test.dev_tool_unknown",
        Reason::DevToolRunning => "test.dev_tool_running",
        Reason::DevToolNotRunning => "test.dev_tool_not_running",
        Reason::DevToolNotStarted => "test.dev_tool_not_started",
    }
}

/// The messages every test profile chooses, unless a test replaces them.
fn messages_for_tests() -> Messages {
    Messages {
        base_language: "en",
        packs: TEST_PACKS,
        policy: TEST_PACK_POLICY,
        refusal_key: test_refusal_key,
    }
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

    fn configuration(&self) -> &Configuration {
        &TEST_CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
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

    fn readiness(&self) -> Option<ReadinessPolicy> {
        Some(ReadinessPolicy {
            check_timeout: Duration::from_millis(750),
            show_failed_checks: true,
        })
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        BuildReportAccess::Off
    }

    fn own_policy(&self) -> String {
        String::new()
    }

    fn messages(&self) -> Messages {
        messages_for_tests()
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
        return Err(ApiError::keyed(
            StatusCode::CONFLICT,
            "greeting_refused",
            "test.greeting_refused",
        )
        .with_message("Not this one."));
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
    let ready = Call::get("/health/ready").send(&trio.router).await;
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(ready.body, json!({"status": "ready"}));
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
        "Test: module switched off (greetings, Greetings, Counting the greetings)."
    );
    assert_eq!(refused.body["error"]["key"], "test.module_switched_off");
    assert_eq!(
        refused.body["error"]["parameters"],
        json!({
            "module_id": "greetings",
            "module_name": "Greetings",
            "reason": "Counting the greetings"
        })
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
    // The refusal is recorded in the profile's words, as the member was shown it.
    assert_eq!(
        refusals[0]["detail"],
        json!({
            "code": "module_switched_off",
            "key": "test.module_switched_off",
            "message": "Test: module switched off (greetings, Greetings, Counting the greetings).",
        })
    );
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
        "Test: lockdown (Investigating an incident)."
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
        flooded.body["error"]["parameters"]["retry_after_seconds"],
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
    // The owner and the start history stay.
    let digest = trio::policy_digest(&TestProfile);
    assert_eq!(
        owner_and_starts(store).await,
        (Some("Trio test".to_owned()), vec![digest.clone()])
    );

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
    assert_eq!(
        owner_and_starts(store).await,
        (Some("Trio test".to_owned()), vec![digest.clone(), digest])
    );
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
        [
            "greetings",
            "trio_audit",
            "trio_core",
            "trio_guard",
            "trio_identity"
        ]
    );
}

// The storage belongs to the profile that first started on it.

/// The made-up profile that claimed the storage first, in the tests where another
/// profile then tries to start on it.
const ANOTHER: &str = "Another made-up application";

/// The profile the storage belongs to, if any, and the policy digests of its starts,
/// oldest first, on either adapter.
async fn owner_and_starts(store: &trio_core::Store) -> (Option<String>, Vec<String>) {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    if let Some(embedded) = store.adapter::<Embedded>() {
        let owner = embedded
            .records("trio_core.owner")
            .iter()
            .map(|(_, owner)| text(&owner["profile"]))
            .next();
        let starts = embedded
            .starts()
            .iter()
            .map(|(_, start)| text(&start["policy_digest"]))
            .collect();
        return (owner, starts);
    }
    let postgres = store
        .adapter::<Postgres>()
        .expect("the store is kept by the embedded adapter or PostgreSQL");
    if !testing::schemas(postgres.pool())
        .await
        .contains(&"trio_core".to_owned())
    {
        return (None, Vec::new());
    }
    let owner = trio_postgres::sqlx::query_scalar("SELECT profile FROM trio_core.owner")
        .fetch_optional(postgres.pool())
        .await
        .unwrap();
    let starts = trio_postgres::sqlx::query_scalar(
        "SELECT policy_digest FROM trio_core.starts ORDER BY position",
    )
    .fetch_all(postgres.pool())
    .await
    .unwrap();
    (owner, starts)
}

/// The refusal a profile named `profile` meets on storage `owner` claimed.
fn refused_by(started: Result<Router, StartError>, owner: &str, profile: &str) {
    match started {
        Err(StartError::Storage(StorageError::Refused(message))) => {
            assert_eq!(message, owner_refusal(owner, profile));
            assert_eq!(
                message,
                format!(
                    "the storage belongs to {owner}, so {profile} will not start on it; give \
                     {profile} storage of its own"
                )
            );
        }
        other => panic!("expected the storage to be refused, got {:?}", other.err()),
    }
}

#[tokio::test]
async fn the_first_start_claims_the_storage_and_later_starts_keep_it() {
    let trio = trio().await;
    let owner = trio.store.records("trio_core.owner");
    assert_eq!(owner.len(), 1);
    assert_eq!(owner[0].1["profile"], "Trio test");
    let digest = trio::policy_digest(&TestProfile);
    assert_eq!(
        owner_and_starts(&trio.store.store()).await,
        (Some("Trio test".to_owned()), vec![digest.clone()])
    );

    // A restart keeps the owner as it was claimed, and appends its start.
    let _restarted = trio::build(
        &TestProfile,
        application(),
        trio.store.store(),
        signing_in(&trio.provider),
    )
    .await
    .unwrap();
    assert_eq!(trio.store.records("trio_core.owner"), owner);
    let positions: Vec<u64> = trio
        .store
        .starts()
        .iter()
        .map(|(position, _)| *position)
        .collect();
    assert_eq!(positions, [1, 2]);
    assert_eq!(
        owner_and_starts(&trio.store.store()).await,
        (
            Some("Trio test".to_owned()),
            vec![digest.clone(), digest.clone()]
        )
    );
    // The next claim finds the first claim's time and the last start's digest.
    let ownership = trio
        .store
        .claim("Trio test", "sha256:made-up")
        .await
        .unwrap();
    assert_eq!(
        ownership.claimed_at,
        utc_text(owner[0].1["claimed_at"].as_i64().unwrap())
    );
    assert_eq!(ownership.previous_policy_digest, Some(digest));
}

#[tokio::test]
async fn another_profiles_storage_is_refused_before_anything_is_applied() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    store.claim(ANOTHER, "sha256:made-up").await.unwrap();
    let started = trio::build(
        &TestProfile,
        application(),
        store.store(),
        signing_in(&provider),
    )
    .await;
    refused_by(started, ANOTHER, "Trio test");
    // Neither Trio's engines nor the module prepared anything, and the start history
    // did not grow.
    assert!(trio_tables(&store).is_empty(), "{:?}", trio_tables(&store));
    assert!(store.declared().is_empty());
    assert_eq!(
        owner_and_starts(&store.store()).await,
        (Some(ANOTHER.to_owned()), vec!["sha256:made-up".to_owned()])
    );
}

#[tokio::test]
async fn on_postgresql_another_profiles_storage_is_refused() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    postgres.claim(ANOTHER, "sha256:made-up").await.unwrap();
    let started = trio::build(
        &TestProfile,
        postgres_application(GREETINGS_SQL),
        postgres.store(),
        signing_in(&provider),
    )
    .await;
    refused_by(started, ANOTHER, "Trio test");
    assert_eq!(testing::schemas(postgres.pool()).await, ["trio_core"]);
    assert_eq!(
        owner_and_starts(&postgres.store()).await,
        (Some(ANOTHER.to_owned()), vec!["sha256:made-up".to_owned()])
    );
}

/// Starts that Trio refuses before the claim, each with the store it is handed: a
/// missing required module, a cycle of requirements, an application core with no
/// component that authenticates requests, and `unkept`, a module whose storage the
/// adapter cannot keep, which the adapter refuses with a message holding `because`.
async fn refused_starts(
    provider: &FakeProvider,
    store: impl Fn() -> trio_core::Store,
    unkept: App,
    because: &str,
) {
    let owners = Module {
        requires: &["notes"],
        ..OWNERS
    };
    for app in [
        App::new().module(NOTES, routes_of(NOTES)),
        App::new()
            .module(NOTES, routes_of(NOTES))
            .module(owners, routes_of(owners)),
    ] {
        let started = trio::build(&TestProfile, app, store(), signing_in(provider)).await;
        assert!(
            matches!(started, Err(StartError::App(_))),
            "{:?}",
            started.err()
        );
    }
    let started = trio::build(&OwnCore(None), application(), store(), None).await;
    match started {
        Err(StartError::App(error)) => assert!(
            error.to_string().contains("authenticates requests"),
            "{error}"
        ),
        other => panic!("expected a refused application, got {:?}", other.err()),
    }
    let started = trio::build(&TestProfile, unkept, store(), signing_in(provider)).await;
    match started {
        Err(StartError::Storage(StorageError::Unsupported(message))) => {
            assert!(message.contains(because), "{message}");
        }
        other => panic!("expected the adapter to refuse, got {:?}", other.err()),
    }
}

#[tokio::test]
async fn a_refused_start_claims_nothing() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    // A module with SQL alone, which the embedded adapter cannot keep.
    let unkept = postgres_application(GREETINGS_SQL);
    refused_starts(&provider, || store.store(), unkept, "declares no tables").await;
    assert!(store.table_names().is_empty(), "{:?}", store.table_names());
}

#[tokio::test]
async fn on_postgresql_a_refused_start_claims_nothing() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    // A module with tables alone, which PostgreSQL cannot keep.
    refused_starts(
        &provider,
        || postgres.store(),
        application(),
        "brings no SQL",
    )
    .await;
    assert!(testing::schemas(postgres.pool()).await.is_empty());
}

#[tokio::test]
async fn an_adapter_that_keeps_no_owner_record_is_refused() {
    // An application that brings its own components hands Trio the store it chose, but
    // Trio keeps the owner record and the start history only with its own adapters.
    let (store, adapter) = trio_core::testing::TestAdapter::store();
    let app = postgres_application(GREETINGS_SQL).component(HeaderAuthentication);
    match trio::build(&OwnCore(None), app, store, None).await {
        Err(StartError::Component { component, message }) => {
            assert_eq!(component, "storage");
            assert_eq!(
                message,
                "Trio cannot keep the owner record in test storage; choose an adapter Trio \
                 offers"
            );
        }
        other => panic!("expected the adapter to be refused, got {:?}", other.err()),
    }
    // Refused before anything was prepared.
    assert!(adapter.applied().is_empty(), "{:?}", adapter.applied());
}

#[tokio::test]
async fn on_postgresql_concurrent_first_starts_claim_once() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let (one, two) = (database.store().await, database.store().await);
    let (left, right) = tokio::join!(
        trio::build(
            &TestProfile,
            postgres_application(GREETINGS_SQL),
            one.clone(),
            signing_in(&provider),
        ),
        trio::build(
            &TestProfile,
            postgres_application(GREETINGS_SQL),
            two,
            signing_in(&provider),
        ),
    );
    let (_left, _right) = (left.unwrap(), right.unwrap());
    let digest = trio::policy_digest(&TestProfile);
    assert_eq!(
        owner_and_starts(&one).await,
        (Some("Trio test".to_owned()), vec![digest.clone(), digest])
    );
    let postgres = one.adapter::<Postgres>().unwrap();
    let events: i64 = trio_postgres::sqlx::query_scalar(
        "SELECT count(*) FROM trio_audit.events WHERE action = 'trio.start'",
    )
    .fetch_one(postgres.pool())
    .await
    .unwrap();
    assert_eq!(events, 2);
}

#[tokio::test]
async fn with_the_audit_trail_on_every_start_records_the_policy_digest() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let first = Custom::new();
    // The same application, whose policy changed between the starts.
    let changed = Custom {
        own_policy: "made-up rule = on\n".to_owned(),
        ..Custom::new()
    };
    let (before, after) = (trio::policy_digest(&first), trio::policy_digest(&changed));
    assert_ne!(before, after);
    let _first = trio::build(&first, application(), store.store(), signing_in(&provider))
        .await
        .unwrap();
    let router = trio::build(
        &changed,
        application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();

    let starts: Vec<Value> = store
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .filter(|event| event["action"] == "trio.start")
        .collect();
    assert_eq!(starts.len(), 2, "{starts:?}");
    for start in &starts {
        assert_eq!(start["actor_id"], trio::SERVICE_ACTOR_ID);
        assert_eq!(start["actor_kind"], "person");
        assert_eq!(start["target"], "Acme");
        assert_eq!(start["outcome"], "changed");
        assert_eq!(start["client_address"], Value::Null);
    }
    assert_eq!(
        starts[0]["detail"],
        json!({"policy_digest": before, "previous_policy_digest": null})
    );
    assert_eq!(
        starts[1]["detail"],
        json!({"policy_digest": after, "previous_policy_digest": before})
    );
    assert_eq!(
        owner_and_starts(&store.store()).await,
        (Some("Acme".to_owned()), vec![before.clone(), after.clone()])
    );
    // No account can be mistaken for the service.
    assert!(!trio_identity::valid_person_id(trio::SERVICE_ACTOR_ID));

    // Administrators read them like every other event, newest first.
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    let read = Call::get("/api/v1/trio/audit/events?action=trio.start")
        .header("cookie", &ada)
        .send(&router)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let read = read.body.as_array().unwrap();
    assert_eq!(read.len(), 2);
    assert_eq!(read[0]["actor_id"], trio::SERVICE_ACTOR_ID);
    assert_eq!(read[0]["detail"]["previous_policy_digest"], before);
}

#[tokio::test]
async fn with_the_audit_trail_off_only_the_start_history_keeps_the_digest() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let unaudited = Custom {
        audit: None,
        ..Custom::new()
    };
    for _ in 0..2 {
        let _started = trio::build(
            &unaudited,
            application(),
            store.store(),
            signing_in(&provider),
        )
        .await
        .unwrap();
    }
    assert!(store.events().is_empty());
    assert!(
        !trio_tables(&store)
            .iter()
            .any(|table| table.starts_with("trio_audit.")),
        "{:?}",
        trio_tables(&store)
    );
    let digest = trio::policy_digest(&unaudited);
    assert_eq!(
        owner_and_starts(&store.store()).await,
        (Some("Acme".to_owned()), vec![digest.clone(), digest])
    );
}

#[tokio::test]
async fn an_application_with_its_own_components_has_its_storage_claimed_too() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let app = assembled(&OwnCore(None), &store).await;
    let _started = trio::build(&OwnCore(None), app, store.store(), None)
        .await
        .unwrap();
    assert_eq!(
        owner_and_starts(&store.store()).await,
        (
            Some("Own core".to_owned()),
            vec![trio::policy_digest(&OwnCore(None))]
        )
    );
    // Trio built none of its engines, so it recorded no start event.
    assert!(trio_tables(&store).is_empty(), "{:?}", trio_tables(&store));

    // Another application with its own components is refused the storage too.
    let other = OwnReport::new(BuildReportAccess::Off);
    let app = assembled(&other, &store).await;
    refused_by(
        trio::build(&other, app, store.store(), None).await,
        "Own core",
        ANOTHER,
    );
    assert_eq!(owner_and_starts(&store.store()).await.1.len(), 1);
}

#[test]
fn the_command_line_refuses_another_profiles_storage() {
    let local = Custom {
        sign_in: SignIn::local_for_tests(),
        ..Custom::new()
    };
    let directory = std::env::temp_dir().join(format!("trio-claimed-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    {
        let store = Embedded::open(&file, &EmbeddedPolicy::for_tests()).unwrap();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(store.claim(ANOTHER, "sha256:made-up"))
            .unwrap();
    }
    let refusal = owner_refusal(ANOTHER, "Acme");
    let read = environment(&[
        ("ACME_PUBLIC_URL", "http://127.0.0.1:1"),
        ("ACME_DATABASE_FILE", file.to_str().unwrap()),
    ]);
    let refused =
        trio::add_administrator(&local, "ada", "Ada", "a long password".to_owned(), &read)
            .unwrap_err();
    assert_eq!(refused.to_string(), refusal);
    // Serving is refused in the same words.
    let read = service_environment(
        "ACME",
        &[("DATABASE_FILE", file.to_str().unwrap())],
        "127.0.0.1:0",
    );
    let refused = trio::serve(&Custom::new(), &read).unwrap_err();
    assert_eq!(refused.to_string(), refusal);
    assert_eq!(
        trio::run(&Custom::new(), &arguments(&["serve"]), &read),
        ExitCode::FAILURE
    );
    // Nothing but the other application's claim is in the file.
    let store = Embedded::open(&file, &EmbeddedPolicy::for_tests()).unwrap();
    assert_eq!(store.table_names(), ["trio_core.owner", "trio_core.starts"]);
    assert_eq!(store.starts().len(), 1);
    drop(store);
    std::fs::remove_dir_all(&directory).unwrap();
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
        ["trio_audit", "trio_core", "trio_guard", "trio_identity"]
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
            "trio_core",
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

#[tokio::test]
async fn readiness_reads_no_credential_and_may_be_left_alone_by_the_limits() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let guard = GuardPolicy::for_tests();
    let profile = Custom {
        guard: GuardPolicy {
            limits: Some(LimitPolicy {
                readiness_exempt: true,
                ..guard.limits.clone().unwrap()
            }),
            ..guard
        },
        ..Custom::new()
    };
    let router = trio::build(
        &profile,
        application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    let changed = Call::new(Method::PUT, "/api/v1/trio/guard/limits")
        .header("cookie", &ada)
        .json(json!({
            "protection": "on", "requests_per_minute": 4,
            "request_timeout_seconds": 37, "refusal_wait_seconds": 0,
        }))
        .send(&router)
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    // Without the storage, any credential check would fail; readiness makes none, is
    // never limited, and finds the storage gone.
    store.break_storage();
    for _ in 0..20 {
        for (header, value) in [
            ("cookie", "trio_session=forged"),
            ("authorization", "Bearer forged"),
        ] {
            let ready = Call::get("/health/ready")
                .header(header, value)
                .send(&router)
                .await;
            assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE, "{header}");
            assert_eq!(
                ready.body,
                json!({"status": "not_ready", "failed": ["storage"]})
            );
        }
    }
}

#[tokio::test]
async fn readiness_is_served_only_when_the_profile_chooses_it() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let profile = Custom {
        readiness: None,
        ..Custom::new()
    };
    let router = trio::build(
        &profile,
        application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let reply = Call::get("/health/ready").send(&router).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "not_found");
    assert_eq!(reply.body["error"]["key"], "test.nothing_served");
    assert_eq!(
        Call::get("/health/live").send(&router).await.status,
        StatusCode::OK
    );
}

/// A profile whose policies are the test profile's, unless replaced.
struct Custom {
    name: &'static str,
    configuration: Configuration,
    stamp: Option<&'static BuildStamp>,
    storage: Storage,
    sign_in: SignIn,
    audit: Option<AuditPolicy>,
    session: SessionPolicy,
    guard: GuardPolicy,
    service: ServicePolicy,
    readiness: Option<ReadinessPolicy>,
    development_tools: Option<DevToolsPolicy>,
    build_report: BuildReportAccess,
    own_policy: String,
    messages: Messages,
}

impl Custom {
    fn new() -> Custom {
        Custom {
            name: "Acme",
            configuration: plain("ACME"),
            stamp: None,
            storage: Storage::Embedded(EmbeddedPolicy::for_tests()),
            sign_in: SignIn::oidc_for_tests(),
            audit: Some(AuditPolicy::for_tests()),
            session: SessionPolicy::for_tests(),
            guard: GuardPolicy::for_tests(),
            service: TestProfile.service_policy(),
            readiness: TestProfile.readiness(),
            development_tools: None,
            build_report: BuildReportAccess::Off,
            own_policy: String::new(),
            messages: messages_for_tests(),
        }
    }
}

impl Profile for Custom {
    fn name(&self) -> &str {
        self.name
    }

    fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        self.stamp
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

    fn readiness(&self) -> Option<ReadinessPolicy> {
        self.readiness.clone()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        self.development_tools.clone()
    }

    fn build_report(&self) -> BuildReportAccess {
        self.build_report
    }

    fn own_policy(&self) -> String {
        self.own_policy.clone()
    }

    fn messages(&self) -> Messages {
        self.messages
    }
}

/// These variables alone, as `trio::main` would take them from the process environment.
fn environment(variables: &[(&str, &str)]) -> Variables {
    Variables::from_iter(variables.iter().copied())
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
            configuration: plain(prefix),
            ..Custom::new()
        };
        let error = trio::validate(&profile).unwrap_err();
        assert!(
            error.contains("the profile's environment prefix"),
            "{prefix:?}: {error}"
        );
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
        (
            Custom {
                readiness: Some(ReadinessPolicy {
                    check_timeout: Duration::ZERO,
                    show_failed_checks: true,
                }),
                ..Custom::new()
            },
            "readiness check_timeout must be above zero",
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
    // Targets too short for the profile's name, which the start event names, and
    // details too small for its policy digests.
    let named = |name: &'static str, max_target_chars: usize, max_detail_bytes: usize| Custom {
        name,
        audit: Some(AuditPolicy {
            max_target_chars,
            max_detail_bytes,
            ..AuditPolicy::for_tests()
        }),
        ..Custom::new()
    };
    // Longer than any target sign-in or the guard records, of up to 255 characters.
    let long_name: &'static str = "Made-up ".repeat(40).leak();
    let error = trio::validate(&named(long_name, 255, 4321)).unwrap_err();
    assert_eq!(
        error,
        "the audit trail's max_target_chars (255) leaves no room for the profile's name, 320 \
         characters, which the start event names"
    );
    assert_eq!(trio::validate(&named(long_name, 320, 4321)), Ok(()));
    let error = trio::validate(&named("Acme", 321, trio::START_DETAIL_BYTES - 1)).unwrap_err();
    assert!(
        error.contains(
            "the audit trail's max_detail_bytes (192) leaves no room for the start event's \
             detail, 193 bytes"
        ),
        "{error}"
    );
    // With the audit trail off, nothing records the start event.
    let unaudited = Custom {
        name: long_name,
        audit: None,
        ..Custom::new()
    };
    assert_eq!(trio::validate(&unaudited), Ok(()));
    // The storage keeps the name, so it cannot hold control characters.
    let error = trio::validate(&Custom {
        name: "Acme\n",
        ..Custom::new()
    })
    .unwrap_err();
    assert_eq!(error, "the profile's name cannot hold control characters");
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
    // Nothing touched the storage, not even the claim.
    assert!(store.table_names().is_empty(), "{:?}", store.table_names());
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
        None => return ApiError::refused(Reason::Unauthenticated).into_response(),
    }
    next.run(request).await
}

/// A profile whose application brings its own components, and asks Trio to read the
/// configuration of this way of signing in, if any.
struct OwnCore(Option<SignInKind>);

static OWN_CORE_CONFIGURATION: Configuration = plain("OWN_CORE");

impl Profile for OwnCore {
    fn name(&self) -> &str {
        "Own core"
    }

    fn configuration(&self) -> &Configuration {
        &OWN_CORE_CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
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

    fn readiness(&self) -> Option<ReadinessPolicy> {
        TestProfile.readiness()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        BuildReportAccess::Off
    }

    fn own_policy(&self) -> String {
        String::new()
    }

    fn messages(&self) -> Messages {
        messages_for_tests()
    }
}

/// The tables of Trio's own components in `store`. `trio_storage.schemas`, which
/// records the modules' declared tables, and the core's `trio_core.owner` and
/// `trio_core.starts` are not among them.
fn trio_tables(store: &Embedded) -> Vec<String> {
    store
        .table_names()
        .into_iter()
        .filter(|name| {
            name.starts_with("trio_")
                && !name.starts_with("trio_storage.")
                && !name.starts_with("trio_core.")
        })
        .collect()
}

/// What a profile assembles, handed a store, no sign-in configuration, and a made-up
/// address.
async fn assembled<P: Profile>(profile: &P, store: &Embedded) -> App {
    let assembly = Assembly::new(
        store.store(),
        None,
        "127.0.0.1:1".parse().unwrap(),
        SettingValues::default(),
    );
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
    assert!(store.table_names().is_empty(), "{:?}", store.table_names());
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

static REFUSING_CONFIGURATION: Configuration = plain("REFUSING");

impl Profile for Refusing {
    fn name(&self) -> &str {
        "Refusing"
    }

    fn configuration(&self) -> &Configuration {
        &REFUSING_CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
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

    fn readiness(&self) -> Option<ReadinessPolicy> {
        TestProfile.readiness()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        BuildReportAccess::Off
    }

    fn own_policy(&self) -> String {
        String::new()
    }

    fn messages(&self) -> Messages {
        messages_for_tests()
    }
}

/// The variables of a service with this prefix, the storage variables `storage` (named
/// without the prefix), and this bind address.
fn service_environment(prefix: &str, storage: &[(&str, &str)], bind: &str) -> Variables {
    [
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
    .map(|(name, value)| (format!("{prefix}_{name}"), *value))
    .collect()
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
        // The command line and the service compute the same digest of the policy, the
        // messages included: every start in the history holds it.
        let digest = trio::policy_digest(&local);
        let (owner, starts) = owner_and_starts(&store.store()).await;
        assert_eq!(owner.as_deref(), Some(local.name()));
        assert!(starts.len() >= 2, "{starts:?}");
        assert!(starts.iter().all(|start| *start == digest), "{starts:?}");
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

// Declared settings and sealed configuration.

/// The release check of the made-up sealed declarations: a release greets with
/// `Welcome`.
fn greets_with_welcome(seal: &Seal) -> Result<(), String> {
    if seal.value("ACME_GREETING") == Some("Welcome") {
        Ok(())
    } else {
        Err("a made-up release greets with Welcome".to_owned())
    }
}

/// A made-up setting a release must seal.
const GREETING: Setting = Setting {
    name: "GREETING",
    description: "Greeting made up for the tests",
    kind: Kind::Text,
    presence: Presence::Optional,
    sealing: Sealing::Release,
};

/// A made-up secret setting.
const MADE_UP_TOKEN: Setting = Setting {
    name: "MADE_UP_TOKEN",
    description: "Token made up for the tests",
    kind: Kind::Text,
    presence: Presence::Optional,
    sealing: Sealing::Secret,
};

/// Made-up declarations of the `ACME` prefix: the made-up settings, unknown variables
/// refused except under `SCRATCH_`, and sealing on.
const SEALED: Configuration = Configuration {
    env_prefix: "ACME",
    settings: &[GREETING, MADE_UP_TOKEN],
    unknown_variables: Some(UnknownVariablePolicy {
        ignored_prefixes: &["SCRATCH_"],
    }),
    sealing: Some(SealPolicy {
        release_check: greets_with_welcome,
    }),
};

/// A made-up revision of Trio.
const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";

/// The custom profile with the sealed declarations, built with a seal of this mode and
/// these values.
fn sealed(mode: SealMode, settings: &[(&str, &str)]) -> Custom {
    Custom {
        configuration: SEALED,
        stamp: Some(trio_settings::testing::stamp(
            &SEALED,
            Some(REVISION),
            &["embedded"],
            Some((mode, settings)),
        )),
        ..Custom::new()
    }
}

/// The seal of a profile's build stamp.
fn seal_of(profile: &Custom) -> Seal {
    profile.stamp.and_then(|stamp| stamp.seal).unwrap()
}

/// The `ACME` variables a service on the embedded adapter with OpenID Connect reads.
fn acme_variables() -> Vec<(&'static str, &'static str)> {
    let mut variables = OIDC.to_vec();
    variables.extend([
        ("ACME_DATABASE_FILE", "/var/lib/acme/records.redb"),
        ("ACME_BIND_ADDR", "127.0.0.1:0"),
        ("ACME_LOG", "warn"),
    ]);
    variables
}

/// The `ACME` variables, without those named `left_out`, and with `extra`.
fn acme_with(left_out: &[&str], extra: &[(&'static str, &'static str)]) -> Variables {
    let mut variables = acme_variables();
    variables.retain(|(name, _)| !left_out.contains(name));
    variables.extend_from_slice(extra);
    environment(&variables)
}

#[test]
fn the_environment_cannot_change_a_sealed_variable() {
    let profile = sealed(
        SealMode::Development,
        &[("ACME_GREETING", "Sealed welcome"), ("ACME_LOG", "debug")],
    );
    assert_eq!(trio::validate(&profile), Ok(()));
    let config = Config::from_variables(&profile, &acme_with(&["ACME_LOG"], &[])).unwrap();
    assert_eq!(config.log, "debug");
    assert_eq!(config.settings.value(&GREETING), Some("Sealed welcome"));
    // Setting a sealed variable, Trio's own or the application's, is refused.
    let error = Config::from_variables(&profile, &acme_with(&[], &[])).unwrap_err();
    assert_eq!(
        error.to_string(),
        "ACME_LOG is set, but this build seals it; unset it"
    );
    let greeting = [("ACME_GREETING", "From the environment")];
    let error = trio::serve(&profile, &acme_with(&["ACME_LOG"], &greeting)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "ACME_GREETING is set, but this build seals it; unset it"
    );
    // Before anything else is read.
    let error = trio::serve(&profile, &environment(&greeting)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "ACME_GREETING is set, but this build seals it; unset it"
    );
}

/// Made-up declarations of the `ACME` prefix with unknown variables refused, except
/// under `SCRATCH_`, and sealing off.
const REFUSING_UNKNOWN: Configuration = Configuration {
    env_prefix: "ACME",
    settings: &[MADE_UP_TOKEN],
    unknown_variables: Some(UnknownVariablePolicy {
        ignored_prefixes: &["SCRATCH_"],
    }),
    sealing: None,
};

#[test]
fn unknown_variables_are_refused_except_under_ignored_prefixes() {
    let profile = Custom {
        configuration: REFUSING_UNKNOWN,
        ..Custom::new()
    };
    assert_eq!(trio::validate(&profile), Ok(()));
    let unknown =
        |name: &str| format!("{name} is set, but the application reads no such variable; unset it");
    // A variable nobody reads, a Trio variable the profile's choices do not read, and
    // a setting another application might declare.
    for extra in [
        ("ACME_SURPRISE", "1"),
        ("ACME_DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio"),
        ("ACME_GREETING", "Hello"),
    ] {
        let error = Config::from_variables(&profile, &acme_with(&[], &[extra])).unwrap_err();
        assert_eq!(error.to_string(), unknown(extra.0));
    }
    // Before anything else is read.
    let error = trio::serve(&profile, &environment(&[("ACME_SURPRISE", "1")])).unwrap_err();
    assert_eq!(error.to_string(), unknown("ACME_SURPRISE"));
    // Names under an ignored prefix, the seal file variable, the application's setting,
    // and names outside the prefix are let through.
    let config = Config::from_variables(
        &profile,
        &acme_with(
            &[],
            &[
                ("ACME_SCRATCH_ANYTHING", "1"),
                ("ACME_SEAL_FILE", "/seals/made-up.toml"),
                ("ACME_MADE_UP_TOKEN", "made-up-token"),
                ("ACMEX_SURPRISE", "1"),
                ("PATH", "/usr/bin"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(config.settings.value(&MADE_UP_TOKEN), Some("made-up-token"));
    // The trusted proxies of a profile that believes no proxy keep their own refusal.
    let refusing_proxies = Custom {
        configuration: REFUSING_UNKNOWN,
        service: ServicePolicy {
            forwarded_for: ForwardedFor::Refused,
            ..TestProfile.service_policy()
        },
        ..Custom::new()
    };
    let error = Config::from_variables(
        &refusing_proxies,
        &acme_with(&[], &[("ACME_TRUSTED_PROXIES", "10.0.0.1")]),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("ACME_TRUSTED_PROXIES is set, but the application believes no reverse"),
        "{error}"
    );
    // add-administrator refuses them too, before it reads the rest.
    let local = Custom {
        configuration: REFUSING_UNKNOWN,
        sign_in: SignIn::local_for_tests(),
        ..Custom::new()
    };
    let error = trio::add_administrator(
        &local,
        "ada",
        "Ada",
        "a long password".to_owned(),
        &environment(&[("ACME_SURPRISE", "1")]),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), unknown("ACME_SURPRISE"));
}

#[test]
fn without_the_refusal_unknown_variables_are_ignored() {
    let profile = Custom::new();
    let config = Config::from_variables(
        &profile,
        &acme_with(
            &[],
            &[
                ("ACME_SURPRISE", "1"),
                ("ACME_GREETING", "Hello"),
                ("ACME_DATABASE_URL", "postgres://trio:trio@127.0.0.1:1/trio"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(config.settings, SettingValues::default());
}

#[test]
fn sealed_values_come_first_then_the_environment_then_nothing() {
    let profile = sealed(
        SealMode::Development,
        &[
            ("ACME_GREETING", "Sealed welcome"),
            ("ACME_DATABASE_FILE", "/var/lib/acme/sealed.redb"),
        ],
    );
    let config = Config::from_variables(
        &profile,
        &acme_with(
            &["ACME_DATABASE_FILE"],
            &[("ACME_MADE_UP_TOKEN", " made-up-token ")],
        ),
    )
    .unwrap();
    match &config.storage {
        StorageConfig::Embedded { file } => {
            assert_eq!(file.to_str(), Some("/var/lib/acme/sealed.redb"));
        }
        other => panic!("expected the embedded adapter, got {other:?}"),
    }
    assert_eq!(config.log, "warn");
    assert_eq!(config.settings.value(&GREETING), Some("Sealed welcome"));
    // Environment values are trimmed.
    assert_eq!(config.settings.value(&MADE_UP_TOKEN), Some("made-up-token"));
    let config =
        Config::from_variables(&profile, &acme_with(&["ACME_DATABASE_FILE"], &[])).unwrap();
    assert_eq!(config.settings.value(&MADE_UP_TOKEN), None);
    // A development seal may leave out what a release must seal: the environment sets
    // it, or nothing does.
    let profile = sealed(SealMode::Development, &[]);
    let greeting = [("ACME_GREETING", "From the environment")];
    let config = Config::from_variables(&profile, &acme_with(&[], &greeting)).unwrap();
    assert_eq!(
        config.settings.value(&GREETING),
        Some("From the environment")
    );
    let config = Config::from_variables(&profile, &acme_with(&[], &[])).unwrap();
    assert_eq!(config.settings.value(&GREETING), None);
}

#[test]
fn an_application_setting_must_fit_its_kind() {
    const SHADES: Setting = Setting {
        name: "SHADES",
        description: "Shades made up for the tests",
        kind: Kind::WholeNumber { min: 3, max: 8 },
        presence: Presence::Required,
        sealing: Sealing::Allowed,
    };
    const COLOUR: Setting = Setting {
        name: "COLOUR",
        description: "Colour made up for the tests",
        kind: Kind::OneOf(&["red", "green"]),
        presence: Presence::Optional,
        sealing: Sealing::Allowed,
    };
    let profile = Custom {
        configuration: Configuration {
            settings: &[SHADES, COLOUR],
            ..plain("ACME")
        },
        ..Custom::new()
    };
    let error = Config::from_variables(&profile, &acme_with(&[], &[])).unwrap_err();
    assert_eq!(
        error.to_string(),
        "set ACME_SHADES (Shades made up for the tests)"
    );
    for (extra, expected) in [
        (
            vec![("ACME_SHADES", "12")],
            "ACME_SHADES must be a whole number from 3 to 8",
        ),
        (vec![("ACME_SHADES", " ")], "ACME_SHADES cannot be empty"),
        (
            vec![("ACME_SHADES", "4"), ("ACME_COLOUR", "blue")],
            "ACME_COLOUR must be one of: red, green",
        ),
    ] {
        let error = trio::serve(&profile, &acme_with(&[], &extra)).unwrap_err();
        assert_eq!(error.to_string(), expected);
    }
    let config = Config::from_variables(
        &profile,
        &acme_with(&[], &[("ACME_SHADES", " 4 "), ("ACME_COLOUR", "green")]),
    )
    .unwrap();
    assert_eq!(config.settings.value(&SHADES), Some("4"));
    assert_eq!(config.settings.value(&COLOUR), Some("green"));
}

#[test]
fn a_seal_may_not_hold_a_secret() {
    for name in ["ACME_MADE_UP_TOKEN", "ACME_OIDC_CLIENT_SECRET"] {
        let profile = sealed(SealMode::Development, &[(name, "made-up-sealed-secret")]);
        let expected = format!(
            "{name} is a secret, which a seal may not hold, since anyone with the program \
             could read it; set it in the environment"
        );
        assert_eq!(trio::validate(&profile), Err(expected.clone()));
        let error = trio::serve(&profile, &acme_with(&[], &[])).unwrap_err();
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn a_seal_may_not_hold_a_variable_the_profile_does_not_read() {
    // The embedded adapter reads no pool size, a profile that believes no proxy reads
    // no trusted proxies, and nobody reads a surprise.
    for (name, value) in [
        ("ACME_DATABASE_MAX_CONNECTIONS", "2"),
        ("ACME_TRUSTED_PROXIES", "10.0.0.1"),
        ("ACME_SURPRISE", "1"),
    ] {
        let profile = Custom {
            service: ServicePolicy {
                forwarded_for: ForwardedFor::Refused,
                ..TestProfile.service_policy()
            },
            ..sealed(SealMode::Development, &[(name, value)])
        };
        let expected = format!("{name} is not a variable this application reads");
        assert_eq!(trio::validate(&profile), Err(expected.clone()));
        assert_eq!(
            trio::check_seal(&profile, &seal_of(&profile)),
            Err(expected)
        );
    }
    // A profile that reads them takes the same seal.
    let reading = Custom {
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        ..sealed(
            SealMode::Development,
            &[
                ("ACME_DATABASE_MAX_CONNECTIONS", "2"),
                ("ACME_TRUSTED_PROXIES", "10.0.0.1"),
            ],
        )
    };
    assert_eq!(trio::validate(&reading), Ok(()));
    assert_eq!(trio::check_seal(&reading, &seal_of(&reading)), Ok(()));
    // check_seal looks at the seal it is given, not the program's.
    let embedded = sealed(SealMode::Development, &[]);
    assert_eq!(
        trio::check_seal(&embedded, &seal_of(&reading)),
        Err("ACME_DATABASE_MAX_CONNECTIONS is not a variable this application reads".to_owned())
    );
}

#[test]
fn a_release_seal_must_hold_its_release_settings_and_pass_the_profiles_check() {
    assert_eq!(
        trio::validate(&sealed(SealMode::Release, &[])),
        Err("a release seal must hold ACME_GREETING".to_owned())
    );
    let otherwise = sealed(SealMode::Release, &[("ACME_GREETING", "Hello")]);
    let refused = "a made-up release greets with Welcome".to_owned();
    assert_eq!(trio::validate(&otherwise), Err(refused.clone()));
    let error = trio::serve(&otherwise, &acme_with(&[], &[])).unwrap_err();
    assert_eq!(error.to_string(), refused);
    let profile = sealed(SealMode::Release, &[("ACME_GREETING", "Welcome")]);
    assert_eq!(trio::validate(&profile), Ok(()));
    let config = Config::from_variables(&profile, &acme_with(&[], &[])).unwrap();
    assert_eq!(config.settings.value(&GREETING), Some("Welcome"));
    // An application's tests check their release seal file the same way.
    assert_eq!(trio::check_seal(&profile, &seal_of(&profile)), Ok(()));
    assert_eq!(
        trio::check_seal(&profile, &seal_of(&otherwise)),
        Err(refused)
    );
    // A development seal need hold nothing, and the profile does not check it.
    assert_eq!(trio::validate(&sealed(SealMode::Development, &[])), Ok(()));
}

#[test]
fn a_stamp_made_from_other_declarations_is_refused() {
    let other = Configuration {
        settings: &[GREETING],
        ..SEALED
    };
    let profile = Custom {
        configuration: SEALED,
        stamp: Some(trio_settings::testing::stamp(
            &other,
            None,
            &[],
            Some((SealMode::Development, &[])),
        )),
        ..Custom::new()
    };
    let expected = "the build stamp was made from other declarations than the profile's; the \
                    build script and the profile must compile the same configuration file";
    assert_eq!(trio::validate(&profile), Err(expected.to_owned()));
    let error = trio::serve(&profile, &acme_with(&[], &[])).unwrap_err();
    assert_eq!(error.to_string(), expected);
    // A seal whose values do not match its digest.
    let made = sealed(SealMode::Development, &[("ACME_GREETING", "Welcome")]);
    let forged: &'static BuildStamp = Box::leak(Box::new(BuildStamp {
        seal: Some(Seal {
            settings: &[("ACME_GREETING", "Welcome otherwise")],
            ..seal_of(&made)
        }),
        ..*made.stamp.unwrap()
    }));
    let profile = Custom {
        stamp: Some(forged),
        ..made
    };
    assert_eq!(
        trio::validate(&profile),
        Err("the build stamp's seal digest does not match the settings it holds".to_owned())
    );
}

#[test]
fn sealing_needs_a_stamp_with_a_seal_and_a_seal_needs_sealing() {
    let unstamped = Custom {
        configuration: SEALED,
        ..Custom::new()
    };
    let expected = "the profile seals its configuration, but the program carries no build \
                    stamp; its build script must call trio_settings::build::stamp, and \
                    Profile::build_stamp must return trio_settings::build_stamp!()";
    assert_eq!(trio::validate(&unstamped), Err(expected.to_owned()));
    let error = trio::serve(&unstamped, &environment(&[])).unwrap_err();
    assert_eq!(error.to_string(), expected);
    let unsealed = Custom {
        configuration: SEALED,
        stamp: Some(trio_settings::testing::stamp(&SEALED, None, &[], None)),
        ..Custom::new()
    };
    assert_eq!(
        trio::validate(&unsealed),
        Err("the profile seals its configuration, but the build stamp holds no seal".to_owned())
    );
    let stray = Custom {
        stamp: Some(trio_settings::testing::stamp(
            &plain("ACME"),
            None,
            &[],
            Some((SealMode::Development, &[])),
        )),
        ..Custom::new()
    };
    assert_eq!(
        trio::validate(&stray),
        Err(
            "the build stamp holds a seal, but the profile does not seal its configuration"
                .to_owned()
        )
    );
    // Without sealing, a stamp without a seal, or no stamp, is fine.
    let stamped = Custom {
        stamp: Some(trio_settings::testing::stamp(
            &plain("ACME"),
            Some(REVISION),
            &[],
            None,
        )),
        ..Custom::new()
    };
    assert_eq!(trio::validate(&stamped), Ok(()));
    assert_eq!(trio::validate(&Custom::new()), Ok(()));
}

#[test]
fn the_version_names_the_revision_and_the_seal() {
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        trio::version(&Custom::new()),
        format!("Acme on Trio {version}")
    );
    let stamped = Custom {
        stamp: Some(trio_settings::testing::stamp(
            &plain("ACME"),
            Some(REVISION),
            &[],
            None,
        )),
        ..Custom::new()
    };
    assert_eq!(
        trio::version(&stamped),
        format!("Acme on Trio {version} at 0123456789ab")
    );
    let profile = sealed(SealMode::Release, &[("ACME_GREETING", "Welcome")]);
    let digest = seal_of(&profile).digest;
    assert!(digest.starts_with("sha256:"), "{digest}");
    assert_eq!(
        trio::version(&profile),
        format!("Acme on Trio {version} at 0123456789ab, sealed for release as {digest}")
    );
    let development = sealed(SealMode::Development, &[]);
    assert!(
        trio::version(&development).ends_with(&format!(
            ", sealed for development as {}",
            seal_of(&development).digest
        )),
        "{}",
        trio::version(&development)
    );
    assert_eq!(
        trio::run(&profile, &arguments(&["--version"]), &environment(&[])),
        ExitCode::SUCCESS
    );
}

#[test]
fn the_help_lists_the_applications_settings_and_marks_sealed_ones() {
    let profile = sealed(
        SealMode::Development,
        &[("ACME_GREETING", "Sealed welcome"), ("ACME_LOG", "warn")],
    );
    let usage = trio::usage(&profile);
    assert!(
        usage.contains("\nConfiguration comes from the seal and the environment:\n"),
        "{usage}"
    );
    let row = |name: &str| {
        usage
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("{name}: {usage}"))
            .to_owned()
    };
    assert!(
        row("ACME_GREETING").ends_with("  Sealed into this build"),
        "{usage}"
    );
    assert!(
        row("ACME_LOG").ends_with("  Sealed into this build"),
        "{usage}"
    );
    assert!(
        row("ACME_MADE_UP_TOKEN").ends_with("  Token made up for the tests (optional)"),
        "{usage}"
    );
    assert!(
        row("ACME_BIND_ADDR").ends_with("  Socket address to listen on (required)"),
        "{usage}"
    );
    // The application's settings follow Trio's variables.
    assert!(
        usage.find("ACME_BIND_ADDR").unwrap() < usage.find("ACME_GREETING").unwrap(),
        "{usage}"
    );
    assert!(
        usage.contains(
            "\nAny other variable starting with ACME_ is refused, except those starting with \
             ACME_SCRATCH_.\n"
        ),
        "{usage}"
    );
    assert!(
        usage.ends_with(&format!(
            "\nSealed for development as {}; the environment cannot change a sealed \
             variable.\n",
            seal_of(&profile).digest
        )),
        "{usage}"
    );
    // The seal file variable is read at build time only.
    assert!(!usage.contains("SEAL_FILE"), "{usage}");

    // A required setting, several ignored prefixes, and no seal.
    const REQUIRED: Setting = Setting {
        presence: Presence::Required,
        sealing: Sealing::Allowed,
        ..GREETING
    };
    let profile = Custom {
        configuration: Configuration {
            settings: &[REQUIRED],
            unknown_variables: Some(UnknownVariablePolicy {
                ignored_prefixes: &["SCRATCH_", "SPARE_", "LOCAL_"],
            }),
            ..plain("ACME")
        },
        ..Custom::new()
    };
    let usage = trio::usage(&profile);
    assert!(
        usage.contains("  Greeting made up for the tests (required)\n"),
        "{usage}"
    );
    assert!(
        usage.contains("except those starting with ACME_SCRATCH_, ACME_SPARE_ or ACME_LOCAL_.\n"),
        "{usage}"
    );
    assert!(!usage.contains("Sealed"), "{usage}");
    assert!(
        usage.contains("\nConfiguration comes from the environment:\n"),
        "{usage}"
    );
    // Without either option, neither line.
    let usage = trio::usage(&Custom::new());
    assert!(!usage.contains("Any other variable"), "{usage}");
    assert!(!usage.contains("Sealed"), "{usage}");
}

/// The made-up greeting, which a seal may hold but need not.
const OPEN_GREETING: Setting = Setting {
    sealing: Sealing::Allowed,
    ..GREETING
};

static SETTLED_CONFIGURATION: Configuration = Configuration {
    settings: &[OPEN_GREETING, MADE_UP_TOKEN],
    ..plain("ACME")
};

/// A profile that records the settings it was handed, then refuses to assemble.
struct Settled {
    seen: Mutex<Option<SettingValues>>,
}

impl Profile for Settled {
    fn name(&self) -> &str {
        "Settled"
    }

    fn configuration(&self) -> &Configuration {
        &SETTLED_CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
    }

    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async move {
            *self.seen.lock().unwrap() = Some(assembly.settings().clone());
            Err("the made-up settings were recorded".to_owned())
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

    fn readiness(&self) -> Option<ReadinessPolicy> {
        TestProfile.readiness()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        BuildReportAccess::Off
    }

    fn own_policy(&self) -> String {
        String::new()
    }

    fn messages(&self) -> Messages {
        messages_for_tests()
    }
}

#[test]
fn the_settings_reach_the_assembly() {
    let profile = Settled {
        seen: Mutex::new(None),
    };
    let directory = std::env::temp_dir().join(format!("trio-settled-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    let mut variables = acme_variables();
    variables.retain(|(name, _)| *name != "ACME_DATABASE_FILE");
    variables.extend([
        ("ACME_DATABASE_FILE", file.to_str().unwrap()),
        ("ACME_GREETING", "Hello"),
        ("ACME_MADE_UP_TOKEN", "made-up-token"),
    ]);
    let error = trio::serve(&profile, &environment(&variables)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("the made-up settings were recorded"),
        "{error}"
    );
    let seen = profile.seen.lock().unwrap().clone().unwrap();
    assert_eq!(seen.value(&OPEN_GREETING), Some("Hello"));
    assert_eq!(seen.value(&MADE_UP_TOKEN), Some("made-up-token"));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let profile = Custom {
        configuration: Configuration {
            settings: &[MADE_UP_TOKEN],
            ..plain("ACME")
        },
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        ..Custom::new()
    };
    let secrets = [
        "made-up-database-password",
        "made-up-client-secret",
        "made-up-token-secret",
    ];
    let mut variables = OIDC.to_vec();
    variables.retain(|(name, _)| *name != "ACME_OIDC_CLIENT_SECRET");
    variables.extend([
        ("ACME_OIDC_CLIENT_SECRET", "made-up-client-secret"),
        (
            "ACME_DATABASE_URL",
            "postgres://trio:made-up-database-password@127.0.0.1:1/trio",
        ),
        ("ACME_DATABASE_MAX_CONNECTIONS", "2"),
        ("ACME_BIND_ADDR", "127.0.0.1:0"),
        ("ACME_LOG", "warn"),
        ("ACME_MADE_UP_TOKEN", "made-up-token-secret"),
    ]);
    let variables = environment(&variables);
    let config = Config::from_variables(&profile, &variables).unwrap();
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let assembly = Assembly::new(
        store.store(),
        config.sign_in.clone(),
        "127.0.0.1:1".parse().unwrap(),
        config.settings.clone(),
    );
    for printed in [
        format!("{variables:?}"),
        format!("{config:?}"),
        format!("{assembly:?}"),
    ] {
        for secret in secrets {
            assert!(!printed.contains(secret), "{secret}: {printed}");
        }
    }
    // What is not secret stays readable.
    let printed = format!("{config:?}");
    for shown in [
        "host: \"127.0.0.1\"",
        "port: 1",
        "database: Some(\"trio\")",
        "max_connections: 2",
        "MADE_UP_TOKEN: <secret>",
    ] {
        assert!(printed.contains(shown), "{shown}: {printed}");
    }
    assert!(
        format!("{variables:?}").contains("ACME_MADE_UP_TOKEN"),
        "{variables:?}"
    );
}

// The build report and the policy digest.

/// A planned module, which the catalog and the build report list but which serves
/// nothing yet.
const LATER: Module = Module {
    id: "later",
    name: "Later",
    summary: "Will keep what comes later.",
    status: Status::Planned,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/later"),
};

/// A module of the application's own that serves the build report.
const REPORTS: Module = Module {
    id: "reports",
    name: "Reports",
    summary: "Shows what the program was built with.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/reports"),
};

/// The application's own endpoint for the build report, here for anyone signed in: the
/// report the request carries, or `null` without one.
async fn own_build_report(report: Option<Extension<Arc<BuildReport>>>) -> Json<Value> {
    Json(match report {
        Some(Extension(report)) => serde_json::to_value(&*report).unwrap(),
        None => Value::Null,
    })
}

/// The greetings module, and the reports module with its endpoint.
fn reporting_application() -> App {
    application().module(
        REPORTS,
        Router::new().route("/build", get(own_build_report)),
    )
}

/// A profile whose application brings its own components and the reports module, with
/// short policies, so its policy text reads whole.
struct OwnReport {
    access: BuildReportAccess,
    configuration: Configuration,
    stamp: Option<&'static BuildStamp>,
    own_policy: &'static str,
}

impl OwnReport {
    /// The profile without a stamp or a policy of its own, with the build report read
    /// as `access` says.
    fn new(access: BuildReportAccess) -> OwnReport {
        OwnReport {
            access,
            configuration: plain("OWN_CORE"),
            stamp: None,
            own_policy: "",
        }
    }
}

impl Profile for OwnReport {
    fn name(&self) -> &str {
        "Another made-up application"
    }

    fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        self.stamp
    }

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(reporting_application().component(HeaderAuthentication)) })
    }

    fn storage(&self) -> Storage {
        Storage::Embedded(EmbeddedPolicy::for_tests())
    }

    fn components(&self) -> Components {
        Components::Application { sign_in: None }
    }

    fn service_policy(&self) -> ServicePolicy {
        TestProfile.service_policy()
    }

    fn readiness(&self) -> Option<ReadinessPolicy> {
        TestProfile.readiness()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        None
    }

    fn build_report(&self) -> BuildReportAccess {
        self.access
    }

    fn own_policy(&self) -> String {
        self.own_policy.to_owned()
    }

    fn messages(&self) -> Messages {
        messages_for_tests()
    }
}

/// Whether `digest` is `sha256:` and 64 lowercase hex digits.
fn is_digest(digest: &Value) -> bool {
    digest
        .as_str()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

#[test]
fn the_build_report_is_for_administrators() {
    let profile = Custom {
        sign_in: SignIn::local_for_tests(),
        guard: GuardPolicy {
            limits: None,
            ..GuardPolicy::for_tests()
        },
        build_report: BuildReportAccess::Administrators,
        ..Custom::new()
    };
    assert_eq!(trio::validate(&profile), Ok(()));
    let directory = std::env::temp_dir().join(format!("trio-build-report-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    let variables = environment(&[
        ("ACME_PUBLIC_URL", "http://127.0.0.1:1"),
        ("ACME_DATABASE_FILE", file.to_str().unwrap()),
    ]);
    trio::add_administrator(
        &profile,
        "ada",
        "Ada",
        "ada's long password".to_owned(),
        &variables,
    )
    .unwrap();
    let store = Embedded::open(&file, &EmbeddedPolicy::for_tests()).unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let sign_in = SignInConfig::LocalAccounts(trio::LocalAccountConfig {
            public_url: "http://127.0.0.1:1".to_owned(),
        });
        let router = trio::build(
            &profile,
            application().planned(LATER),
            store.store(),
            Some(sign_in),
        )
        .await
        .unwrap();
        let session = |person_id: &'static str, password: &'static str| {
            let router = router.clone();
            async move {
                let signed_in = Call::new(Method::POST, "/auth/sign-in")
                    .form(&[("person_id", person_id), ("password", password)])
                    .send(&router)
                    .await;
                assert_eq!(signed_in.status, StatusCode::SEE_OTHER, "{person_id}");
                format!("trio_session={}", signed_in.cookie("trio_session").unwrap())
            }
        };
        let ada = session("ada", "ada's long password").await;
        let created = Call::new(Method::POST, "/api/v1/trio/identity/accounts")
            .header("cookie", &ada)
            .json(json!({
                "person_id": "ben",
                "name": "Ben",
                "password": "ben's long password",
                "administrator": false,
            }))
            .send(&router)
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let ben = session("ben", "ben's long password").await;

        let anonymous = Call::get(trio::BUILD_REPORT_PATH).send(&router).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
        assert_eq!(anonymous.code(), "unauthenticated");
        let member = Call::get(trio::BUILD_REPORT_PATH)
            .header("cookie", &ben)
            .send(&router)
            .await;
        assert_eq!(member.status, StatusCode::FORBIDDEN);
        assert_eq!(member.code(), "administrators_only");

        let read = Call::get(trio::BUILD_REPORT_PATH)
            .header("cookie", &ada)
            .send(&router)
            .await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.body);
        let report = &read.body;
        assert_eq!(report["profile"], "Acme");
        assert_eq!(
            report["trio"],
            json!({"version": env!("CARGO_PKG_VERSION"), "revision": null})
        );
        assert_eq!(report["features"], json!([]));
        assert_eq!(report["components"], "trio");
        assert_eq!(report["storage"], "embedded");
        assert_eq!(report["sign_in"], "local_accounts");
        assert_eq!(
            report["options"],
            json!([
                {"name": "audit", "on": true},
                {"name": "limits", "on": false},
                {"name": "switches", "on": true},
                {"name": "lockdown", "on": true},
                {"name": "unknown_variables", "on": false},
                {"name": "sealed_configuration", "on": false},
            ])
        );
        assert!(is_digest(&report["declarations_digest"]), "{report}");
        assert_eq!(report["declarations_digest"], plain("ACME").digest());
        assert!(is_digest(&report["policy_digest"]), "{report}");
        assert_eq!(report["policy_digest"], trio::policy_digest(&profile));
        assert_eq!(report["seal"], Value::Null);
        assert_eq!(
            report["modules"],
            json!([
                {"id": "greetings", "name": "Greetings", "status": "active"},
                {"id": "later", "name": "Later", "status": "planned"},
            ])
        );
        assert_eq!(report.as_object().unwrap().len(), 11, "{report}");
        // Reading it changes nothing, so the audit trail keeps only the accounts made,
        // the service's start, which the command line does not record, and the
        // sign-ins.
        let actions: Vec<Value> = store
            .events()
            .into_iter()
            .map(|(_, event)| event["action"].clone())
            .collect();
        assert_eq!(
            actions,
            [
                "identity.create_account",
                "trio.start",
                "identity.sign_in",
                "identity.create_account",
                "identity.sign_in",
            ]
        );
    });
    drop(store);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[tokio::test]
async fn with_the_build_report_off_nothing_serves_it() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let missing = trio.get(trio::BUILD_REPORT_PATH, &ada).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "not_found");
}

#[tokio::test]
async fn the_build_report_reaches_an_applications_own_endpoint() {
    for access in [BuildReportAccess::Application, BuildReportAccess::Off] {
        let profile = OwnReport::new(access);
        assert_eq!(trio::validate(&profile), Ok(()));
        let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let app = assembled(&profile, &store).await;
        let router = trio::build(&profile, app, store.store(), None)
            .await
            .unwrap();
        let read = |path: &'static str| Call::get(path).header(MADE_UP_PERSON, "ben").send(&router);
        // Trio serves it nowhere itself; the application's endpoint is behind its own
        // sign-in.
        let trios = read(trio::BUILD_REPORT_PATH).await;
        assert_eq!(trios.status, StatusCode::NOT_FOUND, "{access:?}");
        let anonymous = Call::get("/api/v1/reports/build").send(&router).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{access:?}");
        let own = read("/api/v1/reports/build").await;
        assert_eq!(own.status, StatusCode::OK, "{access:?}: {}", own.body);
        if access == BuildReportAccess::Off {
            assert_eq!(own.body, Value::Null);
            continue;
        }
        let report = &own.body;
        assert_eq!(report["profile"], "Another made-up application");
        assert_eq!(report["components"], "application");
        assert_eq!(report["storage"], "embedded");
        assert_eq!(report["sign_in"], Value::Null);
        assert_eq!(
            report["options"],
            json!([
                {"name": "unknown_variables", "on": false},
                {"name": "sealed_configuration", "on": false},
            ])
        );
        assert_eq!(report["policy_digest"], trio::policy_digest(&profile));
        assert_eq!(
            report["modules"],
            json!([
                {"id": "greetings", "name": "Greetings", "status": "active"},
                {"id": "reports", "name": "Reports", "status": "active"},
            ])
        );
    }
}

#[tokio::test]
async fn only_trios_components_serve_the_build_report_themselves() {
    let refusal = "the build report is served to administrators only with Trio's components; \
                   choose BuildReportAccess::Application and serve it from a module";
    let profile = OwnReport::new(BuildReportAccess::Administrators);
    assert_eq!(trio::validate(&profile), Err(refusal.to_owned()));
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let app = assembled(&profile, &store).await;
    match trio::build(&profile, app, store.store(), None).await {
        Err(StartError::Component {
            component: "profile",
            message,
        }) => assert_eq!(message, refusal),
        other => panic!("expected the profile to be refused, got {:?}", other.err()),
    }
    // Nothing was prepared.
    assert!(store.declared().is_empty());
    // With Trio's components, Trio serves it to administrators.
    let trios = Custom {
        build_report: BuildReportAccess::Administrators,
        ..Custom::new()
    };
    assert_eq!(trio::validate(&trios), Ok(()));
}

/// Made-up features of a build, unsorted.
const MADE_UP_FEATURES: [&str; 2] = ["made-up-extra", "embedded"];

#[test]
fn the_policy_digest_follows_the_policy() {
    let digest = |profile: &Custom| trio::policy_digest(profile);
    let stamped = |features: &[&str], revision: Option<&str>| {
        Some(trio_settings::testing::stamp(
            &plain("ACME"),
            revision,
            features,
            None,
        ))
    };
    let base = Custom::new();
    // The same profile twice gives the same digest, whatever the application assembles.
    assert_eq!(digest(&base), digest(&Custom::new()));
    let differing = [
        (
            "a policy value",
            Custom {
                service: ServicePolicy {
                    max_request_body_bytes: 3_211,
                    ..TestProfile.service_policy()
                },
                ..Custom::new()
            },
        ),
        (
            "an option",
            Custom {
                audit: None,
                ..Custom::new()
            },
        ),
        (
            "readiness",
            Custom {
                readiness: None,
                ..Custom::new()
            },
        ),
        (
            "how readiness answers",
            Custom {
                readiness: Some(ReadinessPolicy {
                    show_failed_checks: false,
                    ..TestProfile.readiness().unwrap()
                }),
                ..Custom::new()
            },
        ),
        (
            "the build report",
            Custom {
                build_report: BuildReportAccess::Administrators,
                ..Custom::new()
            },
        ),
        (
            "the own policy",
            Custom {
                own_policy: "made-up rule = on\n".to_owned(),
                ..Custom::new()
            },
        ),
        (
            "a stamp",
            Custom {
                stamp: stamped(&[], None),
                ..Custom::new()
            },
        ),
        (
            "the base language",
            Custom {
                messages: Messages {
                    base_language: "fr",
                    ..messages_for_tests()
                },
                ..Custom::new()
            },
        ),
        (
            "the pack policy",
            Custom {
                messages: Messages {
                    policy: PackPolicy {
                        refuse_bidi_controls: false,
                        ..TEST_PACK_POLICY
                    },
                    ..messages_for_tests()
                },
                ..Custom::new()
            },
        ),
        (
            "the refusal map",
            Custom {
                messages: Messages {
                    refusal_key: |reason| match reason {
                        Reason::Internal => "test.storage_unavailable",
                        other => test_refusal_key(other),
                    },
                    ..messages_for_tests()
                },
                ..Custom::new()
            },
        ),
    ];
    for (what, profile) in &differing {
        assert_ne!(digest(&base), digest(profile), "{what}");
    }

    // The development tools, offered and how.
    let tools = Custom {
        development_tools: Some(DevToolsPolicy::for_tests()),
        ..Custom::new()
    };
    let more_lines = Custom {
        development_tools: Some(DevToolsPolicy {
            max_output_lines: 6,
            ..DevToolsPolicy::for_tests()
        }),
        ..Custom::new()
    };
    let checked = Custom {
        development_tools: Some(DevToolsPolicy {
            access: DevToolsAccess::Check(|_| true),
            ..DevToolsPolicy::for_tests()
        }),
        ..Custom::new()
    };
    assert_ne!(digest(&base), digest(&tools));
    assert_ne!(digest(&tools), digest(&more_lines));
    assert_ne!(digest(&tools), digest(&checked));
    assert!(trio::policy_text(&checked).contains("access: Check,"));

    // One feature more changes it; Trio's revision, which is code, does not.
    let embedded = Custom {
        stamp: stamped(&["embedded"], Some(REVISION)),
        ..Custom::new()
    };
    let extended = Custom {
        stamp: stamped(&MADE_UP_FEATURES, Some(REVISION)),
        ..Custom::new()
    };
    let elsewhere = Custom {
        stamp: stamped(
            &["embedded"],
            Some("fedcba9876543210fedcba9876543210fedcba98"),
        ),
        ..Custom::new()
    };
    assert_ne!(digest(&embedded), digest(&extended));
    assert_eq!(digest(&embedded), digest(&elsewhere));

    // The seal, its values and its mode alike.
    let welcome = sealed(
        SealMode::Development,
        &[("ACME_GREETING", "Sealed welcome")],
    );
    let other = sealed(SealMode::Development, &[("ACME_GREETING", "Other welcome")]);
    let release = sealed(SealMode::Release, &[("ACME_GREETING", "Sealed welcome")]);
    assert_eq!(
        digest(&welcome),
        digest(&sealed(
            SealMode::Development,
            &[("ACME_GREETING", "Sealed welcome")]
        ))
    );
    assert_ne!(digest(&welcome), digest(&other));
    assert_ne!(digest(&welcome), digest(&release));

    // The canonical text, pinned for a made-up profile. The test map gives each reason
    // its own name under `test.`, sorted by Trio's key.
    let mut keys: Vec<&str> = Reason::ALL.iter().map(|reason| reason.key()).collect();
    keys.sort_unstable();
    let test_refusals = keys
        .iter()
        .map(|key| format!("({key:?}, {:?})", key.replace("trio.", "test.")))
        .collect::<Vec<_>>()
        .join(", ");
    let pinned = OwnReport {
        access: BuildReportAccess::Application,
        configuration: SEALED,
        stamp: Some(trio_settings::testing::stamp(
            &SEALED,
            Some(REVISION),
            &MADE_UP_FEATURES,
            Some((
                SealMode::Development,
                &[("ACME_GREETING", "Sealed welcome")],
            )),
        )),
        own_policy: "made-up rule = on\n",
    };
    assert_eq!(
        trio::policy_text(&pinned),
        "trio policy 1\n\
         profile Another made-up application\n\
         declarations sha256:43fa9215fa49ee5ade35e480f7923da3b0d7f396670187a80b21c23b6a7550f6\n\
         features embedded,made-up-extra\n\
         seal sha256:c8771267aa12182ec499f034d60bffa08646493fbe3f35d96067462b1e8abf5f\n\
         storage Embedded(EmbeddedPolicy { write_wait_timeout: 19s })\n\
         components Application { sign_in: None }\n\
         service ServicePolicy { max_request_body_bytes: 3210, listen: AnyAddress, \
         forwarded_for: TrustedProxies }\n\
         readiness Some(ReadinessPolicy { check_timeout: 750ms, show_failed_checks: true })\n\
         development-tools None\n\
         build-report Application\n\
         messages MessagesPolicy { base_language: \"en\", languages: [\"en\", \"fr\"], \
         policy: PackPolicy { max_pack_bytes: 4096, max_text_chars: 120, max_name_chars: 30, \
         max_language_chars: 20, refuse_bidi_controls: true }, refusals: [REFUSALS] }\n\
         own sha256:7e671e330d92a5d1ee71b8cbed51d26551d1aa7822308ad25e517661caee43d2\n"
            .replace("REFUSALS", &test_refusals)
    );
    assert_eq!(
        trio::policy_digest(&pinned),
        "sha256:7e84192cad1d9580048501c7f0788ea5db9cca2cc17f8db21181cd9a3d491d71"
    );
}

#[tokio::test]
async fn the_report_names_the_features_and_the_seal() {
    let profile = Custom {
        configuration: SEALED,
        stamp: Some(trio_settings::testing::stamp(
            &SEALED,
            Some(REVISION),
            &MADE_UP_FEATURES,
            Some((
                SealMode::Development,
                &[("ACME_LOG", "debug"), ("ACME_GREETING", "Sealed welcome")],
            )),
        )),
        build_report: BuildReportAccess::Application,
        ..Custom::new()
    };
    assert_eq!(trio::validate(&profile), Ok(()));
    let report = BuildReport::of(&profile, &reporting_application());
    assert_eq!(
        report.trio,
        ReportedTrio {
            version: env!("CARGO_PKG_VERSION"),
            revision: Some(REVISION),
        }
    );
    assert_eq!(report.features, ["embedded", "made-up-extra"]);
    assert_eq!(report.declarations_digest, SEALED.digest());
    assert_eq!(report.policy_digest, trio::policy_digest(&profile));
    assert_eq!(
        report.options[4..],
        [
            ReportedOption {
                name: "unknown_variables",
                on: true,
            },
            ReportedOption {
                name: "sealed_configuration",
                on: true,
            },
        ]
    );
    // The seal holds no secret, so neither does the report.
    assert_eq!(
        report.seal,
        Some(ReportedSeal {
            mode: "development",
            digest: seal_of(&profile).digest,
            settings: vec![
                ReportedSetting {
                    name: "ACME_GREETING",
                    value: "Sealed welcome",
                },
                ReportedSetting {
                    name: "ACME_LOG",
                    value: "debug",
                },
            ],
        })
    );
    let release = sealed(SealMode::Release, &[("ACME_GREETING", "Welcome")]);
    assert_eq!(
        BuildReport::of(&release, &App::new()).seal.unwrap().mode,
        "release"
    );

    // With Trio's components, every request carries it too, for a module to serve.
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &profile,
        reporting_application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    let own = Call::get("/api/v1/reports/build")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    assert_eq!(own.body, serde_json::to_value(&report).unwrap());
    assert_eq!(
        own.body["seal"]["settings"],
        json!([
            {"name": "ACME_GREETING", "value": "Sealed welcome"},
            {"name": "ACME_LOG", "value": "debug"},
        ])
    );
    // Trio does not serve it itself.
    let trios = Call::get(trio::BUILD_REPORT_PATH)
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(trios.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn on_postgresql_the_build_report_names_the_adapter() {
    let provider = FakeProvider::start().await;
    let database = TestDatabase::new().await;
    let profile = Custom {
        storage: Storage::Postgres(PoolPolicy::for_tests()),
        build_report: BuildReportAccess::Administrators,
        ..Custom::new()
    };
    let router = trio::build(
        &profile,
        postgres_application(GREETINGS_SQL),
        database.store().await,
        signing_in(&provider),
    )
    .await
    .unwrap();
    let ada = provider.sign_in(&router, &ada()).await.unwrap();
    let read = Call::get(trio::BUILD_REPORT_PATH)
        .header("cookie", &ada)
        .send(&router)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body["storage"], "postgres");
    assert_eq!(read.body["sign_in"], "openid_connect");
    assert_eq!(read.body["policy_digest"], trio::policy_digest(&profile));
    let on_embedded = Custom {
        build_report: BuildReportAccess::Administrators,
        ..Custom::new()
    };
    assert_ne!(
        trio::policy_digest(&profile),
        trio::policy_digest(&on_embedded)
    );
}

// Messages: the profile's packs, its refusal map, and the layer that shows errors in its
// words.

/// A route of the greetings module that refuses with an application error of the test
/// packs.
async fn refused_greeting() -> ApiError {
    ApiError::keyed(
        StatusCode::CONFLICT,
        "greeting_refused",
        "test.greeting_refused",
    )
    .with("name", "Ada")
}

/// A route that sets its own message, under a key the test packs lack.
async fn fixed_greeting() -> ApiError {
    ApiError::keyed(StatusCode::CONFLICT, "greeting_fixed", "greetings.fixed")
        .with_message("Fixed.")
}

/// A change only administrators may make, refused with one of Trio's reasons.
async fn administrators_greeting(actor: Actor) -> Result<StatusCode, ApiError> {
    actor.require_administrator()?;
    Ok(StatusCode::NO_CONTENT)
}

/// A 403 written by hand, without an `ApiError` in its extensions.
async fn hand_made_refusal() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": {
            "code": "hand_made",
            "key": "greetings.hand_made",
            "message": "Made up by hand.",
        }})),
    )
        .into_response()
}

/// The profile's text of a key, rendered through the localizer every request carries.
async fn rendered(Extension(localizer): Extension<Arc<trio::Localizer>>) -> String {
    let parameters = json!({"name": "Bea"});
    localizer.catalog().render(
        localizer.catalog().base_language(),
        "test.greeting_refused",
        parameters.as_object().unwrap(),
    )
}

/// The greetings module with routes that answer errors of each kind.
fn messages_application() -> App {
    let routes = Router::new()
        .route("/", get(list).post(send))
        .route("/refused", get(refused_greeting))
        .route("/fixed", get(fixed_greeting))
        .route(
            "/administrators",
            axum::routing::post(administrators_greeting),
        )
        .route("/hand-made", axum::routing::post(hand_made_refusal))
        .route("/rendered", get(rendered));
    App::new()
        .module(GREETINGS, routes)
        .embedded_tables("greetings", &["greetings"])
}

/// Sends a GET with `cookie` and gives back the raw response.
async fn raw_get(router: &Router, path: &str, cookie: &str) -> Response {
    use tower::ServiceExt;
    let mut request = axum::http::Request::get(path)
        .header("cookie", cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
    ));
    router.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn errors_are_shown_in_the_profiles_words() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &TestProfile,
        messages_application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();

    // One of Trio's refusals takes the profile's key and text; the code stays Trio's.
    let anonymous = Call::get("/api/v1/greetings").send(&router).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        anonymous.body,
        json!({"error": {
            "code": "unauthenticated",
            "key": "test.unauthenticated",
            "message": "Test: unauthenticated.",
        }})
    );

    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    // An application error whose key the packs hold is rendered from them.
    let refused = Call::get("/api/v1/greetings/refused")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        refused.body,
        json!({"error": {
            "code": "greeting_refused",
            "key": "test.greeting_refused",
            "message": "Test: Ada may not be greeted.",
            "parameters": {"name": "Ada"},
        }})
    );
    // One that sets its own message under a key the packs lack passes unchanged.
    let fixed = Call::get("/api/v1/greetings/fixed")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(fixed.status, StatusCode::CONFLICT);
    assert_eq!(
        fixed.body,
        json!({"error": {
            "code": "greeting_fixed",
            "key": "greetings.fixed",
            "message": "Fixed.",
        }})
    );
    // axum's own 405 carries no ApiError and passes untouched.
    let unrouted = Call::new(Method::PUT, "/api/v1/greetings")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(unrouted.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(unrouted.body, json!(""));
    // A handler renders the profile's texts through the localizer every request carries.
    let text = Call::get("/api/v1/greetings/rendered")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(text.body, json!("Test: Bea may not be greeted."));
    // A parameter the profile's text leaves out is still carried.
    let missing = Call::get("/api/v1/modules/nowhere")
        .header("cookie", &ben)
        .send(&router)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["error"]["key"], "test.module_not_found");
    assert_eq!(
        missing.body["error"]["message"],
        "Test: module not found (nowhere)."
    );
    assert_eq!(missing.body["error"]["parameters"]["module_id"], "nowhere");
}

#[tokio::test]
async fn refusals_are_audited_in_the_profiles_words() {
    let provider = FakeProvider::start().await;
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = trio::build(
        &TestProfile,
        messages_application(),
        store.store(),
        signing_in(&provider),
    )
    .await
    .unwrap();
    let ben = provider.sign_in(&router, &ben()).await.unwrap();
    for path in [
        "/api/v1/greetings/administrators",
        "/api/v1/greetings/hand-made",
    ] {
        let refused = Call::new(Method::POST, path)
            .header("cookie", &ben)
            .send(&router)
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
    }
    let refusals: Vec<Value> = store
        .events()
        .into_iter()
        .map(|(_, event)| event)
        .filter(|event| event["outcome"] == "refused")
        .map(|event| json!([event["action"], event["detail"]]))
        .collect();
    assert_eq!(
        refusals,
        [
            // The profile's key and text, as the member was shown them.
            json!([
                "POST /api/v1/greetings/administrators",
                {
                    "code": "administrators_only",
                    "key": "test.administrators_only",
                    "message": "Test: administrators only.",
                }
            ]),
            // A refusal written by hand is read from its body, with its own code.
            json!([
                "POST /api/v1/greetings/hand-made",
                {
                    "code": "hand_made",
                    "key": "greetings.hand_made",
                    "message": "Made up by hand.",
                }
            ]),
        ]
    );
}

#[tokio::test]
async fn a_localized_429_keeps_its_headers_and_parameters() {
    let trio = trio().await;
    let ada = trio.sign_in(&ada()).await;
    let ben = trio.sign_in(&ben()).await;
    trio.limits(&ada, 4, 1).await;
    let first = trio.get("/api/v1/greetings", &ben).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let flooded = raw_get(&trio.router, "/api/v1/greetings", &ben).await;
    assert_eq!(flooded.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = flooded.headers()[RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let length = flooded
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .map(|value| value.to_str().unwrap().parse::<u64>().unwrap());
    let hint = axum::body::HttpBody::size_hint(flooded.body()).exact();
    let bytes = axum::body::to_bytes(flooded.into_body(), usize::MAX)
        .await
        .unwrap();
    // The body's length is the new body's, whether or not a header states it.
    assert_eq!(hint, Some(bytes.len() as u64));
    assert!(length.is_none_or(|length| length == bytes.len() as u64));
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body,
        json!({"error": {
            "code": "too_many_requests",
            "key": "test.too_many_requests",
            "message": format!("Test: too many requests ({wait})."),
            "parameters": {"retry_after_seconds": wait},
        }})
    );
}

/// `json` as a pack source that lives as long as the test program.
fn leaked(language: &'static str, json: String) -> PackSource {
    PackSource {
        language,
        json: Box::leak(json.into_boxed_str()),
    }
}

/// The test packs of `language`, as JSON, with `change` made to their texts.
fn test_pack(language: &str, change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let json = match language {
        "en" => include_str!("packs/en.json"),
        _ => include_str!("packs/fr.json"),
    };
    let mut pack: Value = serde_json::from_str(json).unwrap();
    change(pack["strings"].as_object_mut().unwrap());
    serde_json::to_string(&pack).unwrap()
}

/// Core packs of English and French, each changed as given.
fn core_packs(
    english: impl FnOnce(&mut serde_json::Map<String, Value>),
    french: impl FnOnce(&mut serde_json::Map<String, Value>),
) -> &'static [PackSet] {
    let packs = vec![
        leaked("en", test_pack("en", english)),
        leaked("fr", test_pack("fr", french)),
    ];
    Box::leak(Box::new([PackSet {
        owner: Owner::Core,
        packs: Box::leak(packs.into_boxed_slice()),
    }]))
}

static GREETINGS_PACKS: &[PackSource] = &[
    PackSource {
        language: "en",
        json: r#"{"language": "en", "name": "English", "direction": "ltr",
                 "strings": {"greetings.hello": "Hello, {name}."}}"#,
    },
    PackSource {
        language: "fr",
        json: r#"{"language": "fr", "name": "Français", "direction": "ltr",
                 "strings": {"greetings.hello": "Bonjour, {name}."}}"#,
    },
];

#[test]
fn messages_that_do_not_hold_together_are_refused() {
    let keep = |_: &mut serde_json::Map<String, Value>| {};
    let with = |messages: Messages| Custom {
        messages,
        ..Custom::new()
    };
    let cases = [
        (
            Messages {
                refusal_key: |reason| match reason {
                    Reason::Unauthenticated => "test.nowhere",
                    other => test_refusal_key(other),
                },
                ..messages_for_tests()
            },
            "messages: Unauthenticated maps to test.nowhere, which the en pack lacks".to_owned(),
        ),
        (
            Messages {
                refusal_key: |reason| match reason {
                    Reason::Unauthenticated => "test.too_many_requests",
                    other => test_refusal_key(other),
                },
                ..messages_for_tests()
            },
            "messages: test.too_many_requests uses {retry_after_seconds}, which \
             Unauthenticated does not give"
                .to_owned(),
        ),
        (
            Messages {
                refusal_key: |reason| match reason {
                    Reason::Unauthenticated => "trio.unauthenticated",
                    other => test_refusal_key(other),
                },
                ..messages_for_tests()
            },
            "messages: Unauthenticated maps to trio.unauthenticated, in the trio namespace \
             Trio keeps for itself"
                .to_owned(),
        ),
        (
            Messages {
                packs: core_packs(
                    |strings| {
                        for index in 0..40 {
                            strings.insert(
                                format!("test.padding_{index}"),
                                json!("Made-up padding to grow the pack."),
                            );
                        }
                    },
                    keep,
                ),
                ..messages_for_tests()
            },
            "messages: The pack is 5309 bytes, more than the 4096 allowed".to_owned(),
        ),
        (
            Messages {
                packs: core_packs(keep, |strings| {
                    strings.remove("test.lockdown");
                }),
                ..messages_for_tests()
            },
            "messages: The pack for fr of the core is incomplete; missing: test.lockdown"
                .to_owned(),
        ),
        (
            Messages {
                packs: Box::leak(Box::new([
                    TEST_PACKS[0],
                    PackSet {
                        owner: Owner::Module("greetings"),
                        packs: GREETINGS_PACKS,
                    },
                ])),
                ..messages_for_tests()
            },
            "messages: module packs are declared with App::messages".to_owned(),
        ),
        (
            Messages {
                base_language: "de",
                ..messages_for_tests()
            },
            "messages: The languages of the core lack the base language".to_owned(),
        ),
        (
            Messages {
                packs: &[],
                ..messages_for_tests()
            },
            "messages: the base language en has no pack".to_owned(),
        ),
    ];
    for (messages, expected) in cases {
        let profile = with(messages);
        let error = trio::validate(&profile).unwrap_err();
        assert!(error.contains(&expected), "{expected}: {error}");
        // A start is refused with the same problem, before anything is written.
        let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let started = runtime.block_on(trio::build(&profile, application(), store.store(), None));
        let error = started.unwrap_err().to_string();
        assert!(error.contains(&expected), "{expected}: {error}");
    }
    // The module set alone is fine to merge: only its place in the profile is refused.
    let error = trio::validate(&with(Messages {
        packs: Box::leak(Box::new([
            TEST_PACKS[0],
            PackSet {
                owner: Owner::Module("greetings"),
                packs: GREETINGS_PACKS,
            },
        ])),
        ..messages_for_tests()
    }))
    .unwrap_err();
    assert_eq!(error.matches("messages: ").count(), 1, "{error}");
    // Two reasons may share a key, and a text may leave a parameter out.
    let shared = with(Messages {
        refusal_key: |reason| match reason {
            Reason::QueryLimitOutOfRange => "test.query_before_too_small",
            Reason::TooManyRequests => "test.unauthenticated",
            other => test_refusal_key(other),
        },
        ..messages_for_tests()
    });
    assert_eq!(trio::validate(&shared), Ok(()));
}

#[test]
fn the_test_packs_name_every_reason() {
    let pack: Value = serde_json::from_str(include_str!("packs/en.json")).unwrap();
    for reason in Reason::ALL {
        let key = test_refusal_key(*reason);
        assert_eq!(key, reason.key().replace("trio.", "test."));
        assert!(pack["strings"].get(key).is_some(), "{key}");
    }
}

#[test]
fn the_templates_pack_names_every_reason() {
    let pack =
        trio::trio_i18n::parse_trusted(include_str!("../../../profiles/template/locales/en.json"))
            .unwrap();
    assert_eq!(pack.language, "en");
    let expected: std::collections::BTreeSet<String> = Reason::ALL
        .iter()
        .map(|reason| reason.key().replace("trio.", "template."))
        .collect();
    let keys: std::collections::BTreeSet<String> = pack.strings.keys().cloned().collect();
    assert_eq!(keys, expected);
    for reason in Reason::ALL {
        let text = &pack.strings[&reason.key().replace("trio.", "template.")];
        for name in trio::trio_i18n::placeholders(text) {
            assert!(reason.parameters().contains(&name), "{reason:?}: {name}");
        }
    }
}

const TOOLBOX: Module = Module {
    id: "toolbox",
    name: "Toolbox",
    summary: "Mounts the development tools.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/toolbox"),
};

/// A made-up tool that passes when it runs with a delegated session.
const SESSION_TOOLS: &[DevTool] = &[DevTool {
    id: "session",
    command: &["sh", "-c", r#"test -n "$TOOL_SESSION""#],
    address_argument: None,
    session_variable: Some("TOOL_SESSION"),
}];

#[test]
fn an_administrator_runs_a_development_tool_with_a_delegated_session() {
    let profile = Custom {
        sign_in: SignIn::local_for_tests(),
        guard: GuardPolicy {
            limits: None,
            ..GuardPolicy::for_tests()
        },
        development_tools: Some(DevToolsPolicy {
            tools: SESSION_TOOLS,
            ..DevToolsPolicy::for_tests()
        }),
        ..Custom::new()
    };
    assert_eq!(trio::validate(&profile), Ok(()));
    let directory =
        std::env::temp_dir().join(format!("trio-development-tools-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("records.redb");
    let variables = environment(&[
        ("ACME_PUBLIC_URL", "http://127.0.0.1:1"),
        ("ACME_DATABASE_FILE", file.to_str().unwrap()),
    ]);
    trio::add_administrator(
        &profile,
        "ada",
        "Ada",
        "ada's long password".to_owned(),
        &variables,
    )
    .unwrap();
    let store = Embedded::open(&file, &EmbeddedPolicy::for_tests()).unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let sign_in = SignInConfig::LocalAccounts(trio::LocalAccountConfig {
            public_url: "http://127.0.0.1:1".to_owned(),
        });
        let assembly = Assembly::new(
            store.store(),
            Some(sign_in.clone()),
            "127.0.0.1:1".parse().unwrap(),
            SettingValues::default(),
        );
        let tools = trio::development_tools(&profile, &assembly, None)
            .unwrap()
            .unwrap();
        let router = trio::build(
            &profile,
            application().module(TOOLBOX, tools.routes()),
            store.store(),
            Some(sign_in),
        )
        .await
        .unwrap();
        let session = |person_id: &'static str, password: &'static str| {
            let router = router.clone();
            async move {
                let signed_in = Call::new(Method::POST, "/auth/sign-in")
                    .form(&[("person_id", person_id), ("password", password)])
                    .send(&router)
                    .await;
                assert_eq!(signed_in.status, StatusCode::SEE_OTHER, "{person_id}");
                format!("trio_session={}", signed_in.cookie("trio_session").unwrap())
            }
        };
        let ada = session("ada", "ada's long password").await;
        let created = Call::new(Method::POST, "/api/v1/trio/identity/accounts")
            .header("cookie", &ada)
            .json(json!({
                "person_id": "ben",
                "name": "Ben",
                "password": "ben's long password",
                "administrator": false,
            }))
            .send(&router)
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let ben = session("ben", "ben's long password").await;

        let started = Call::new(Method::POST, "/api/v1/toolbox/runs")
            .header("cookie", &ada)
            .json(json!({"tool": "session"}))
            .send(&router)
            .await;
        assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
        let mut run = Value::Null;
        for _ in 0..400 {
            let overview = Call::get("/api/v1/toolbox")
                .header("cookie", &ada)
                .send(&router)
                .await;
            assert_eq!(overview.status, StatusCode::OK, "{}", overview.body);
            run = overview.body["run"].clone();
            if run["status"] != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(run["status"], "passed", "{run}");
        // The session the run had was opened for Ada, and ended once the run did.
        let delegated: Vec<Value> = store
            .events()
            .into_iter()
            .map(|(_, event)| event)
            .filter(|event| {
                event["action"]
                    .as_str()
                    .is_some_and(|action| action.contains("delegated"))
            })
            .map(|event| json!([event["action"], event["actor_id"]]))
            .collect();
        assert_eq!(
            delegated,
            [
                json!(["identity.session_delegated", "ada"]),
                json!(["identity.delegated_session_ended", "ada"]),
            ]
        );

        let member = Call::get("/api/v1/toolbox")
            .header("cookie", &ben)
            .send(&router)
            .await;
        assert_eq!(member.status, StatusCode::FORBIDDEN);
        assert_eq!(member.code(), "forbidden");
        assert_eq!(member.body["error"]["key"], "test.dev_tools_refused");
    });
    drop(store);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_release_build_refuses_the_development_tools_when_the_profile_says_so() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let assembly = Assembly::new(
        store.store(),
        None,
        "127.0.0.1:1".parse().unwrap(),
        SettingValues::default(),
    );
    let refusing = DevToolsPolicy {
        in_release: InRelease::Refused,
        ..DevToolsPolicy::for_tests()
    };
    let with = |mode: SealMode, policy: &DevToolsPolicy| Custom {
        development_tools: Some(policy.clone()),
        ..sealed(mode, &[("ACME_GREETING", "Welcome")])
    };
    let error =
        trio::development_tools(&with(SealMode::Release, &refusing), &assembly, None).unwrap_err();
    assert_eq!(
        error,
        "the profile refuses the development tools in a release build"
    );
    let error = trio::development_tools_with(
        &with(SealMode::Release, &refusing),
        refusing.clone(),
        &assembly,
        None,
    )
    .unwrap_err();
    assert!(error.contains("release build"), "{error}");
    assert!(
        trio::development_tools(&with(SealMode::Development, &refusing), &assembly, None)
            .unwrap()
            .is_some()
    );
    let allowing = DevToolsPolicy::for_tests();
    assert!(
        trio::development_tools(&with(SealMode::Release, &allowing), &assembly, None)
            .unwrap()
            .is_some()
    );
    // Unsealed, a program is no release; without tools there are none.
    assert!(
        trio::development_tools(
            &Custom {
                development_tools: Some(refusing.clone()),
                ..Custom::new()
            },
            &assembly,
            None
        )
        .unwrap()
        .is_some()
    );
    assert!(
        trio::development_tools(&Custom::new(), &assembly, None)
            .unwrap()
            .is_none()
    );
}

/// An application with its own components that offers development tools.
struct OwnCoreTools(DevToolsPolicy);

impl Profile for OwnCoreTools {
    fn name(&self) -> &str {
        OwnCore(None).name()
    }

    fn configuration(&self) -> &Configuration {
        &OWN_CORE_CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        None
    }

    fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
        Box::pin(async { Ok(application().component(HeaderAuthentication)) })
    }

    fn storage(&self) -> Storage {
        OwnCore(None).storage()
    }

    fn components(&self) -> Components {
        OwnCore(None).components()
    }

    fn service_policy(&self) -> ServicePolicy {
        OwnCore(None).service_policy()
    }

    fn readiness(&self) -> Option<ReadinessPolicy> {
        OwnCore(None).readiness()
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        Some(self.0.clone())
    }

    fn build_report(&self) -> BuildReportAccess {
        OwnCore(None).build_report()
    }

    fn own_policy(&self) -> String {
        OwnCore(None).own_policy()
    }

    fn messages(&self) -> Messages {
        OwnCore(None).messages()
    }
}

#[test]
fn administrators_use_the_development_tools_only_with_trios_components() {
    let error = trio::validate(&OwnCoreTools(DevToolsPolicy::for_tests())).unwrap_err();
    assert!(
        error.contains(
            "DevToolsAccess::Administrators needs Trio's components; choose DevToolsAccess::Check"
        ),
        "{error}"
    );
    let checked = OwnCoreTools(DevToolsPolicy {
        access: DevToolsAccess::Check(|_| true),
        ..DevToolsPolicy::for_tests()
    });
    assert_eq!(trio::validate(&checked), Ok(()));
    // A policy that does not hold together stops it too.
    let empty = OwnCoreTools(DevToolsPolicy {
        access: DevToolsAccess::Check(|_| true),
        max_output_lines: 0,
        ..DevToolsPolicy::for_tests()
    });
    assert!(
        trio::validate(&empty)
            .unwrap_err()
            .contains("max_output_lines")
    );
    let trio_components = Custom {
        development_tools: Some(DevToolsPolicy::for_tests()),
        ..Custom::new()
    };
    assert_eq!(trio::validate(&trio_components), Ok(()));
}
