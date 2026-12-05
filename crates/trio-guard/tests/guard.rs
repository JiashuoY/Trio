//! The guard run through the real `App::start` composition, with the test
//! authenticator, the audit trail's schema, and sample modules.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{Method, StatusCode, header::RETRY_AFTER},
    routing::get,
};
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy};
use trio_core::{
    App, Component, Module, Schema, Status, Store, TrustedProxies,
    testing::{Call, Reply, TestAuthentication, TestDatabase},
};
use trio_guard::{Guard, GuardPolicy, LimitPolicy, Protection, Settings, SwitchPolicy};

/// The made-up limit policy of Trio's tests.
fn limit_policy() -> LimitPolicy {
    GuardPolicy::for_tests().limits.unwrap()
}

/// The longest switch reason the made-up policy allows.
fn max_reason_chars() -> usize {
    GuardPolicy::for_tests().switches.unwrap().max_reason_chars
}

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Says hello and keeps the greetings it was sent.",
    status: Status::Active,
    requirements: &[],
    api_prefix: Some("/api/v1/greetings"),
};

const NOTES: Module = Module {
    id: "notes",
    name: "Notes",
    summary: "Keeps notes.",
    status: Status::Active,
    requirements: &[],
    api_prefix: Some("/api/v1/notes"),
};

const LATER: Module = Module {
    id: "later",
    name: "Later",
    summary: "Not built yet.",
    status: Status::Planned,
    requirements: &[],
    api_prefix: Some("/api/v1/later"),
};

const GREETINGS_SQL: &str = "CREATE TABLE greetings (text text NOT NULL);";

const ADMIN: &str = "Test administrator:ada";
const MEMBER: &str = "Test member:ben";

/// The audit trail's schema, which the guard records its changes in.
struct AuditSchema;

impl Component for AuditSchema {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: trio_audit::SCHEMA_NAME.to_owned(),
            sql: trio_audit::SCHEMA_SQL,
        })
    }
}

#[derive(Clone)]
struct Greetings {
    store: Store,
    calls: Arc<AtomicUsize>,
}

async fn hello(State(greetings): State<Greetings>) -> Json<Value> {
    greetings.calls.fetch_add(1, Ordering::SeqCst);
    Json(json!({"greeting": "hello"}))
}

async fn send(State(greetings): State<Greetings>) -> Json<Value> {
    greetings.calls.fetch_add(1, Ordering::SeqCst);
    Json(json!({"sent": true}))
}

/// Stores a greeting in a transaction it holds open for three seconds.
async fn slow(State(greetings): State<Greetings>) -> StatusCode {
    greetings.calls.fetch_add(1, Ordering::SeqCst);
    let mut transaction = greetings.store.pool().begin().await.unwrap();
    sqlx::query("INSERT INTO greetings.greetings (text) VALUES ('slow')")
        .execute(&mut *transaction)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    transaction.commit().await.unwrap();
    StatusCode::NO_CONTENT
}

struct Harness {
    router: Router,
    guard: Guard,
    store: Store,
    calls: Arc<AtomicUsize>,
    _database: TestDatabase,
}

impl Harness {
    async fn start() -> Harness {
        Harness::behind(TrustedProxies::default()).await
    }

    /// A harness behind these reverse proxies.
    async fn behind(proxies: TrustedProxies) -> Harness {
        Harness::with(proxies, GuardPolicy::for_tests()).await
    }

    /// A harness behind these reverse proxies, keeping to `policy`.
    async fn with(proxies: TrustedProxies, policy: GuardPolicy) -> Harness {
        let database = TestDatabase::new().await;
        let store = database.store().await;
        let (router, guard, calls) = compose(&store, proxies, policy).await;
        Harness {
            router,
            guard,
            store,
            calls,
            _database: database,
        }
    }

    async fn send(&self, call: Call) -> Reply {
        call.send(&self.router).await
    }

    async fn get(&self, authorization: &str, path: &str) -> Reply {
        self.send(Call::get(path).header("authorization", authorization))
            .await
    }

    async fn put(&self, authorization: &str, path: &str, body: Value) -> Reply {
        self.send(
            Call::new(Method::PUT, path)
                .header("authorization", authorization)
                .json(body),
        )
        .await
    }

    /// Stores the limits directly and reads them into the guard, as another process
    /// changing them would.
    async fn limits(&self, settings: Settings) {
        sqlx::query(
            "UPDATE trio_guard.settings SET protection = $1, requests_per_minute = $2,
                    request_timeout_seconds = $3, refusal_wait_seconds = $4",
        )
        .bind(match settings.protection {
            Protection::On => "on",
            Protection::Off => "off",
        })
        .bind(settings.requests_per_minute as i32)
        .bind(settings.request_timeout_seconds as i32)
        .bind(settings.refusal_wait_seconds as i32)
        .execute(self.store.pool())
        .await
        .unwrap();
        self.guard.reload().await.unwrap();
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Every audit event, oldest first: action, target, outcome, actor, detail.
    async fn events(&self) -> Vec<(String, Option<String>, String, String, Value)> {
        sqlx::query_as(
            "SELECT action, target, outcome, actor_id, detail
             FROM trio_audit.events ORDER BY position",
        )
        .fetch_all(self.store.pool())
        .await
        .unwrap()
    }
}

/// A guard keeping to `policy`, recording in the audit trail of `store`.
fn new_guard(store: &Store, policy: GuardPolicy) -> Guard {
    let audit = Audit::new(store.clone(), AuditPolicy::for_tests()).unwrap();
    Guard::new(store.clone(), audit, policy).unwrap()
}

async fn compose(
    store: &Store,
    proxies: TrustedProxies,
    policy: GuardPolicy,
) -> (Router, Guard, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let greetings = Greetings {
        store: store.clone(),
        calls: calls.clone(),
    };
    let routes = Router::new()
        .route("/", get(hello).post(send))
        .route("/slow", get(slow))
        .with_state(greetings);
    let notes = Router::new().route("/", get(|| async { Json(json!({"notes": []})) }));
    let guard = new_guard(store, policy);
    let router = App::new()
        .module(GREETINGS, routes)
        .module(NOTES, notes)
        .planned(LATER)
        .storage("greetings", GREETINGS_SQL)
        .component(TestAuthentication)
        .component(AuditSchema)
        .component(guard.clone())
        .trusted_proxies(proxies)
        .start(store)
        .await
        .expect("the application starts");
    (router, guard, calls)
}

fn address(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

fn settings(requests_per_minute: u32) -> Settings {
    Settings {
        protection: Protection::On,
        requests_per_minute,
        request_timeout_seconds: 30,
        refusal_wait_seconds: 0,
    }
}

fn retry_after(reply: &Reply) -> u64 {
    reply
        .headers
        .get(RETRY_AFTER)
        .expect("a Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn a_refused_request_never_reaches_its_handler() {
    let harness = Harness::start().await;
    // One request in a bucket, refilled every fifteen seconds.
    harness.limits(settings(4)).await;
    assert_eq!(
        harness.get(MEMBER, "/api/v1/greetings").await.status,
        StatusCode::OK
    );
    let refused = harness
        .send(
            Call::new(Method::POST, "/api/v1/greetings")
                .header("authorization", MEMBER)
                .json(json!({})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.code(), "too_many_requests");
    let seconds = retry_after(&refused);
    assert!((1..=16).contains(&seconds), "{seconds}");
    assert_eq!(
        refused.body["error"]["details"]["retry_after_seconds"],
        json!(seconds)
    );
    assert_eq!(
        refused.body["error"]["message"],
        json!(format!(
            "Too many requests; try again in {seconds} seconds."
        ))
    );
    assert_eq!(harness.calls(), 1);
    // Refused requests change nothing, so none is recorded as a refused change.
    assert!(harness.events().await.is_empty());
    let refusals = harness.get(ADMIN, "/api/v1/trio/guard/refusals").await;
    assert_eq!(refusals.status, StatusCode::OK);
    assert_eq!(refusals.body[0]["client"], json!("actor:ben"));
    assert_eq!(refusals.body[0]["refused"], json!(1));
    assert!(
        refusals.body[0]["last_refused_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
}

#[tokio::test]
async fn actors_and_addresses_have_their_own_buckets() {
    let harness = Harness::start().await;
    harness.limits(settings(4)).await;
    let ann = "Test member:ann";
    assert_eq!(
        harness.get(ann, "/api/v1/greetings").await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.get(ann, "/api/v1/greetings").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another person behind the same address still passes.
    assert_eq!(
        harness.get(MEMBER, "/api/v1/greetings").await.status,
        StatusCode::OK
    );

    // Anonymous requests count against their address, before authentication.
    let anonymous = |last| Call::get("/api/v1/greetings").from(address(last));
    assert_eq!(
        harness.send(anonymous(1)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let refused = harness.send(anonymous(1)).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        harness.send(anonymous(2)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A signed-in person behind the refused address is not held back by it.
    assert_eq!(
        harness
            .send(
                Call::get("/api/v1/greetings")
                    .header("authorization", "Test member:cy")
                    .from(address(1))
            )
            .await
            .status,
        StatusCode::OK
    );
    let clients: Vec<Value> = harness
        .get(ADMIN, "/api/v1/trio/guard/refusals")
        .await
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["client"].clone())
        .collect();
    assert_eq!(clients, [json!("actor:ann"), json!("address:10.0.0.1")]);
}

#[tokio::test]
async fn refused_credentials_throttle_their_address() {
    let harness = Harness::start().await;
    harness.limits(settings(4)).await;
    let forged = |last| {
        Call::get("/api/v1/greetings")
            .header("authorization", "Bearer forged")
            .from(address(last))
    };
    assert_eq!(
        harness.send(forged(3)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The address used up its failed credentials: the next credential from it is
    // refused before it is checked, even a good one.
    let refused = harness.send(forged(3)).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    let good = |last| {
        Call::get("/api/v1/greetings")
            .header("authorization", "Test member:dee")
            .from(address(last))
    };
    assert_eq!(
        harness.send(good(3)).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Other addresses are unaffected, and so are good credentials: a request that
    // succeeds takes nothing from the failed bucket.
    assert_eq!(harness.send(good(4)).await.status, StatusCode::OK);
    assert_eq!(
        harness
            .send(
                Call::get("/api/v1/greetings")
                    .header("authorization", "Test member:eve")
                    .from(address(4))
            )
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(harness.calls(), 2);
    assert_eq!(
        harness.guard.refused()[0].client,
        "failed:10.0.0.3".to_owned()
    );
}

#[tokio::test]
async fn a_credential_that_authenticated_recently_passes_its_address_s_failures() {
    let harness = Harness::start().await;
    harness.limits(settings(60)).await;
    let from = |authorization: &str| {
        Call::get("/api/v1/greetings")
            .header("authorization", authorization)
            .from(address(8))
    };
    assert_eq!(
        harness.send(from("Test member:dee")).await.status,
        StatusCode::OK
    );
    // Someone behind the same address floods it with forged credentials.
    let mut forged = harness.send(from("Bearer forged")).await;
    for _ in 0..20 {
        if forged.status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
        forged = harness.send(from("Bearer forged")).await;
    }
    assert_eq!(forged.status, StatusCode::TOO_MANY_REQUESTS);
    // A credential that authenticated a moment ago still passes; one never seen does
    // not, and is not checked.
    assert_eq!(
        harness.send(from("Test member:dee")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.send(from("Test member:fay")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(harness.calls(), 2);
}

#[tokio::test]
async fn behind_a_trusted_proxy_each_forwarded_client_has_its_own_bucket() {
    let harness = Harness::behind("10.0.0.0/24, fd00::/8".parse().unwrap()).await;
    harness.limits(settings(4)).await;
    let via = |peer: &str, forwarded: &str| {
        Call::get("/api/v1/greetings")
            .header("x-forwarded-for", forwarded)
            .from(peer.parse().unwrap())
    };
    // The client wrote the leftmost entry itself; the proxy appended the real address.
    let first = harness.send(via("10.0.0.1", "1.1.1.1, 203.0.113.1")).await;
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    let again = harness.send(via("10.0.0.2", "2.2.2.2, 203.0.113.1")).await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
    // Another client behind the same proxy is unaffected.
    let other = harness.send(via("10.0.0.1", "203.0.113.2")).await;
    assert_eq!(other.status, StatusCode::UNAUTHORIZED);
    // A peer that is no trusted proxy cannot choose its address.
    let direct = harness.send(via("198.51.100.7", "203.0.113.3")).await;
    assert_eq!(direct.status, StatusCode::UNAUTHORIZED);
    let spoofed = harness.send(via("198.51.100.7", "203.0.113.4")).await;
    assert_eq!(spoofed.status, StatusCode::TOO_MANY_REQUESTS);
    // An IPv6 client counts as its network of the policy's prefix length.
    let bits = limit_policy().ipv6_client_prefix_bits;
    assert!(bits <= 64, "the addresses below differ only past bit 64");
    let six = harness.send(via("fd00::1", "2001:db8:1:2::1")).await;
    assert_eq!(six.status, StatusCode::UNAUTHORIZED);
    let same_network = harness.send(via("fd00::1", "2001:db8:1:2::ffff")).await;
    assert_eq!(same_network.status, StatusCode::TOO_MANY_REQUESTS);
    let network = std::net::Ipv6Addr::from(
        u128::from("2001:db8:1:2::1".parse::<std::net::Ipv6Addr>().unwrap())
            & (u128::MAX << (128 - u32::from(bits))),
    );
    let clients: Vec<String> = harness
        .guard
        .refused()
        .into_iter()
        .map(|refused| refused.client)
        .collect();
    let mut expected = vec![
        "address:198.51.100.7".to_owned(),
        format!("address:{network}/{bits}"),
        "address:203.0.113.1".to_owned(),
    ];
    expected.sort();
    assert_eq!(clients, expected);
}

#[tokio::test]
async fn a_credential_that_names_nobody_counts_against_its_address_on_public_paths() {
    let harness = Harness::start().await;
    harness.limits(settings(4)).await;
    // The test authenticator ignores cookies, so this request reaches admission with a
    // credential and no actor, on a public path.
    let call = || {
        Call::get("/auth/nowhere")
            .header("cookie", "trio_session=stale")
            .from(address(5))
    };
    assert_eq!(harness.send(call()).await.status, StatusCode::NOT_FOUND);
    let refused = harness.send(call()).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(harness.guard.refused()[0].client, "address:10.0.0.5");
}

#[tokio::test]
async fn the_liveness_check_is_never_limited() {
    let harness = Harness::start().await;
    harness.limits(settings(4)).await;
    for _ in 0..30 {
        let reply = harness
            .send(Call::get("/health/live").from(address(6)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    // Liveness checks took nothing from the address.
    assert_eq!(
        harness
            .send(Call::get("/api/v1/greetings").from(address(6)))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn turning_protection_off_lifts_the_limits_but_keeps_the_timeout() {
    let harness = Harness::start().await;
    harness
        .limits(Settings {
            protection: Protection::Off,
            requests_per_minute: 6,
            request_timeout_seconds: 1,
            refusal_wait_seconds: 1800,
        })
        .await;
    for _ in 0..20 {
        assert_eq!(
            harness.get(MEMBER, "/api/v1/greetings").await.status,
            StatusCode::OK
        );
        assert_eq!(
            harness
                .send(Call::get("/api/v1/notes").from(address(7)))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let timed_out = harness.get(MEMBER, "/api/v1/greetings/slow").await;
    assert_eq!(timed_out.status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(timed_out.code(), "request_timed_out");
    assert_eq!(
        timed_out.body["error"]["details"]["timeout_seconds"],
        json!(1)
    );
    assert!(harness.guard.refused().is_empty());
}

#[tokio::test]
async fn a_request_past_the_timeout_answers_408_and_its_transaction_rolls_back() {
    let harness = Harness::start().await;
    let reply = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/limits",
            json!({
                "protection": "on",
                "requests_per_minute": 900,
                "request_timeout_seconds": 1,
                "refusal_wait_seconds": 0
            }),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let started = std::time::Instant::now();
    let timed_out = harness.get(MEMBER, "/api/v1/greetings/slow").await;
    assert_eq!(timed_out.status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        timed_out.body["error"]["message"],
        json!("The request took longer than 1 seconds and was stopped.")
    );
    assert!(started.elapsed() < Duration::from_millis(2900));
    assert_eq!(harness.calls(), 1);
    // Wait past the handler's sleep: it was dropped, so it never commits.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (stored,): (i64,) = sqlx::query_as("SELECT count(*) FROM greetings.greetings")
        .fetch_one(harness.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn administrators_read_and_change_the_limits() {
    let harness = Harness::start().await;
    let limits = harness.get(ADMIN, "/api/v1/trio/guard/limits").await;
    assert_eq!(limits.status, StatusCode::OK);
    assert_eq!(limits.body["protection"], json!("on"));
    // A new database starts with the policy's initial values.
    let policy = limit_policy();
    assert_eq!(
        limits.body["requests_per_minute"],
        json!(policy.initial_requests_per_minute)
    );
    assert_eq!(
        limits.body["request_timeout_seconds"],
        json!(policy.initial_request_timeout_seconds)
    );
    assert_eq!(
        limits.body["refusal_wait_seconds"],
        json!(policy.initial_refusal_wait_seconds)
    );
    assert_eq!(
        limits.body["burst"],
        json!(policy.initial_requests_per_minute * policy.burst_seconds / 60)
    );
    assert_eq!(
        limits.body["max_requests_per_minute"],
        json!(policy.max_requests_per_minute)
    );
    assert_eq!(
        limits.body["max_request_timeout_seconds"],
        json!(policy.max_request_timeout_seconds)
    );
    assert_eq!(
        limits.body["max_refusal_wait_seconds"],
        json!(policy.max_refusal_wait_seconds)
    );
    assert_eq!(limits.body["changed_by"], json!("trio"));
    assert!(limits.body["changed_at"].as_str().unwrap().ends_with('Z'));

    let change = json!({
        "protection": "off",
        "requests_per_minute": 600,
        "request_timeout_seconds": 20,
        "refusal_wait_seconds": 5
    });
    let changed = harness
        .put(ADMIN, "/api/v1/trio/guard/limits", change.clone())
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(changed.body["burst"], json!(150));
    assert_eq!(changed.body["changed_by"], json!("ada"));
    assert_eq!(changed.body["protection"], json!("off"));
    // Applied in this process at once.
    assert_eq!(
        harness.guard.settings().unwrap(),
        Settings {
            protection: Protection::Off,
            requests_per_minute: 600,
            request_timeout_seconds: 20,
            refusal_wait_seconds: 5,
        }
    );
    let events = harness.events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "guard.change_limits");
    assert_eq!(events[0].2, "changed");
    assert_eq!(events[0].3, "ada");
    assert_eq!(events[0].4, change);

    // A second process on the same database picks the change up when it reads again.
    let (_, other, _) = compose(
        &harness.store,
        TrustedProxies::default(),
        GuardPolicy::for_tests(),
    )
    .await;
    assert_eq!(other.settings(), harness.guard.settings());
    sqlx::query("UPDATE trio_guard.settings SET requests_per_minute = 60")
        .execute(harness.store.pool())
        .await
        .unwrap();
    assert_eq!(harness.guard.settings().unwrap().requests_per_minute, 600);
    harness.guard.reload().await.unwrap();
    other.reload().await.unwrap();
    assert_eq!(harness.guard.settings().unwrap().requests_per_minute, 60);
    assert_eq!(other.settings().unwrap().requests_per_minute, 60);
}

#[tokio::test]
async fn the_limits_are_checked_and_only_administrators_change_them() {
    let harness = Harness::start().await;
    let good = json!({
        "protection": "on",
        "requests_per_minute": 100,
        "request_timeout_seconds": 10,
        "refusal_wait_seconds": 0
    });
    let path = "/api/v1/trio/guard/limits";
    let member = harness.put(MEMBER, path, good.clone()).await;
    assert_eq!(member.status, StatusCode::FORBIDDEN);
    assert_eq!(member.code(), "administrators_only");
    // A member learns nothing about the body.
    let member = harness.put(MEMBER, path, json!({"nonsense": true})).await;
    assert_eq!(member.code(), "administrators_only");
    assert_eq!(
        harness.get(MEMBER, path).await.code(),
        "administrators_only"
    );
    assert_eq!(
        harness
            .get(MEMBER, "/api/v1/trio/guard/refusals")
            .await
            .code(),
        "administrators_only"
    );
    let anonymous = harness.send(Call::get(path)).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // The policy's bounds: the highest value is refused one past it.
    let policy = limit_policy();
    for (field, value, code) in [
        ("requests_per_minute", 0, "requests_per_minute_out_of_range"),
        (
            "requests_per_minute",
            policy.max_requests_per_minute + 1,
            "requests_per_minute_out_of_range",
        ),
        ("request_timeout_seconds", 0, "request_timeout_out_of_range"),
        (
            "request_timeout_seconds",
            policy.max_request_timeout_seconds + 1,
            "request_timeout_out_of_range",
        ),
        (
            "refusal_wait_seconds",
            policy.max_refusal_wait_seconds + 1,
            "refusal_wait_out_of_range",
        ),
    ] {
        let mut body = good.clone();
        body[field] = json!(value);
        let reply = harness.put(ADMIN, path, body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{field}");
        assert_eq!(reply.code(), code, "{field}");
        let max = match field {
            "requests_per_minute" => policy.max_requests_per_minute,
            "request_timeout_seconds" => policy.max_request_timeout_seconds,
            _ => policy.max_refusal_wait_seconds,
        };
        assert_eq!(reply.body["error"]["details"]["max"], json!(max), "{field}");
    }
    for body in [
        json!({"protection": "maybe", "requests_per_minute": 1, "request_timeout_seconds": 1, "refusal_wait_seconds": 0}),
        json!({"protection": "on", "requests_per_minute": -1, "request_timeout_seconds": 1, "refusal_wait_seconds": 0}),
        json!({"protection": "on", "requests_per_minute": 1, "request_timeout_seconds": 1}),
        json!({"protection": "on", "requests_per_minute": 1, "request_timeout_seconds": 1, "refusal_wait_seconds": 0, "queue": 1}),
    ] {
        let reply = harness.put(ADMIN, path, body.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply.code(), "invalid_body", "{body}");
    }
    let no_json = harness
        .send(Call::new(Method::PUT, path).header("authorization", ADMIN))
        .await;
    assert_eq!(no_json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Nothing changed and nothing was recorded.
    assert_eq!(
        harness.guard.settings(),
        Some(limit_policy().initial_settings())
    );
    assert!(harness.events().await.is_empty());
    // The highest values the policy allows are accepted.
    let highest = json!({
        "protection": "on",
        "requests_per_minute": policy.max_requests_per_minute,
        "request_timeout_seconds": policy.max_request_timeout_seconds,
        "refusal_wait_seconds": policy.max_refusal_wait_seconds
    });
    let reply = harness.put(ADMIN, path, highest).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn a_switched_off_module_refuses_everyone_but_administrators() {
    let harness = Harness::start().await;
    let switches = harness.get(ADMIN, "/api/v1/trio/guard/switches").await;
    assert_eq!(switches.status, StatusCode::OK);
    assert_eq!(
        switches.body,
        json!([
            {"module_id": "greetings", "name": "Greetings", "api_prefix": "/api/v1/greetings",
             "state": "on", "reason": "", "changed_at": null, "changed_by": null},
            {"module_id": "notes", "name": "Notes", "api_prefix": "/api/v1/notes",
             "state": "on", "reason": "", "changed_at": null, "changed_by": null},
        ])
    );

    let switched = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/switches/greetings",
            json!({"state": "off", "reason": "  Moving to a new server.  "}),
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK, "{:?}", switched.body);
    assert_eq!(switched.body["state"], json!("off"));
    assert_eq!(switched.body["reason"], json!("Moving to a new server."));
    assert_eq!(switched.body["changed_by"], json!("ada"));

    let refused = harness.get(MEMBER, "/api/v1/greetings").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body,
        json!({"error": {
            "code": "module_switched_off",
            "message": "The Greetings module is switched off: Moving to a new server.",
            "details": {"module_id": "greetings", "reason": "Moving to a new server."}
        }})
    );
    let refused_post = harness
        .send(
            Call::new(Method::POST, "/api/v1/greetings")
                .header("authorization", "Test service:robot")
                .json(json!({}))
                .from(address(9)),
        )
        .await;
    assert_eq!(refused_post.code(), "module_switched_off");
    assert_eq!(harness.calls(), 0);
    // Administrators still pass, other modules and Trio's own routes are unaffected.
    assert_eq!(
        harness.get(ADMIN, "/api/v1/greetings").await.status,
        StatusCode::OK
    );
    assert_eq!(harness.calls(), 1);
    for path in [
        "/api/v1/notes",
        "/api/v1/modules",
        "/api/v1/modules/greetings",
        "/api/v1/trio/guard/switched-off",
    ] {
        assert_eq!(
            harness.get(MEMBER, path).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    // A path that merely starts like the module's is not the module's.
    assert_eq!(
        harness.get(MEMBER, "/api/v1/greetingsx").await.status,
        StatusCode::NOT_FOUND
    );

    let off = harness.get(MEMBER, "/api/v1/trio/guard/switched-off").await;
    assert_eq!(
        off.body,
        json!({
            "lockdown": false,
            "lockdown_reason": null,
            "modules": [{"module_id": "greetings", "api_prefix": "/api/v1/greetings",
                         "reason": "Moving to a new server."}],
            "applies_to_you": true
        })
    );
    let admin_view = harness.get(ADMIN, "/api/v1/trio/guard/switched-off").await;
    assert_eq!(admin_view.body["applies_to_you"], json!(false));
    assert_eq!(admin_view.body["modules"].as_array().unwrap().len(), 1);

    // The change and the refused POST are in the audit trail; the refused GET is not.
    let events = harness.events().await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].0, "guard.switch_module");
    assert_eq!(events[0].1.as_deref(), Some("greetings"));
    assert_eq!(events[0].2, "changed");
    assert_eq!(
        events[0].4,
        json!({"state": "off", "reason": "Moving to a new server."})
    );
    assert_eq!(events[1].0, "POST /api/v1/greetings");
    assert_eq!(events[1].2, "refused");
    assert_eq!(events[1].3, "service:robot");
    assert_eq!(
        events[1].4,
        json!({"code": "module_switched_off",
               "message": "The Greetings module is switched off: Moving to a new server."})
    );
    let (client_address,): (Option<String>,) =
        sqlx::query_as("SELECT client_address FROM trio_audit.events WHERE outcome = 'refused'")
            .fetch_one(harness.store.pool())
            .await
            .unwrap();
    assert_eq!(client_address.as_deref(), Some("10.0.0.9"));

    // Switching it back on restores it at once.
    let on = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/switches/greetings",
            json!({"state": "on", "reason": "Moved."}),
        )
        .await;
    assert_eq!(on.body["state"], json!("on"));
    assert_eq!(
        harness.get(MEMBER, "/api/v1/greetings").await.status,
        StatusCode::OK
    );
    let rows = harness.get(ADMIN, "/api/v1/trio/guard/switches").await;
    assert_eq!(rows.body[0]["state"], json!("on"));
    assert_eq!(rows.body[0]["reason"], json!("Moved."));
    assert_eq!(rows.body[0]["changed_by"], json!("ada"));
    assert_eq!(
        harness
            .get(MEMBER, "/api/v1/trio/guard/switched-off")
            .await
            .body["applies_to_you"],
        json!(false)
    );
}

#[tokio::test]
async fn lockdown_refuses_every_module_but_not_trio() {
    let harness = Harness::start().await;
    let lockdown = harness.get(ADMIN, "/api/v1/trio/guard/lockdown").await;
    assert_eq!(lockdown.body["state"], json!("off"), "{:?}", lockdown.body);
    assert_eq!(lockdown.body["reason"], json!(""));
    assert_eq!(lockdown.body["changed_by"], json!("trio"));

    let on = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/lockdown",
            json!({"state": "on", "reason": "Investigating an incident."}),
        )
        .await;
    assert_eq!(on.status, StatusCode::OK, "{:?}", on.body);
    assert_eq!(on.body["state"], json!("on"));
    assert_eq!(on.body["changed_by"], json!("ada"));

    for path in ["/api/v1/greetings", "/api/v1/notes"] {
        let refused = harness.get(MEMBER, path).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            refused.body,
            json!({"error": {
                "code": "lockdown",
                "message": "Lockdown is in force: Investigating an incident.",
                "details": {"reason": "Investigating an incident."}
            }})
        );
        assert_eq!(harness.get(ADMIN, path).await.status, StatusCode::OK);
    }
    assert_eq!(
        harness.get(MEMBER, "/api/v1/modules").await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.send(Call::get("/health/live")).await.status,
        StatusCode::OK
    );
    let off = harness.get(MEMBER, "/api/v1/trio/guard/switched-off").await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(
        off.body,
        json!({
            "lockdown": true,
            "lockdown_reason": "Investigating an incident.",
            "modules": [],
            "applies_to_you": true
        })
    );

    let refused_put = harness
        .put(MEMBER, "/api/v1/notes", json!({"text": "hi"}))
        .await;
    assert_eq!(refused_put.code(), "lockdown");

    let off = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/lockdown",
            json!({"state": "off", "reason": "Resolved."}),
        )
        .await;
    assert_eq!(off.body["state"], json!("off"));
    assert_eq!(
        harness.get(MEMBER, "/api/v1/greetings").await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .get(MEMBER, "/api/v1/trio/guard/switched-off")
            .await
            .body["lockdown_reason"],
        Value::Null
    );

    let events = harness.events().await;
    let summary: Vec<(&str, &str)> = events
        .iter()
        .map(|(action, _, outcome, _, _)| (action.as_str(), outcome.as_str()))
        .collect();
    assert_eq!(
        summary,
        [
            ("guard.lockdown", "changed"),
            ("PUT /api/v1/notes", "refused"),
            ("guard.lockdown", "changed"),
        ]
    );
    assert_eq!(
        events[0].4,
        json!({"state": "on", "reason": "Investigating an incident."})
    );
    assert_eq!(events[1].4["code"], json!("lockdown"));
}

#[tokio::test]
async fn switches_are_checked_and_only_administrators_change_them() {
    let harness = Harness::start().await;
    let body = json!({"state": "off", "reason": "Because."});
    let member = harness
        .put(
            MEMBER,
            "/api/v1/trio/guard/switches/greetings",
            body.clone(),
        )
        .await;
    assert_eq!(member.code(), "administrators_only");
    for path in ["/api/v1/trio/guard/switches", "/api/v1/trio/guard/lockdown"] {
        assert_eq!(
            harness.get(MEMBER, path).await.code(),
            "administrators_only"
        );
    }
    assert_eq!(
        harness
            .put(MEMBER, "/api/v1/trio/guard/lockdown", body.clone())
            .await
            .code(),
        "administrators_only"
    );

    let unknown = harness
        .put(ADMIN, "/api/v1/trio/guard/switches/nothing", body.clone())
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "module_not_found");
    let planned = harness
        .put(ADMIN, "/api/v1/trio/guard/switches/later", body.clone())
        .await;
    assert_eq!(planned.status, StatusCode::CONFLICT);
    assert_eq!(planned.code(), "module_planned");

    for path in [
        "/api/v1/trio/guard/switches/greetings",
        "/api/v1/trio/guard/lockdown",
    ] {
        for (reason, code) in [
            (json!(""), "reason_required"),
            (json!(" \n\t "), "reason_required"),
            (json!("x".repeat(max_reason_chars() + 1)), "reason_too_long"),
        ] {
            let reply = harness
                .put(ADMIN, path, json!({"state": "off", "reason": reason}))
                .await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(reply.code(), code, "{path}");
        }
        for bad in [
            json!({"state": "paused", "reason": "x"}),
            json!({"state": "off"}),
            json!({"state": "off", "reason": "x", "until": "tomorrow"}),
        ] {
            let reply = harness.put(ADMIN, path, bad).await;
            assert_eq!(reply.code(), "invalid_body", "{path}");
        }
    }
    // The longest reason is kept, for a switch and for lockdown alike.
    for path in [
        "/api/v1/trio/guard/switches/notes",
        "/api/v1/trio/guard/lockdown",
    ] {
        let longest = harness
            .put(
                ADMIN,
                path,
                json!({"state": "off", "reason": "x".repeat(max_reason_chars())}),
            )
            .await;
        assert_eq!(longest.status, StatusCode::OK, "{path}");
    }
    let events = harness.events().await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].1.as_deref(), Some("notes"));
}

#[tokio::test]
async fn another_process_picks_up_switches_when_it_reads_again() {
    let harness = Harness::start().await;
    let (other_router, other, _) = compose(
        &harness.store,
        TrustedProxies::default(),
        GuardPolicy::for_tests(),
    )
    .await;
    let switched = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/switches/notes",
            json!({"state": "off", "reason": "Upgrading."}),
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK);
    let member = || Call::get("/api/v1/notes").header("authorization", MEMBER);
    assert_eq!(harness.send(member()).await.code(), "module_switched_off");
    // The other process has not read the switches again yet.
    assert_eq!(member().send(&other_router).await.status, StatusCode::OK);
    other.reload().await.unwrap();
    assert_eq!(
        member().send(&other_router).await.code(),
        "module_switched_off"
    );
}

#[tokio::test]
async fn concurrent_switch_changes_leave_the_process_in_step_with_storage() {
    let harness = Harness::start().await;
    let mut changes = Vec::new();
    for index in 0..12 {
        let router = harness.router.clone();
        let module = if index % 2 == 0 { "greetings" } else { "notes" };
        let state = if index % 3 == 0 { "on" } else { "off" };
        changes.push(tokio::spawn(async move {
            Call::new(Method::PUT, format!("/api/v1/trio/guard/switches/{module}"))
                .header("authorization", &format!("Test administrator:admin{index}"))
                .json(json!({"state": state, "reason": format!("change {index}")}))
                .send(&router)
                .await
                .status
        }));
    }
    for change in changes {
        assert_eq!(change.await.unwrap(), StatusCode::OK);
    }
    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT module_id, reason FROM trio_guard.switches WHERE state = 'off'
         ORDER BY module_id",
    )
    .fetch_all(harness.store.pool())
    .await
    .unwrap();
    let view = harness.get(MEMBER, "/api/v1/trio/guard/switched-off").await;
    let in_memory: Vec<(String, String)> = view.body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["module_id"].as_str().unwrap().to_owned(),
                row["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(in_memory, stored);
    assert_eq!(harness.events().await.len(), 12);
}

#[tokio::test]
async fn the_guard_refuses_to_start_without_its_storage() {
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let guard = new_guard(&store, GuardPolicy::for_tests());
    // Before it starts, the guard holds the policy's initial settings.
    assert_eq!(guard.settings(), Some(limit_policy().initial_settings()));
    assert!(guard.reload().await.is_err());
    let started = App::new()
        .component(TestAuthentication)
        .component(guard.clone())
        .start(&store)
        .await;
    assert!(started.is_ok());
    sqlx::query("DROP SCHEMA trio_guard CASCADE")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("CREATE SCHEMA trio_guard")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("COMMENT ON SCHEMA trio_guard IS NULL")
        .execute(store.pool())
        .await
        .unwrap();
    let error = new_guard(&store, GuardPolicy::for_tests())
        .start(&store)
        .await
        .unwrap_err();
    assert!(
        error.starts_with("could not store the initial settings"),
        "{error}"
    );
}

#[tokio::test]
async fn a_tampered_settings_row_is_ignored_and_the_last_valid_settings_stay() {
    let harness = Harness::start().await;
    let policy = limit_policy();
    harness.limits(settings(120)).await;
    let valid = harness.guard.settings().unwrap();
    assert_eq!(valid.requests_per_minute, 120);
    for tampered in [
        format!(
            "UPDATE trio_guard.settings SET requests_per_minute = {}",
            policy.max_requests_per_minute + 1
        ),
        format!(
            "UPDATE trio_guard.settings SET request_timeout_seconds = {}",
            policy.max_request_timeout_seconds + 1
        ),
        format!(
            "UPDATE trio_guard.settings SET refusal_wait_seconds = {}",
            policy.max_refusal_wait_seconds + 1
        ),
    ] {
        // Put a valid row back first, then tamper with one value.
        harness.limits(settings(120)).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(tampered.clone()))
            .execute(harness.store.pool())
            .await
            .unwrap();
        harness.guard.reload().await.unwrap();
        assert_eq!(harness.guard.settings(), Some(valid), "{tampered}");
        // The administrators' view shows the settings in force, not the row.
        let view = harness.get(ADMIN, "/api/v1/trio/guard/limits").await;
        assert_eq!(view.status, StatusCode::OK, "{tampered}");
        assert_eq!(view.body["requests_per_minute"], json!(120), "{tampered}");
        assert_eq!(
            view.body["request_timeout_seconds"],
            json!(valid.request_timeout_seconds),
            "{tampered}"
        );
    }
    // The schema still refuses rows that are not even structurally sound.
    let refused = sqlx::query("UPDATE trio_guard.settings SET requests_per_minute = 0")
        .execute(harness.store.pool())
        .await;
    assert!(refused.is_err());
    // A valid row stored later is read again.
    harness.limits(settings(240)).await;
    assert_eq!(harness.guard.settings().unwrap().requests_per_minute, 240);
}

#[tokio::test]
async fn a_stored_reason_longer_than_the_policy_allows_stays_in_force_cut() {
    let harness = Harness::start().await;
    let max = max_reason_chars();
    let switched = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/switches/notes",
            json!({"state": "off", "reason": "maintenance"}),
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    // Another process, or someone with database access, stores longer reasons than the
    // policy allows, for a switch and for lockdown.
    let long = format!("{}{}", "é".repeat(max), "tail");
    sqlx::query("UPDATE trio_guard.switches SET reason = $1 WHERE module_id = 'notes'")
        .bind(&long)
        .execute(harness.store.pool())
        .await
        .unwrap();
    harness.guard.reload().await.unwrap();
    let cut = "é".repeat(max);
    let refused = harness.get(MEMBER, "/api/v1/notes").await;
    assert_eq!(refused.code(), "module_switched_off");
    assert_eq!(refused.body["error"]["details"]["reason"], json!(cut));
    sqlx::query("UPDATE trio_guard.lockdown SET state = 'on', reason = $1")
        .bind(&long)
        .execute(harness.store.pool())
        .await
        .unwrap();
    harness.guard.reload().await.unwrap();
    let refused = harness.get(MEMBER, "/api/v1/greetings").await;
    assert_eq!(refused.code(), "lockdown");
    assert_eq!(refused.body["error"]["details"]["reason"], json!(cut));
}

#[tokio::test]
async fn the_initial_settings_are_stored_once() {
    let harness = Harness::start().await;
    harness.limits(settings(120)).await;
    // A process starting later on the same database keeps the stored settings.
    let (_, other, _) = compose(
        &harness.store,
        TrustedProxies::default(),
        GuardPolicy::for_tests(),
    )
    .await;
    assert_eq!(other.settings().unwrap().requests_per_minute, 120);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM trio_guard.settings")
        .fetch_one(harness.store.pool())
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn limits_and_switches_are_off_unless_the_policy_turns_them_on() {
    let off = GuardPolicy {
        limits: None,
        switches: None,
    };
    let harness = Harness::with(TrustedProxies::default(), off).await;
    assert_eq!(harness.guard.settings(), None);
    assert!(harness.guard.refused().is_empty());
    // No client is limited, however many requests it sends.
    for _ in 0..50 {
        assert_eq!(
            harness
                .send(Call::get("/api/v1/greetings").from(address(9)))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    // The guard serves none of its endpoints.
    for path in [
        "/api/v1/trio/guard/limits",
        "/api/v1/trio/guard/refusals",
        "/api/v1/trio/guard/switches",
        "/api/v1/trio/guard/lockdown",
        "/api/v1/trio/guard/switched-off",
    ] {
        assert_eq!(
            harness.get(ADMIN, path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM trio_guard.settings")
        .fetch_one(harness.store.pool())
        .await
        .unwrap();
    assert_eq!(rows, 0);

    // Switches alone: modules can be switched off, but nothing is limited.
    let switches_only = GuardPolicy {
        limits: None,
        switches: Some(SwitchPolicy {
            max_reason_chars: 12,
            ..SwitchPolicy::for_tests()
        }),
    };
    let harness = Harness::with(TrustedProxies::default(), switches_only).await;
    assert_eq!(
        harness.get(ADMIN, "/api/v1/trio/guard/limits").await.status,
        StatusCode::NOT_FOUND
    );
    let switched = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/switches/notes",
            json!({"state": "off", "reason": "x".repeat(12)}),
        )
        .await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    assert_eq!(
        harness.get(MEMBER, "/api/v1/notes").await.code(),
        "module_switched_off"
    );
    let too_long = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/lockdown",
            json!({"state": "on", "reason": "x".repeat(13)}),
        )
        .await;
    assert_eq!(too_long.code(), "reason_too_long");

    // Limits alone: the switch endpoints are not served.
    let limits_only = GuardPolicy {
        switches: None,
        ..GuardPolicy::for_tests()
    };
    let harness = Harness::with(TrustedProxies::default(), limits_only).await;
    assert_eq!(
        harness.get(ADMIN, "/api/v1/trio/guard/limits").await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .get(ADMIN, "/api/v1/trio/guard/switches")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_policy_that_does_not_hold_together_is_refused() {
    let database = TestDatabase::new().await;
    let store = database.store().await;
    let audit = Audit::new(store.clone(), AuditPolicy::for_tests()).unwrap();
    let policy = limit_policy();
    let broken = GuardPolicy {
        limits: Some(LimitPolicy {
            initial_requests_per_minute: policy.max_requests_per_minute + 1,
            ..policy
        }),
        ..GuardPolicy::for_tests()
    };
    let error = Guard::new(store, audit, broken).err().unwrap();
    assert!(error.contains("initial_requests_per_minute"), "{error}");
}
