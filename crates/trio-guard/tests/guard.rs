//! The guard run through the real `App::start` composition, with the test
//! authenticator, the audit trail, and sample modules, on the embedded adapter.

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
    App, Component, Module, READINESS_PATH, ReadinessPolicy, Status, TrustedProxies,
    testing::{Call, Reply, TestAuthentication},
};
use trio_embedded::{Embedded, EmbeddedPolicy};
use trio_guard::{
    Guard, GuardPolicy, LimitPolicy, LockdownPolicy, Protection, Settings, SwitchPolicy,
};

/// The made-up limit policy of Trio's tests.
fn limit_policy() -> LimitPolicy {
    GuardPolicy::for_tests().limits.unwrap()
}

/// The longest switch reason the made-up policy allows.
fn max_reason_chars() -> usize {
    GuardPolicy::for_tests().switches.unwrap().max_reason_chars
}

/// The made-up longest lockdown reason of Trio's tests.
fn max_lockdown_reason_chars() -> usize {
    GuardPolicy::for_tests().lockdown.unwrap().max_reason_chars
}

/// The made-up longest reason of Trio's tests for the switch or lockdown at `path`.
fn max_reason_chars_at(path: &str) -> usize {
    if path.ends_with("/lockdown") {
        max_lockdown_reason_chars()
    } else {
        max_reason_chars()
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

const NOTES: Module = Module {
    id: "notes",
    name: "Notes",
    summary: "Keeps notes.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/notes"),
};

const LATER: Module = Module {
    id: "later",
    name: "Later",
    summary: "Not built yet.",
    status: Status::Planned,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/later"),
};

const GREETINGS_TABLE: &str = "greetings.greetings";

const ADMIN: &str = "Test administrator:ada";
const MEMBER: &str = "Test member:ben";

#[derive(Clone)]
struct Greetings {
    store: Embedded,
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
    let mut transaction = greetings.store.write().await.unwrap();
    transaction.put(GREETINGS_TABLE, "slow", &"slow").unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    transaction.commit().await.unwrap();
    StatusCode::NO_CONTENT
}

struct Harness {
    router: Router,
    guard: Guard,
    store: Embedded,
    calls: Arc<AtomicUsize>,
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
        let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let (router, guard, calls) = compose(&store, proxies, policy).await;
        Harness {
            router,
            guard,
            store,
            calls,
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
        self.store
            .edit("trio_guard.settings", "limits", |row| {
                row["protection"] = json!(match settings.protection {
                    Protection::On => "on",
                    Protection::Off => "off",
                });
                row["requests_per_minute"] = json!(settings.requests_per_minute);
                row["request_timeout_seconds"] = json!(settings.request_timeout_seconds);
                row["refusal_wait_seconds"] = json!(settings.refusal_wait_seconds);
            })
            .await;
        self.guard.reload().await.unwrap();
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Every audit event, oldest first: action, target, outcome, actor, detail.
    async fn events(&self) -> Vec<(String, Option<String>, String, String, Value)> {
        self.store
            .events()
            .into_iter()
            .map(|(_, event)| {
                let text = |field: &str| event[field].as_str().unwrap().to_owned();
                (
                    text("action"),
                    event["target"].as_str().map(str::to_owned),
                    text("outcome"),
                    text("actor_id"),
                    event["detail"].clone(),
                )
            })
            .collect()
    }
}

/// The audit trail of `store`, with the made-up test policy.
fn audit(store: &Embedded) -> Audit {
    Audit::new(
        store.store(),
        Arc::new(store.clone()),
        AuditPolicy::for_tests(),
    )
    .unwrap()
}

/// A guard keeping to `policy`, recording in the audit trail of `store`.
fn new_guard(store: &Embedded, policy: GuardPolicy) -> Guard {
    Guard::new(store.store(), Arc::new(store.clone()), audit(store), policy).unwrap()
}

async fn compose(
    store: &Embedded,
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
        .embedded_tables("greetings", &["greetings"])
        .component(TestAuthentication)
        .component(guard.clone())
        .trusted_proxies(proxies)
        .serve_readiness(ReadinessPolicy {
            check_timeout: Duration::from_millis(750),
            show_failed_checks: true,
        })
        .start(&store.store())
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
        refused.body["error"]["parameters"]["retry_after_seconds"],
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

/// Sign-in with a password, as local accounts serve it: `right` is the only password.
struct PasswordSignIn;

impl trio_core::Component for PasswordSignIn {
    fn name(&self) -> &'static str {
        "password-sign-in"
    }

    fn paths(&self) -> &'static [&'static str] {
        &["/auth/sign-in"]
    }

    fn routes(&self, _catalog: trio_core::Catalog) -> Router {
        Router::new().route(
            "/auth/sign-in",
            axum::routing::post(|body: String| async move {
                if body == "password=right" {
                    StatusCode::SEE_OTHER
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        )
    }
}

#[tokio::test]
async fn refused_passwords_throttle_their_address() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let guard = new_guard(&store, GuardPolicy::for_tests());
    let router = App::new()
        .component(TestAuthentication)
        .component(PasswordSignIn)
        .component(guard.clone())
        .start(&store.store())
        .await
        .unwrap();
    let harness = Harness {
        router,
        guard,
        store,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    harness.limits(settings(4)).await;
    let attempt = |password: &str, last| {
        Call::new(Method::POST, "/auth/sign-in")
            .form(&[("password", password)])
            .from(address(last))
    };
    assert_eq!(
        harness.send(attempt("wrong", 3)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The address used up its refused passwords: the next attempt from it is refused
    // before the password is checked, even the right one, and even with a credential
    // that signed in.
    for call in [
        attempt("wrong", 3),
        attempt("right", 3),
        attempt("right", 3).header("authorization", "Test member:dee"),
    ] {
        let refused = harness.send(call).await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(
        harness.guard.refused()[0].client,
        "failed:10.0.0.3".to_owned()
    );
    // Other addresses are unaffected.
    assert_eq!(
        harness.send(attempt("right", 4)).await.status,
        StatusCode::SEE_OTHER
    );
    // Without limits, nothing is throttled.
    let off = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let router = App::new()
        .component(TestAuthentication)
        .component(PasswordSignIn)
        .start(&off.store())
        .await
        .unwrap();
    for _ in 0..5 {
        let reply = attempt("wrong", 3).send(&router).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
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
async fn readiness_is_left_alone_only_when_the_limit_policy_exempts_it() {
    let exempt = Harness::with(
        TrustedProxies::default(),
        GuardPolicy {
            limits: Some(LimitPolicy {
                readiness_exempt: true,
                ..limit_policy()
            }),
            ..GuardPolicy::for_tests()
        },
    )
    .await;
    exempt.limits(settings(4)).await;
    for _ in 0..30 {
        let reply = exempt
            .send(Call::get(READINESS_PATH).from(address(8)))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(reply.body, json!({"status": "ready"}));
    }
    assert!(exempt.guard.refused().is_empty());

    let limited = Harness::start().await;
    assert!(!limit_policy().readiness_exempt);
    limited.limits(settings(4)).await;
    let mut statuses = Vec::new();
    for _ in 0..30 {
        statuses.push(
            limited
                .send(Call::get(READINESS_PATH).from(address(8)))
                .await
                .status,
        );
    }
    assert_eq!(statuses[0], StatusCode::OK);
    assert_eq!(statuses[29], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.guard.refused()[0].client, "address:10.0.0.8");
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
        timed_out.body["error"]["parameters"]["timeout_seconds"],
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
    assert!(harness.store.records(GREETINGS_TABLE).is_empty());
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

    // A second process on the same storage picks the change up when it reads again.
    let (_, other, _) = compose(
        &harness.store,
        TrustedProxies::default(),
        GuardPolicy::for_tests(),
    )
    .await;
    assert_eq!(other.settings(), harness.guard.settings());
    harness
        .store
        .edit("trio_guard.settings", "limits", |row| {
            row["requests_per_minute"] = json!(60);
        })
        .await;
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
        assert_eq!(
            reply.body["error"]["parameters"]["max"],
            json!(max),
            "{field}"
        );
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
    // Readiness lies under no module, so a switched-off module leaves it on.
    assert_eq!(
        harness.send(Call::get(READINESS_PATH)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.get(MEMBER, READINESS_PATH).await.status,
        StatusCode::OK
    );
    assert_eq!(
        refused.body,
        json!({"error": {
            "code": "module_switched_off",
            "key": "trio.module_switched_off",
            "message": "The Greetings module is switched off: Moving to a new server.",
            "parameters": {
                "module_id": "greetings",
                "module_name": "Greetings",
                "reason": "Moving to a new server."
            }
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
        json!({"code": "module_switched_off", "key": "trio.module_switched_off",
               "message": "The Greetings module is switched off: Moving to a new server."})
    );
    let events = harness.store.events();
    let (_, refused) = events
        .iter()
        .find(|(_, event)| event["outcome"] == "refused")
        .unwrap();
    assert_eq!(refused["client_address"], "10.0.0.9");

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
                "key": "trio.lockdown",
                "message": "Lockdown is in force: Investigating an incident.",
                "parameters": {"reason": "Investigating an incident."}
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
    // Readiness lies under no module, so lockdown leaves it on.
    assert_eq!(
        harness.send(Call::get(READINESS_PATH)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.get(MEMBER, READINESS_PATH).await.status,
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
        .put(ADMIN, "/api/v1/trio/guard/switches/nope", body.clone())
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(
        unknown.body,
        json!({"error": {
            "code": "module_not_found",
            "key": "trio.module_not_found",
            "message": "No module has the ID nope.",
            "parameters": {"module_id": "nope"}
        }})
    );
    let planned = harness
        .put(ADMIN, "/api/v1/trio/guard/switches/later", body.clone())
        .await;
    assert_eq!(planned.status, StatusCode::CONFLICT);
    assert_eq!(planned.code(), "module_planned");
    assert_eq!(planned.body["error"]["key"], "trio.module_planned");
    assert_eq!(
        planned.body["error"]["parameters"],
        json!({"module_id": "later", "module_name": "Later"})
    );
    assert_eq!(
        planned.body["error"]["message"],
        "The Later module is planned and serves nothing to switch."
    );

    for path in [
        "/api/v1/trio/guard/switches/greetings",
        "/api/v1/trio/guard/lockdown",
    ] {
        for (reason, code) in [
            (json!(""), "reason_required"),
            (json!(" \n\t "), "reason_required"),
            (
                json!("x".repeat(max_reason_chars_at(path) + 1)),
                "reason_too_long",
            ),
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
                json!({"state": "off", "reason": "x".repeat(max_reason_chars_at(path))}),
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
    let stored: Vec<(String, String)> = harness
        .store
        .records("trio_guard.switches")
        .into_iter()
        .filter(|(_, switch)| switch["state"] == "off")
        .map(|(module_id, switch)| (module_id, switch["reason"].as_str().unwrap().to_owned()))
        .collect();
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
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let guard = new_guard(&store, GuardPolicy::for_tests());
    // Before it starts, the guard holds the policy's initial settings.
    assert_eq!(guard.settings(), Some(limit_policy().initial_settings()));
    assert!(guard.reload().await.is_err());
    let started = App::new()
        .component(TestAuthentication)
        .component(guard.clone())
        .start(&store.store())
        .await;
    assert!(started.is_ok());
    store.break_storage();
    let error = new_guard(&store, GuardPolicy::for_tests())
        .start(&store.store())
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
    for (field, value) in [
        (
            "requests_per_minute",
            json!(policy.max_requests_per_minute + 1),
        ),
        (
            "request_timeout_seconds",
            json!(policy.max_request_timeout_seconds + 1),
        ),
        (
            "refusal_wait_seconds",
            json!(policy.max_refusal_wait_seconds + 1),
        ),
        ("requests_per_minute", json!(0)),
        ("requests_per_minute", json!(-1)),
        ("requests_per_minute", json!(u64::from(u32::MAX) + 1)),
        ("protection", json!("sometimes")),
    ] {
        let tampered = format!("{field} = {value}");
        // Put a valid row back first, then tamper with one value.
        harness.limits(settings(120)).await;
        harness
            .store
            .edit("trio_guard.settings", "limits", |row| row[field] = value)
            .await;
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
    // A row the adapter cannot read at all is ignored the same way.
    let (_, kept) = harness.store.records("trio_guard.settings").remove(0);
    harness
        .store
        .put_bytes("trio_guard.settings", "limits", b"not json")
        .await;
    assert!(harness.guard.reload().await.is_ok());
    assert_eq!(harness.guard.settings(), Some(valid));
    let kept = serde_json::to_vec(&kept).unwrap();
    harness
        .store
        .put_bytes("trio_guard.settings", "limits", &kept)
        .await;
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
    harness
        .store
        .edit("trio_guard.switches", "notes", |switch| {
            switch["reason"] = json!(long);
        })
        .await;
    let max_lockdown = max_lockdown_reason_chars();
    let long_lockdown = format!("{}{}", "é".repeat(max_lockdown), "tail");
    harness.guard.reload().await.unwrap();
    let cut = "é".repeat(max);
    let refused = harness.get(MEMBER, "/api/v1/notes").await;
    assert_eq!(refused.code(), "module_switched_off");
    assert_eq!(refused.body["error"]["parameters"]["reason"], json!(cut));
    harness
        .store
        .edit("trio_guard.lockdown", "lockdown", |lockdown| {
            lockdown["state"] = json!("on");
            lockdown["reason"] = json!(long_lockdown);
        })
        .await;
    harness.guard.reload().await.unwrap();
    let refused = harness.get(MEMBER, "/api/v1/greetings").await;
    assert_eq!(refused.code(), "lockdown");
    assert_eq!(
        refused.body["error"]["parameters"]["reason"],
        json!("é".repeat(max_lockdown))
    );
}

#[tokio::test]
async fn the_initial_settings_are_stored_once() {
    let harness = Harness::start().await;
    harness.limits(settings(120)).await;
    // A process starting later on the same storage keeps the stored settings.
    let (_, other, _) = compose(
        &harness.store,
        TrustedProxies::default(),
        GuardPolicy::for_tests(),
    )
    .await;
    assert_eq!(other.settings().unwrap().requests_per_minute, 120);
    assert_eq!(harness.store.records("trio_guard.settings").len(), 1);
}

#[tokio::test]
async fn limits_switches_and_lockdown_are_off_unless_the_policy_turns_them_on() {
    let off = GuardPolicy {
        limits: None,
        switches: None,
        lockdown: None,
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
    // Nothing is stored for options that are off.
    for table in ["trio_guard.settings", "trio_guard.lockdown"] {
        assert!(harness.store.records(table).is_empty(), "{table}");
    }

    // Switches alone: modules can be switched off, but nothing is limited and there is
    // no lockdown.
    let switches_only = GuardPolicy {
        limits: None,
        switches: Some(SwitchPolicy {
            max_reason_chars: 12,
            ..SwitchPolicy::for_tests()
        }),
        lockdown: None,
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
            "/api/v1/trio/guard/switches/notes",
            json!({"state": "off", "reason": "x".repeat(13)}),
        )
        .await;
    assert_eq!(too_long.code(), "reason_too_long");
    assert!(harness.store.records("trio_guard.lockdown").is_empty());
    assert_eq!(
        harness
            .put(
                ADMIN,
                "/api/v1/trio/guard/lockdown",
                json!({"state": "on", "reason": "upgrade"}),
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Lockdown alone: everything can be locked down, but no module switched off alone.
    let lockdown_only = GuardPolicy {
        limits: None,
        switches: None,
        lockdown: Some(LockdownPolicy {
            max_reason_chars: 10,
            ..LockdownPolicy::for_tests()
        }),
    };
    let harness = Harness::with(TrustedProxies::default(), lockdown_only).await;
    // Lockdown starts off, kept as changed by Trio.
    let kept = harness.store.records("trio_guard.lockdown");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1["state"], "off");
    assert_eq!(
        harness.get(ADMIN, "/api/v1/trio/guard/lockdown").await.body["state"],
        "off"
    );
    assert_eq!(
        harness
            .put(
                ADMIN,
                "/api/v1/trio/guard/switches/notes",
                json!({"state": "off", "reason": "upgrade"}),
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let too_long = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/lockdown",
            json!({"state": "on", "reason": "x".repeat(11)}),
        )
        .await;
    assert_eq!(too_long.code(), "reason_too_long");
    let locked = harness
        .put(
            ADMIN,
            "/api/v1/trio/guard/lockdown",
            json!({"state": "on", "reason": "x".repeat(10)}),
        )
        .await;
    assert_eq!(locked.status, StatusCode::OK, "{}", locked.body);
    assert_eq!(
        harness.get(MEMBER, "/api/v1/notes").await.code(),
        "lockdown"
    );
    assert_eq!(
        harness
            .get(MEMBER, "/api/v1/trio/guard/switched-off")
            .await
            .status,
        StatusCode::OK
    );

    // Limits alone: the switch and lockdown endpoints are not served.
    let limits_only = GuardPolicy {
        switches: None,
        lockdown: None,
        ..GuardPolicy::for_tests()
    };
    let harness = Harness::with(TrustedProxies::default(), limits_only).await;
    assert_eq!(
        harness.get(ADMIN, "/api/v1/trio/guard/limits").await.status,
        StatusCode::OK
    );
    for path in [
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
    assert!(harness.store.records("trio_guard.lockdown").is_empty());
}

#[tokio::test]
async fn a_policy_that_does_not_hold_together_is_refused() {
    let store = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let audit = audit(&store);
    let policy = limit_policy();
    let broken = GuardPolicy {
        limits: Some(LimitPolicy {
            initial_requests_per_minute: policy.max_requests_per_minute + 1,
            ..policy
        }),
        ..GuardPolicy::for_tests()
    };
    let error = Guard::new(store.store(), Arc::new(store), audit, broken)
        .err()
        .unwrap();
    assert!(error.contains("initial_requests_per_minute"), "{error}");
}
