//! The development tools end to end: mounted under a made-up module of an application
//! started on the test adapter, behind the test authentication, running made-up tools
//! through `sh`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Extension, Router,
    body::Body,
    http::{Method, StatusCode, request::Parts},
    routing::get,
};
use serde_json::{Value, json};
use trio_core::{
    Adapter, ApiError, App, DelegationFuture, Delegator, Module, Reason, Schema, SessionDelegation,
    Status, StorageError, StorageFuture, Store, Transaction,
    testing::{Call, Reply, TestAdapter, TestAuthentication},
};
use trio_devtools::{
    AfterReset, Callers, DevReset, DevTool, DevTools, DevToolsAccess, DevToolsPolicy, InRelease,
    ToolEnvironment, Wiring,
};

const TOOLS: Module = Module {
    id: "tools",
    name: "Tools",
    summary: "Runs made-up development tools.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/tools"),
};

const ADMINISTRATOR: &str = "Test administrator:ada";
const MEMBER: &str = "Test member:ben";

/// The address the made-up service listens on.
fn address() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4321)
}

/// A fake delegation that hands out numbered tokens and remembers which it ended.
#[derive(Default)]
struct FakeDelegation {
    /// Whether `open` finds no session of a person.
    refuse: bool,
    /// Whether `open` fails.
    fail: bool,
    /// Whether `open` takes a while, so that two requests overlap.
    slow: bool,
    opened: Mutex<Vec<String>>,
    ended: Mutex<Vec<String>>,
}

impl FakeDelegation {
    fn opened(&self) -> Vec<String> {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn ended(&self) -> Vec<String> {
        self.ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl SessionDelegation for FakeDelegation {
    fn open<'a>(
        &'a self,
        _request: &'a Parts,
    ) -> DelegationFuture<'a, Result<Option<String>, ApiError>> {
        Box::pin(async move {
            if self.slow {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if self.fail {
                return Err(ApiError::refused(Reason::StorageUnavailable));
            }
            if self.refuse {
                return Ok(None);
            }
            let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
            let token = format!("token-{}", opened.len() + 1);
            opened.push(token.clone());
            Ok(Some(token))
        })
    }

    fn end<'a>(&'a self, token: &'a str) -> DelegationFuture<'a, ()> {
        Box::pin(async move {
            self.ended
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(token.to_owned());
        })
    }
}

/// The application, its adapter, and the delegation its requests carry.
struct Service {
    router: Router,
    adapter: TestAdapter,
}

/// The tools of `policy`, wired with `after_reset`, mounted under the made-up module of
/// an application started on a new test adapter, its requests carrying `delegation`
/// when there is one.
async fn service(
    policy: DevToolsPolicy,
    after_reset: Option<AfterReset>,
    delegation: Option<Arc<FakeDelegation>>,
) -> Service {
    service_on(TestAdapter::store(), policy, after_reset, delegation).await
}

/// [`service`] on this store and adapter.
async fn service_on(
    (store, adapter): (Store, TestAdapter),
    policy: DevToolsPolicy,
    after_reset: Option<AfterReset>,
    delegation: Option<Arc<FakeDelegation>>,
) -> Service {
    let tools = DevTools::new(
        policy,
        Wiring {
            store: store.clone(),
            address: address(),
            release: false,
            after_reset,
        },
    )
    .unwrap();
    let mut routes = tools.routes();
    if let Some(delegation) = delegation {
        routes = routes.layer(Extension(Delegator(delegation)));
    }
    let router = App::new()
        .module(TOOLS, routes)
        .embedded_tables("tools", &["runs"])
        .component(TestAuthentication)
        .start(&store)
        .await
        .unwrap();
    Service { router, adapter }
}

impl Service {
    async fn get(&self, path: &str) -> Reply {
        Call::get(format!("/api/v1/tools{path}"))
            .header("authorization", ADMINISTRATOR)
            .send(&self.router)
            .await
    }

    async fn post(&self, path: &str, body: Option<Value>) -> Reply {
        let mut call = Call::new(Method::POST, format!("/api/v1/tools{path}"))
            .header("authorization", ADMINISTRATOR);
        if let Some(body) = body {
            call = call.json(body);
        }
        call.send(&self.router).await
    }

    async fn run(&self, tool: &str) -> Reply {
        self.post("/runs", Some(json!({"tool": tool}))).await
    }

    /// The run once it has ended.
    async fn ended(&self) -> Value {
        for _ in 0..400 {
            let overview = self.get("").await;
            assert_eq!(overview.status, StatusCode::OK, "{}", overview.body);
            if overview.body["run"]["status"] != "running" {
                return overview.body["run"].clone();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the run did not end");
    }
}

/// The test policy with `tools` in place of its own.
fn with_tools(tools: &'static [DevTool]) -> DevToolsPolicy {
    DevToolsPolicy {
        tools,
        ..DevToolsPolicy::for_tests()
    }
}

/// A tool running `script` with `sh`.
const fn shell(id: &'static str, script: &'static [&'static str]) -> DevTool {
    DevTool {
        id,
        command: script,
        address_argument: None,
        session_variable: None,
    }
}

fn lines(run: &Value) -> Vec<String> {
    run["output"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_run_keeps_its_output_and_exit_code() {
    const TOOLS: &[DevTool] = &[
        shell("both", &["sh", "-c", "echo out; echo err >&2"]),
        shell("fails", &["sh", "-c", "echo before; exit 3"]),
    ];
    let service = service(with_tools(TOOLS), None, None).await;
    let overview = service.get("").await;
    assert_eq!(overview.body, json!({"tools": ["both", "fails"]}));

    let started = service.run("both").await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
    assert_eq!(started.body["tool"], "both");
    assert_eq!(started.body["status"], "running");
    let run = service.ended().await;
    assert_eq!(run["status"], "passed", "{run}");
    assert_eq!(run["exit_code"], 0);
    let mut output = lines(&run);
    output.sort();
    assert_eq!(output, ["err", "out"]);
    assert_eq!(run["output_from"], 0);
    assert_eq!(run["output_next"], 2);

    service.run("fails").await;
    let run = service.ended().await;
    assert_eq!(run["status"], "failed", "{run}");
    assert_eq!(run["exit_code"], 3);
    assert_eq!(lines(&run), ["before"]);
}

#[tokio::test]
async fn output_is_read_from_a_position_and_the_oldest_lines_are_dropped() {
    const TOOLS: &[DevTool] = &[shell(
        "count",
        &["sh", "-c", "for n in 1 2 3 4 5 6 7 8; do echo $n; done"],
    )];
    let service = service(with_tools(TOOLS), None, None).await;
    service.run("count").await;
    let run = service.ended().await;
    // Five lines are kept: the first three are dropped.
    assert_eq!(lines(&run), ["4", "5", "6", "7", "8"]);
    assert_eq!(run["output_from"], 3);
    assert_eq!(run["output_next"], 8);

    let later = service.get("?from=6").await.body["run"].clone();
    assert_eq!(lines(&later), ["7", "8"]);
    assert_eq!(later["output_from"], 6);
    let earlier = service.get("?from=1").await.body["run"].clone();
    assert_eq!(lines(&earlier), ["4", "5", "6", "7", "8"]);
    assert_eq!(earlier["output_from"], 3);
    let past = service.get("?from=20").await.body["run"].clone();
    assert!(lines(&past).is_empty());
    assert_eq!(past["output_from"], 8);

    let bad = service.get("?from=minus").await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.code(), "invalid_query");
}

#[tokio::test]
async fn one_tool_runs_at_a_time_and_may_be_stopped() {
    let service = service(DevToolsPolicy::for_tests(), None, None).await;
    let idle = service.post("/runs/stop", None).await;
    assert_eq!(idle.status, StatusCode::CONFLICT);
    assert_eq!(idle.body["error"]["key"], "trio.dev_tool_not_running");

    let started = service.run("wait").await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
    let second = service.run("count").await;
    assert_eq!(second.status, StatusCode::CONFLICT);
    assert_eq!(second.body["error"]["key"], "trio.dev_tool_running");

    // Once it has said it waits, it is stopped.
    for _ in 0..400 {
        if service.get("").await.body["run"]["output"] == json!(["waiting"]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let stopping = service.post("/runs/stop", None).await;
    assert_eq!(stopping.status, StatusCode::ACCEPTED, "{}", stopping.body);
    assert_eq!(stopping.body["tool"], "wait");
    let run = service.ended().await;
    assert_eq!(run["status"], "stopped", "{run}");
    assert!(run.get("exit_code").is_none(), "{run}");
    assert_eq!(lines(&run), ["waiting"]);

    // Once it has ended, another may start.
    let again = service.run("count").await;
    assert_eq!(again.status, StatusCode::ACCEPTED, "{}", again.body);
    assert_eq!(service.ended().await["status"], "passed");
}

#[tokio::test]
async fn of_two_starts_at_once_only_one_program_runs() {
    let marks = std::env::temp_dir().join(format!(
        "trio-devtools-starts-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // The tool needs a session, and opening one takes a while, so both starts are
    // under way at once.
    let [tool] = checking(
        "echo started >> 'NAME'; exec sleep 60",
        marks.to_str().unwrap(),
    ) else {
        unreachable!()
    };
    let tools: &'static [DevTool] = Box::leak(Box::new([DevTool {
        session_variable: Some("TOOL_SESSION"),
        ..*tool
    }]));
    let delegation = Arc::new(FakeDelegation {
        slow: true,
        ..FakeDelegation::default()
    });
    let service = service(with_tools(tools), None, Some(Arc::clone(&delegation))).await;

    let (first, second) = tokio::join!(service.run("check"), service.run("check"));
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::ACCEPTED, StatusCode::CONFLICT]);
    let refused = if first.status == StatusCode::CONFLICT {
        first
    } else {
        second
    };
    assert_eq!(refused.body["error"]["key"], "trio.dev_tool_running");

    for _ in 0..400 {
        if std::fs::read_to_string(&marks).is_ok_and(|marks| !marks.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    service.post("/runs/stop", None).await;
    assert_eq!(service.ended().await["status"], "stopped");
    let started = std::fs::read_to_string(&marks).unwrap();
    let _ = std::fs::remove_file(&marks);
    assert_eq!(
        started, "started\n",
        "the refused start ran its program too"
    );
    assert_eq!(delegation.opened(), ["token-1"]);
    assert_eq!(delegation.ended(), ["token-1"]);
}

#[tokio::test]
async fn unknown_tools_and_unreadable_bodies_are_refused() {
    let service = service(DevToolsPolicy::for_tests(), None, None).await;
    let unknown = service.run("nope").await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.code(), "invalid_body");
    assert_eq!(unknown.body["error"]["key"], "trio.dev_tool_unknown");
    assert_eq!(unknown.body["error"]["parameters"]["tool"], "nope");

    for body in [
        json!({"tool": "count", "extra": 1}),
        json!({"name": "count"}),
    ] {
        let refused = service.post("/runs", Some(body)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert_eq!(refused.body["error"]["key"], "trio.invalid_body");
    }
    let not_json = Call::new(Method::POST, "/api/v1/tools/runs")
        .header("authorization", ADMINISTRATOR)
        .header("content-type", "application/json")
        .body(Body::from("{not json"))
        .send(&service.router)
        .await;
    assert_eq!(not_json.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_json.body["error"]["key"], "trio.invalid_body");
    // Nothing ran.
    assert!(service.get("").await.body.get("run").is_none());
}

/// Whether `address`, or no address, may reach the tools of `policy`.
async fn admitted(policy: DevToolsPolicy, address: Option<IpAddr>) -> Reply {
    let service = service(policy, None, None).await;
    let mut call = Call::get("/api/v1/tools").header("authorization", ADMINISTRATOR);
    call = match address {
        Some(address) => call.from(address),
        None => call.without_client_address(),
    };
    call.send(&service.router).await
}

#[tokio::test]
async fn loopback_callers_admit_only_this_computer() {
    let loopback = DevToolsPolicy {
        callers: Callers::Loopback,
        ..DevToolsPolicy::for_tests()
    };
    for address in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let reply = admitted(loopback.clone(), Some(address)).await;
        assert_eq!(reply.status, StatusCode::OK, "{address}: {}", reply.body);
    }
    for address in [Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))), None] {
        let reply = admitted(loopback.clone(), address).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{address:?}");
        assert_eq!(reply.body["error"]["key"], "trio.dev_tools_loopback_only");
    }
    let anywhere = admitted(
        DevToolsPolicy::for_tests(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
    )
    .await;
    assert_eq!(anywhere.status, StatusCode::OK);
}

#[tokio::test]
async fn only_the_people_the_policy_allows_use_the_tools() {
    let administrators = service(DevToolsPolicy::for_tests(), None, None).await;
    let member = Call::get("/api/v1/tools")
        .header("authorization", MEMBER)
        .send(&administrators.router)
        .await;
    assert_eq!(member.status, StatusCode::FORBIDDEN);
    assert_eq!(member.body["error"]["key"], "trio.dev_tools_refused");
    let refused = Call::new(Method::POST, "/api/v1/tools/runs")
        .header("authorization", MEMBER)
        .json(json!({"tool": "count"}))
        .send(&administrators.router)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    fn header_says_yes(parts: &Parts) -> bool {
        parts.headers.contains_key("x-made-up-yes")
    }
    let checked = service(
        DevToolsPolicy {
            access: DevToolsAccess::Check(header_says_yes),
            ..DevToolsPolicy::for_tests()
        },
        None,
        None,
    )
    .await;
    let without = Call::get("/api/v1/tools")
        .header("authorization", ADMINISTRATOR)
        .send(&checked.router)
        .await;
    assert_eq!(without.status, StatusCode::FORBIDDEN);
    let with = Call::get("/api/v1/tools")
        .header("authorization", MEMBER)
        .header("x-made-up-yes", "1")
        .send(&checked.router)
        .await;
    assert_eq!(with.status, StatusCode::OK, "{}", with.body);
}

#[tokio::test]
async fn the_address_argument_and_the_address_reach_the_program() {
    let service = service(DevToolsPolicy::for_tests(), None, None).await;
    service.run("echo").await;
    let run = service.ended().await;
    assert_eq!(lines(&run), ["--target http://127.0.0.1:4321"]);
}

/// The name of a variable of this test's own environment other than `PATH`, which a run
/// of the tools sees only when the environment is inherited: one Cargo sets for the
/// test when there is one, and never one a shell sets itself.
fn another_variable() -> &'static str {
    const SET_BY_SHELLS: &[&str] = &["PATH", "PWD", "OLDPWD", "SHLVL", "IFS", "OPTIND", "PPID"];
    let mut names: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| {
            name.starts_with(|first: char| first.is_ascii_uppercase())
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
                && !SET_BY_SHELLS.contains(&name.as_str())
        })
        .collect();
    names.sort_by_key(|name| !name.starts_with("CARGO_"));
    let name = names
        .into_iter()
        .next()
        .expect("the test runs with a variable beside PATH");
    Box::leak(name.into_boxed_str())
}

/// A tool that passes when `script` does, with `name` filled in.
fn checking(script: &str, name: &str) -> &'static [DevTool] {
    let script: &'static str = Box::leak(script.replace("NAME", name).into_boxed_str());
    let command: &'static [&'static str] = Box::leak(Box::new(["sh", "-c", script]));
    Box::leak(Box::new([shell("check", command)]))
}

#[tokio::test]
async fn a_run_gets_the_environment_the_policy_chooses() {
    let other = another_variable();
    for (environment, script, status) in [
        (
            ToolEnvironment::Only(&["PATH"]),
            r#"test -n "$PATH""#,
            "passed",
        ),
        (
            ToolEnvironment::Only(&["PATH"]),
            r#"test -z "${NAME+set}""#,
            "passed",
        ),
        (
            ToolEnvironment::Inherit,
            r#"test -n "${NAME+set}""#,
            "passed",
        ),
        (ToolEnvironment::Inherit, r#"test -n "$PATH""#, "passed"),
    ] {
        let service = service(
            DevToolsPolicy {
                tools: checking(script, other),
                environment,
                ..DevToolsPolicy::for_tests()
            },
            None,
            None,
        )
        .await;
        service.run("check").await;
        let run = service.ended().await;
        assert_eq!(run["status"], status, "{environment:?} {script}: {run}");
    }
}

#[tokio::test]
async fn a_tool_with_a_session_variable_runs_with_a_delegated_session() {
    const TOOLS: &[DevTool] = &[
        DevTool {
            id: "session",
            command: &["sh", "-c", r#"test "$TOOL_SESSION" = token-1"#],
            address_argument: None,
            session_variable: Some("TOOL_SESSION"),
        },
        DevTool {
            id: "missing",
            command: &["/nonexistent/made-up-tool"],
            address_argument: None,
            session_variable: Some("TOOL_SESSION"),
        },
    ];
    let delegation = Arc::new(FakeDelegation::default());
    let service = service(with_tools(TOOLS), None, Some(Arc::clone(&delegation))).await;
    service.run("session").await;
    let run = service.ended().await;
    assert_eq!(run["status"], "passed", "{run}");
    assert_eq!(delegation.opened(), ["token-1"]);
    // The session ended before the run was recorded as ended.
    assert_eq!(delegation.ended(), ["token-1"]);

    let failed = service.run("missing").await;
    assert_eq!(failed.status, StatusCode::CONFLICT);
    assert_eq!(failed.body["error"]["key"], "trio.dev_tool_not_started");
    assert_eq!(delegation.opened(), ["token-1", "token-2"]);
    assert_eq!(delegation.ended(), ["token-1", "token-2"]);
}

#[tokio::test]
async fn a_tool_with_a_session_variable_needs_a_persons_session() {
    const TOOLS: &[DevTool] = &[DevTool {
        id: "session",
        command: &["true"],
        address_argument: None,
        session_variable: Some("TOOL_SESSION"),
    }];
    let without = service(with_tools(TOOLS), None, None).await;
    let refused = without.run("session").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["error"]["key"], "trio.dev_tools_need_session");

    let none = Arc::new(FakeDelegation {
        refuse: true,
        ..FakeDelegation::default()
    });
    let refusing = service(with_tools(TOOLS), None, Some(none)).await;
    let refused = refusing.run("session").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["error"]["key"], "trio.dev_tools_need_session");

    let failing = Arc::new(FakeDelegation {
        fail: true,
        ..FakeDelegation::default()
    });
    let failing = service(with_tools(TOOLS), None, Some(failing)).await;
    let failed = failing.run("session").await;
    assert_eq!(failed.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(failed.body["error"]["key"], "trio.storage_unavailable");
    assert!(failing.get("").await.body.get("run").is_none());
}

#[tokio::test]
async fn reset_resets_the_storage_then_runs_the_hook_and_forgets_the_last_run() {
    let (store, adapter) = TestAdapter::store();
    // The hook records how many resets the adapter had seen when it ran.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hook: AfterReset = {
        let seen = Arc::clone(&seen);
        let adapter = adapter.clone();
        Arc::new(move || {
            let seen = Arc::clone(&seen);
            let resets = adapter.resets().len();
            Box::pin(async move {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(resets);
                Ok(())
            })
        })
    };
    let service = service_on(
        (store, adapter),
        DevToolsPolicy::for_tests(),
        Some(hook),
        None,
    )
    .await;

    service.run("wait").await;
    let refused = service.post("/reset", None).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.body["error"]["key"], "trio.dev_tool_running");
    assert!(service.adapter.resets().is_empty());
    service.post("/runs/stop", None).await;
    service.ended().await;

    let reset = service.post("/reset", None).await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT, "{}", reset.body);
    assert_eq!(service.adapter.resets(), [["tools"]]);
    assert_eq!(*seen.lock().unwrap(), [1]);
    assert!(service.get("").await.body.get("run").is_none());
}

#[tokio::test]
async fn a_failing_hook_answers_500() {
    let hook: AfterReset = Arc::new(|| Box::pin(async { Err("made-up failure".to_owned()) }));
    let service = service(DevToolsPolicy::for_tests(), Some(hook), None).await;
    let reset = service.post("/reset", None).await;
    assert_eq!(reset.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reset.body["error"]["key"], "trio.internal");
    assert_eq!(service.adapter.resets(), [["tools"]]);
}

/// A test adapter whose resets fail, as storage that cannot be reset.
#[derive(Clone, Debug, Default)]
struct UnresettableAdapter(TestAdapter);

impl Adapter for UnresettableAdapter {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        self.0.apply(schemas)
    }

    fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        self.0.check(schemas)
    }

    fn reset<'a>(&'a self, _schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async { Err(StorageError::failed("made-up reset failure")) })
    }

    fn begin(&self) -> StorageFuture<'_, Box<dyn Transaction>> {
        self.0.begin()
    }
}

#[tokio::test]
async fn a_failing_reset_answers_500_and_skips_the_hook() {
    let called = Arc::new(Mutex::new(false));
    let hook: AfterReset = {
        let called = Arc::clone(&called);
        Arc::new(move || {
            let called = Arc::clone(&called);
            Box::pin(async move {
                *called.lock().unwrap_or_else(PoisonError::into_inner) = true;
                Ok(())
            })
        })
    };
    let adapter = UnresettableAdapter::default();
    let service = service_on(
        (Store::new(adapter.clone()), adapter.0.clone()),
        DevToolsPolicy::for_tests(),
        Some(hook),
        None,
    )
    .await;
    service.run("count").await;
    service.ended().await;

    let reset = service.post("/reset", None).await;
    assert_eq!(
        reset.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reset.body
    );
    assert_eq!(reset.body["error"]["key"], "trio.storage_unavailable");
    assert!(!*called.lock().unwrap());
    assert_eq!(
        service.get("").await.body["run"]["tool"],
        "count",
        "a failed reset keeps the last run"
    );
}

#[tokio::test]
async fn without_reset_nothing_is_served_there() {
    let service = service(
        DevToolsPolicy {
            reset: DevReset::Off,
            ..DevToolsPolicy::for_tests()
        },
        None,
        None,
    )
    .await;
    let reset = service.post("/reset", None).await;
    assert_eq!(reset.status, StatusCode::NOT_FOUND);
    assert_eq!(reset.body["error"]["key"], "trio.nothing_served");
    assert!(service.adapter.resets().is_empty());
}

fn wiring(release: bool, after_reset: Option<AfterReset>) -> Wiring {
    Wiring {
        store: TestAdapter::store().0,
        address: address(),
        release,
        after_reset,
    }
}

#[test]
fn a_policy_that_does_not_hold_together_is_refused() {
    let tool = DevTool {
        id: "count",
        command: &["true"],
        address_argument: None,
        session_variable: None,
    };
    let cases: Vec<(DevToolsPolicy, &str)> = vec![
        (with_tools(&[]), "at least one program"),
        (
            with_tools(Box::leak(Box::new([DevTool {
                id: "Count",
                ..tool
            }]))),
            "tool ID \"Count\"",
        ),
        (
            with_tools(Box::leak(Box::new([tool, tool]))),
            "listed twice",
        ),
        (
            with_tools(Box::leak(Box::new([DevTool {
                command: &[],
                ..tool
            }]))),
            "names no program",
        ),
        (
            with_tools(Box::leak(Box::new([DevTool {
                command: &["sh", ""],
                ..tool
            }]))),
            "empty argument",
        ),
        (
            with_tools(Box::leak(Box::new([DevTool {
                address_argument: Some(""),
                ..tool
            }]))),
            "empty address argument",
        ),
        (
            with_tools(Box::leak(Box::new([DevTool {
                session_variable: Some("tool-session"),
                ..tool
            }]))),
            "session variable",
        ),
        (
            DevToolsPolicy {
                environment: ToolEnvironment::Only(&["PATH", "not valid"]),
                ..DevToolsPolicy::for_tests()
            },
            "\"not valid\"",
        ),
        (
            DevToolsPolicy {
                max_output_lines: 0,
                ..DevToolsPolicy::for_tests()
            },
            "max_output_lines",
        ),
        (
            DevToolsPolicy {
                output_drain: Duration::ZERO,
                ..DevToolsPolicy::for_tests()
            },
            "output_drain",
        ),
    ];
    for (policy, expected) in cases {
        let error = DevTools::new(policy, wiring(false, None)).unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn a_release_build_and_a_hook_without_reset_are_refused_as_chosen() {
    let refusing = DevToolsPolicy {
        in_release: InRelease::Refused,
        ..DevToolsPolicy::for_tests()
    };
    assert_eq!(
        DevTools::new(refusing.clone(), wiring(true, None)).unwrap_err(),
        "the profile refuses the development tools in a release build"
    );
    assert!(DevTools::new(refusing, wiring(false, None)).is_ok());
    assert!(DevTools::new(DevToolsPolicy::for_tests(), wiring(true, None)).is_ok());

    let hook: AfterReset = Arc::new(|| Box::pin(async { Ok(()) }));
    let off = DevToolsPolicy {
        reset: DevReset::Off,
        ..DevToolsPolicy::for_tests()
    };
    assert_eq!(
        DevTools::new(off.clone(), wiring(false, Some(Arc::clone(&hook)))).unwrap_err(),
        "an after-reset hook is given but reset is off"
    );
    assert!(DevTools::new(off, wiring(false, None)).is_ok());
    assert!(DevTools::new(DevToolsPolicy::for_tests(), wiring(false, Some(hook))).is_ok());
}

#[tokio::test]
async fn guard_puts_another_router_behind_the_same_gates() {
    let (store, _adapter) = TestAdapter::store();
    let tools = DevTools::new(
        DevToolsPolicy {
            callers: Callers::Loopback,
            ..DevToolsPolicy::for_tests()
        },
        Wiring {
            store: store.clone(),
            address: address(),
            release: false,
            after_reset: None,
        },
    )
    .unwrap();
    let page = tools.guard(Router::new().route("/page", get(|| async { "the page" })));
    let router = App::new()
        .module(TOOLS, tools.routes().merge(page))
        .embedded_tables("tools", &["runs"])
        .component(TestAuthentication)
        .start(&store)
        .await
        .unwrap();
    let administrator = Call::get("/api/v1/tools/page")
        .header("authorization", ADMINISTRATOR)
        .send(&router)
        .await;
    assert_eq!(administrator.status, StatusCode::OK);
    assert_eq!(administrator.body, "the page");
    let member = Call::get("/api/v1/tools/page")
        .header("authorization", MEMBER)
        .send(&router)
        .await;
    assert_eq!(member.body["error"]["key"], "trio.dev_tools_refused");
    let elsewhere = Call::get("/api/v1/tools/page")
        .header("authorization", ADMINISTRATOR)
        .from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        .send(&router)
        .await;
    assert_eq!(
        elsewhere.body["error"]["key"],
        "trio.dev_tools_loopback_only"
    );
}
