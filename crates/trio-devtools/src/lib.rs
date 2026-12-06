//! Trio's development tools: programs a developer runs against the running service,
//! such as a check that calls the service's API.
//!
//! A profile lists the programs in its [`DevToolsPolicy`], with every gate: who may use
//! them, from which client addresses, whether a release build refuses them, whether
//! they may reset the modules' storage, and which environment a run gets. [`DevTools`]
//! runs one program at a time, keeps its latest output lines in memory, and serves them
//! incrementally: each line has a position, and a read asks for the lines from a
//! position on, so no connection stays open and no request timeout or proxy cuts a
//! long run short. It stops a run on request, and resets the modules' storage with
//! [`Store::reset`] and then the application's [`AfterReset`] hook.
//!
//! A tool that names a session variable gets a session delegated from the person who
//! started the run, through the request's [`Delegator`]; the session ends when the
//! run does. A run never gets a way around sign-in: without a person's session, it
//! does not start.
//!
//! The routes are relative: the application mounts [`DevTools::routes`] under the
//! prefix of one of its modules, and Trio reserves no path for them. Applications built
//! on the `trio` crate make the engine with `trio::development_tools`, which knows whether the
//! build is a release.

mod policy;

use std::{
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Json, Router,
    extract::{Query, Request, State, rejection::QueryRejection},
    http::{StatusCode, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{Child, Command},
    sync::{RwLock, oneshot},
    task::JoinHandle,
};
use trio_core::{Actor, ApiError, Delegator, Payload, Reason, Store, client_address};

pub use policy::{
    Callers, DevReset, DevTool, DevToolsAccess, DevToolsPolicy, InRelease, ToolEnvironment,
};

/// The application's hook after a reset of the modules' storage, such as seeding its
/// records again. An error is logged, and the reset answers 500.
pub type AfterReset =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// What the development tools are wired to in the running service.
#[derive(Clone)]
pub struct Wiring {
    /// The storage whose modules' schemas a reset prepares again.
    pub store: Store,
    /// The address the service listens on, passed to a tool with an address argument.
    pub address: SocketAddr,
    /// Whether this build is a release.
    pub release: bool,
    /// The application's hook after a reset; only with [`DevReset::Schemas`].
    pub after_reset: Option<AfterReset>,
}

/// The routes the development tools serve, relative to where the application mounts
/// them, each as `(method, path)`. `/reset` is served only with [`DevReset::Schemas`].
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/"),
    ("POST", "/runs"),
    ("POST", "/runs/stop"),
    ("POST", "/reset"),
];

/// What `GET /` answers: the tools, and the current or last run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Overview {
    /// The tools' IDs, in the policy's order.
    pub tools: Vec<&'static str>,
    /// The run going on, or else the last one; none before the first run, or after a
    /// reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<RunView>,
}

/// A run, with the output lines asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RunView {
    /// The tool's ID.
    pub tool: &'static str,
    /// Where the run is.
    pub status: RunStatus,
    /// The program's exit code, once it ended by itself; none while it runs, or when a
    /// signal ended it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The output lines from `output_from` on, standard output and standard error
    /// together, as they came.
    pub output: Vec<String>,
    /// The position of the first line in `output`: the position asked for, or the
    /// first line still kept when older ones were dropped.
    pub output_from: u64,
    /// The position the next line will have: ask from it for the lines still to come.
    pub output_next: u64,
}

/// Where a run is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// The program is running.
    Running,
    /// It ended with exit code 0.
    Passed,
    /// It ended otherwise, by itself.
    Failed,
    /// It was stopped.
    Stopped,
}

/// What `POST /runs` takes: the tool to run.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RunInput {
    /// The tool's ID.
    pub tool: String,
}

/// What `GET /` takes: the position to read the output from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OutputQuery {
    /// The position of the first line to read; without it, every line still kept.
    pub from: Option<u64>,
}

/// One run, going on or ended.
struct Run {
    /// Tells runs apart, so a reader of an earlier run never writes into a later one.
    number: u64,
    tool: &'static str,
    status: RunStatus,
    exit_code: Option<i32>,
    /// The lines kept, the oldest first.
    lines: VecDeque<String>,
    /// The position of the first line kept.
    first: u64,
    /// Stops the run; taken once a stop is asked for.
    stop: Option<oneshot::Sender<()>>,
}

impl Run {
    fn view(&self, from: Option<u64>) -> RunView {
        let next = self.first + self.lines.len() as u64;
        let from = from.unwrap_or(0).clamp(self.first, next);
        let skip = usize::try_from(from - self.first).unwrap_or(usize::MAX);
        RunView {
            tool: self.tool,
            status: self.status,
            exit_code: self.exit_code,
            output: self.lines.iter().skip(skip).cloned().collect(),
            output_from: from,
            output_next: next,
        }
    }
}

/// What the handlers share.
struct Engine {
    policy: DevToolsPolicy,
    wiring: Wiring,
    /// The current or last run.
    run: Mutex<Option<Run>>,
    /// The number the next run gets.
    next_number: Mutex<u64>,
    /// Held to write by a reset, and to read by a run from before its program starts
    /// until it holds the slot, so no run starts while the storage is reset.
    resetting: RwLock<()>,
}

impl Engine {
    fn runs(&self) -> std::sync::MutexGuard<'_, Option<Run>> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn running(&self) -> bool {
        self.runs()
            .as_ref()
            .is_some_and(|run| run.status == RunStatus::Running)
    }

    /// Appends a line of the run `number`, dropping the oldest above the cap.
    fn append(&self, number: u64, line: String) {
        let mut runs = self.runs();
        let Some(run) = runs.as_mut().filter(|run| run.number == number) else {
            return;
        };
        run.lines.push_back(line);
        while run.lines.len() > self.policy.max_output_lines {
            run.lines.pop_front();
            run.first += 1;
        }
    }
}

/// The development tools of a running service: one run at a time, its output, stop,
/// and reset. Clones share the run.
#[derive(Clone)]
pub struct DevTools {
    engine: Arc<Engine>,
}

impl std::fmt::Debug for DevTools {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DevTools")
            .field("policy", &self.engine.policy)
            .field("address", &self.engine.wiring.address)
            .field("release", &self.engine.wiring.release)
            .finish_non_exhaustive()
    }
}

impl DevTools {
    /// The development tools `policy` offers, wired to the running service. Refuses a
    /// policy that does not hold together, a release build when the policy refuses the
    /// tools in one, and an after-reset hook while reset is off.
    ///
    /// Applications built on the `trio` crate make it with `trio::development_tools`, which
    /// tells from the program's seal whether the build is a release.
    pub fn new(policy: DevToolsPolicy, wiring: Wiring) -> Result<DevTools, String> {
        policy.validate()?;
        if wiring.release && policy.in_release == InRelease::Refused {
            return Err("the profile refuses the development tools in a release build".to_owned());
        }
        if wiring.after_reset.is_some() && policy.reset == DevReset::Off {
            return Err("an after-reset hook is given but reset is off".to_owned());
        }
        Ok(DevTools {
            engine: Arc::new(Engine {
                policy,
                wiring,
                run: Mutex::new(None),
                next_number: Mutex::new(0),
                resetting: RwLock::new(()),
            }),
        })
    }

    /// The policy the tools keep to.
    pub fn policy(&self) -> &DevToolsPolicy {
        &self.engine.policy
    }

    /// The tools' routes, relative to where the application mounts them, behind the
    /// policy's gates: first the callers, then who may use them. See [`ROUTES`].
    pub fn routes(&self) -> Router {
        let mut router = Router::new()
            .route("/", get(overview))
            .route("/runs", post(start))
            .route("/runs/stop", post(stop));
        if self.engine.policy.reset == DevReset::Schemas {
            router = router.route("/reset", post(reset));
        }
        self.guard(router.with_state(Arc::clone(&self.engine)))
    }

    /// `router` behind the same gates as the tools' routes, for an application's own
    /// routes that belong with them, such as a page that shows the tools.
    pub fn guard(&self, router: Router) -> Router {
        router.route_layer(middleware::from_fn_with_state(
            Arc::clone(&self.engine),
            gate,
        ))
    }
}

/// Refuses a request the policy does not let use the tools: first by its client
/// address, then by who sends it.
async fn gate(State(engine): State<Arc<Engine>>, request: Request, next: Next) -> Response {
    if engine.policy.callers == Callers::Loopback
        && !client_address(request.extensions())
            .is_some_and(|address| address.to_canonical().is_loopback())
    {
        return ApiError::refused(Reason::DevToolsLoopbackOnly).into_response();
    }
    let (parts, body) = request.into_parts();
    let allowed = match engine.policy.access {
        DevToolsAccess::Administrators => parts
            .extensions
            .get::<Actor>()
            .is_some_and(Actor::is_administrator),
        DevToolsAccess::Check(check) => check(&parts),
    };
    if !allowed {
        return ApiError::refused(Reason::DevToolsRefused).into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

/// The tools, and the current or last run with its output from `from` on.
async fn overview(
    State(engine): State<Arc<Engine>>,
    query: Result<Query<OutputQuery>, QueryRejection>,
) -> Result<Json<Overview>, ApiError> {
    let Query(query) = query.map_err(|rejection| {
        ApiError::refused(Reason::InvalidQuery).with("detail", rejection.body_text())
    })?;
    let run = engine.runs().as_ref().map(|run| run.view(query.from));
    Ok(Json(Overview {
        tools: engine.policy.tools.iter().map(|tool| tool.id).collect(),
        run,
    }))
}

/// A session delegated for a run, ended once the run no longer needs it.
struct Session {
    delegator: Delegator,
    token: String,
}

impl Session {
    async fn end(self) {
        self.delegator.0.end(&self.token).await;
    }
}

/// Opens a session delegated from the person who sent `parts`; refused without one.
async fn delegated(parts: &Parts) -> Result<Session, ApiError> {
    let Some(delegator) = parts.extensions.get::<Delegator>().cloned() else {
        return Err(ApiError::refused(Reason::DevToolsNeedSession));
    };
    match delegator.0.open(parts).await? {
        Some(token) => Ok(Session { delegator, token }),
        None => Err(ApiError::refused(Reason::DevToolsNeedSession)),
    }
}

/// The program of `tool`, as the policy and the wiring say.
fn command(engine: &Engine, tool: &DevTool, session: Option<&Session>) -> Command {
    let mut command = Command::new(tool.command[0]);
    command
        .args(&tool.command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(argument) = tool.address_argument {
        command
            .arg(argument)
            .arg(format!("http://{}", engine.wiring.address));
    }
    if let ToolEnvironment::Only(names) = engine.policy.environment {
        command.env_clear();
        for name in names {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
    }
    if let (Some(variable), Some(session)) = (tool.session_variable, session) {
        command.env(variable, &session.token);
    }
    command
}

/// Starts a run of the tool `input` names: 202 with the run, 400 for an unknown tool,
/// 409 while another runs or when the program cannot start, and 403 when the tool needs
/// a person's session and the request carries none.
async fn start(
    State(engine): State<Arc<Engine>>,
    parts: Parts,
    Payload(input): Payload<RunInput>,
) -> Result<(StatusCode, Json<RunView>), ApiError> {
    let Some(tool) = engine
        .policy
        .tools
        .iter()
        .find(|tool| tool.id == input.tool)
    else {
        return Err(ApiError::refused(Reason::DevToolUnknown).with("tool", input.tool));
    };
    let not_resetting = engine.resetting.read().await;
    if engine.running() {
        return Err(ApiError::refused(Reason::DevToolRunning));
    }
    let session = match tool.session_variable {
        Some(_) => Some(delegated(&parts).await?),
        None => None,
    };
    let mut child = match command(&engine, tool, session.as_ref()).spawn() {
        Ok(child) => child,
        Err(error) => {
            if let Some(session) = session {
                session.end().await;
            }
            tracing::error!(tool = tool.id, %error, "a development tool could not start");
            return Err(ApiError::refused(Reason::DevToolNotStarted));
        }
    };
    let (stop_sender, stop_receiver) = oneshot::channel();
    let claimed = {
        let mut runs = engine.runs();
        if runs
            .as_ref()
            .is_some_and(|run| run.status == RunStatus::Running)
        {
            None
        } else {
            let number = {
                let mut next = engine
                    .next_number
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *next += 1;
                *next
            };
            let run = Run {
                number,
                tool: tool.id,
                status: RunStatus::Running,
                exit_code: None,
                lines: VecDeque::new(),
                first: 0,
                stop: Some(stop_sender),
            };
            let view = run.view(None);
            *runs = Some(run);
            Some((number, view))
        }
    };
    drop(not_resetting);
    let Some((number, view)) = claimed else {
        let _ = child.start_kill();
        if let Some(session) = session {
            session.end().await;
        }
        return Err(ApiError::refused(Reason::DevToolRunning));
    };
    tracing::info!(tool = tool.id, "a development tool started");
    let readers = [
        child
            .stdout
            .take()
            .map(|output| read(&engine, number, output)),
        child
            .stderr
            .take()
            .map(|output| read(&engine, number, output)),
    ]
    .into_iter()
    .flatten()
    .collect();
    tokio::spawn(supervise(
        Arc::clone(&engine),
        number,
        child,
        readers,
        stop_receiver,
        session,
    ));
    Ok((StatusCode::ACCEPTED, Json(view)))
}

/// Reads `output` line by line into the run `number`.
fn read(
    engine: &Arc<Engine>,
    number: u64,
    output: impl AsyncRead + Unpin + Send + 'static,
) -> JoinHandle<()> {
    let engine = Arc::clone(engine);
    tokio::spawn(async move {
        let mut output = BufReader::new(output);
        let mut line = Vec::new();
        loop {
            line.clear();
            match output.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while line
                        .last()
                        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
                    {
                        line.pop();
                    }
                    engine.append(number, String::from_utf8_lossy(&line).into_owned());
                }
            }
        }
    })
}

/// Waits for the run `number` to end, or kills it when it is stopped; then waits at
/// most the output drain for its last output, ends its session, and records how it
/// ended.
async fn supervise(
    engine: Arc<Engine>,
    number: u64,
    mut child: Child,
    mut readers: Vec<JoinHandle<()>>,
    mut stop: oneshot::Receiver<()>,
    session: Option<Session>,
) {
    let (ended, stopped) = tokio::select! {
        ended = child.wait() => (ended, false),
        Ok(()) = &mut stop => {
            let _ = child.start_kill();
            (child.wait().await, true)
        }
    };
    let drained = tokio::time::timeout(engine.policy.output_drain, async {
        for reader in &mut readers {
            let _ = reader.await;
        }
    })
    .await;
    if drained.is_err() {
        for reader in &readers {
            reader.abort();
        }
    }
    if let Some(session) = session {
        session.end().await;
    }
    let (status, exit_code) = match ended {
        Ok(_) if stopped => (RunStatus::Stopped, None),
        Ok(ended) if ended.success() => (RunStatus::Passed, ended.code()),
        Ok(ended) => (RunStatus::Failed, ended.code()),
        Err(error) => {
            tracing::error!(%error, "waiting for a development tool failed");
            (RunStatus::Failed, None)
        }
    };
    let mut runs = engine.runs();
    if let Some(run) = runs.as_mut().filter(|run| run.number == number) {
        tracing::info!(tool = run.tool, ?status, "a development tool ended");
        run.status = status;
        run.exit_code = exit_code;
        run.stop = None;
    }
}

/// Stops the run going on: 202 with the run, or 409 when none is.
async fn stop(State(engine): State<Arc<Engine>>) -> Result<(StatusCode, Json<RunView>), ApiError> {
    let mut runs = engine.runs();
    let Some(run) = runs.as_mut().filter(|run| run.status == RunStatus::Running) else {
        return Err(ApiError::refused(Reason::DevToolNotRunning));
    };
    if let Some(stop) = run.stop.take() {
        let _ = stop.send(());
    }
    Ok((StatusCode::ACCEPTED, Json(run.view(None))))
}

/// Resets the modules' storage and runs the application's hook: 204, or 409 while a
/// tool runs. The last run is forgotten.
async fn reset(State(engine): State<Arc<Engine>>, parts: Parts) -> Result<StatusCode, ApiError> {
    let _resetting = engine.resetting.write().await;
    if engine.running() {
        return Err(ApiError::refused(Reason::DevToolRunning));
    }
    engine.wiring.store.reset().await.map_err(|error| {
        tracing::error!(%error, "resetting the modules' storage failed");
        ApiError::refused(Reason::StorageUnavailable)
    })?;
    if let Some(after_reset) = &engine.wiring.after_reset {
        after_reset().await.map_err(|error| {
            tracing::error!(%error, "the application's hook after a reset failed");
            ApiError::refused(Reason::Internal)
        })?;
    }
    *engine.runs() = None;
    let actor = parts
        .extensions
        .get::<Actor>()
        .map(|actor| actor.id.as_str());
    tracing::warn!(actor, "the modules' storage was reset");
    Ok(StatusCode::NO_CONTENT)
}
