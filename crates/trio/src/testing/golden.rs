//! Golden tests of a whole service: the application sends requests to its service as
//! test actors, renders what it answers as text, and compares the text with a file it
//! commits.
//!
//! The application keeps its actors, its scripts, and its files; Trio supplies the
//! parts every such test needs:
//!
//! - [`TestActor`] and [`acting`]: who a request comes from, as the request extensions
//!   the application's own layers read, and, only when the actor sets one, a client
//!   address. Golden requests otherwise carry no client address.
//! - [`send`] and [`send_json`]: a request as an actor, read whole into a
//!   [`Reply`], and [`outcome`], its status and error key.
//! - [`Script`]: a text record of headings, lines, and requests with their outcomes.
//! - [`matrix`]: every endpoint of an [endpoint registry](trio_core::endpoints) sent as
//!   every actor, with [`probe`] building each request.
//! - [`Normaliser`]: placeholders for the values that change from run to run.
//! - [`Goldens`]: compares a rendered text with its committed file, or rewrites the
//!   file while the variable the application names is set.
//!
//! ```no_run
//! use axum::{Router, http::Method, routing::get};
//! use trio::testing::golden::{Goldens, Script, TestActor};
//!
//! #[derive(Clone)]
//! struct Visitor(&'static str);
//!
//! # async fn example() {
//! let app = Router::new().route("/api/v1/greetings", get(|| async { "hello" }));
//! let guest = TestActor::new("guest").with(Visitor("guest"));
//! let mut script = Script::default();
//! script.heading("greetings");
//! script.step(&app, &guest, Method::GET, "/api/v1/greetings", None).await;
//! Goldens::new("tests/golden", "GREETINGS_UPDATE_GOLDEN").check("greetings.txt", script.text());
//! # }
//! ```

use std::{
    fmt::{self, Display, Write as _},
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
    http::{Extensions, HeaderName, Method, header},
    middleware::{self, Next},
};
use serde_json::Value;
use trio_core::{
    endpoints::{self, Endpoint},
    testing::{Call, Reply},
};

/// The number of lines of each excerpt a failed comparison shows.
const EXCERPT_LINES: usize = 8;

/// The number of lines an excerpt shows before the first difference.
const EXCERPT_BEFORE: usize = 3;

/// The line an excerpt shows after a last line that has no line break.
const NO_FINAL_LINE_BREAK: &str = "\\ no line break at the end\n";

/// The committed files of an application's golden tests, in one directory, and whether
/// a test rewrites them rather than comparing with them.
#[derive(Clone, Debug)]
pub struct Goldens {
    directory: PathBuf,
    update: bool,
    update_variable: &'static str,
}

impl Goldens {
    /// The files in `directory`, rewritten while the process environment holds
    /// `update_variable`, with any value, and compared otherwise. The application names
    /// the variable; this is the only place Trio's test support reads the environment.
    pub fn new(directory: impl Into<PathBuf>, update_variable: &'static str) -> Goldens {
        Goldens {
            directory: directory.into(),
            update: std::env::var_os(update_variable).is_some(),
            update_variable,
        }
    }

    /// The same files, rewritten when `update` is true and compared otherwise, whatever
    /// the environment holds.
    #[must_use]
    pub fn updating(mut self, update: bool) -> Goldens {
        self.update = update;
        self
    }

    /// Writes `rendered` to the file `name` when updating; otherwise compares it with
    /// the file.
    ///
    /// # Panics
    ///
    /// When the file cannot be written or read, or holds another text: the message
    /// names the first line that differs and shows the committed and rendered lines
    /// around it.
    pub fn check(&self, name: &str, rendered: &str) {
        let path = self.directory.join(name);
        if self.update {
            fs::create_dir_all(&self.directory).unwrap_or_else(|error| {
                panic!("cannot create {}: {error}", self.directory.display())
            });
            fs::write(&path, rendered)
                .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
            return;
        }
        let committed = fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "cannot read {}: {error}; to write it, run the test with {}=1 and review it",
                path.display(),
                self.update_variable
            )
        });
        if committed == rendered {
            return;
        }
        let line = first_difference(&committed, rendered);
        panic!(
            "the service's behaviour differs from {name} in {directory} at line {line}; if \
             the change is intended, run the test with {variable}=1 and review the diff\n\
             --- committed\n{committed}--- rendered\n{rendered}",
            directory = self.directory.display(),
            variable = self.update_variable,
            committed = excerpt(&committed, line),
            rendered = excerpt(rendered, line),
        );
    }
}

/// The number, from 1, of the first line where two different texts differ; a text that
/// only lacks the other's last line break differs on the line after its last.
fn first_difference(committed: &str, rendered: &str) -> usize {
    let mut committed_lines = committed.split('\n');
    let mut rendered_lines = rendered.split('\n');
    let mut number = 1;
    loop {
        match (committed_lines.next(), rendered_lines.next()) {
            (Some(a), Some(b)) if a == b => number += 1,
            _ => return number,
        }
    }
}

/// The lines of `text` around line `line`: up to [`EXCERPT_LINES`] lines from
/// [`EXCERPT_BEFORE`] before it, each ending with a line break. A last line that has no
/// line break in `text` is followed by [`NO_FINAL_LINE_BREAK`], so two texts that
/// differ only there look different.
fn excerpt(text: &str, line: usize) -> String {
    text.split_inclusive('\n')
        .skip(line.saturating_sub(1 + EXCERPT_BEFORE))
        .take(EXCERPT_LINES)
        .fold(String::new(), |mut lines, part| {
            lines.push_str(part);
            if !part.ends_with('\n') {
                lines.push('\n');
                lines.push_str(NO_FINAL_LINE_BREAK);
            }
            lines
        })
}

/// Inserts one value into a request's extensions.
type Insert = Arc<dyn Fn(&mut Extensions) + Send + Sync>;

/// Someone a golden test sends requests as: a name for the rendered text, the values
/// inserted into each request's extensions, which the application's own layers and
/// handlers read, and, only when set, the client address of the connection.
///
/// An actor with no values is anonymous.
#[derive(Clone)]
pub struct TestActor {
    name: &'static str,
    inserts: Vec<Insert>,
    client: Option<SocketAddr>,
}

impl TestActor {
    /// An anonymous actor named `name`, with no client address.
    #[must_use]
    pub fn new(name: &'static str) -> TestActor {
        TestActor {
            name,
            inserts: Vec::new(),
            client: None,
        }
    }

    /// The actor with `value` inserted into the extensions of each of its requests.
    #[must_use]
    pub fn with<T: Clone + Send + Sync + 'static>(mut self, value: T) -> TestActor {
        self.inserts
            .push(Arc::new(move |extensions: &mut Extensions| {
                extensions.insert(value.clone());
            }));
        self
    }

    /// The actor with its requests coming from `address`, inserted as the request's
    /// `ConnectInfo`.
    #[must_use]
    pub fn from_address(mut self, address: SocketAddr) -> TestActor {
        self.client = Some(address);
        self
    }

    /// The actor's name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }
}

impl fmt::Debug for TestActor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TestActor")
            .field("name", &self.name)
            .field("values", &self.inserts.len())
            .field("client", &self.client)
            .finish()
    }
}

/// `app` with every request acting as `actor`: a layer around each of its routes and its
/// fallback, outside the layers the application added to `app`, inserts the actor's
/// values and, when the actor has one, its client address.
pub fn acting(app: &Router, actor: &TestActor) -> Router {
    let inserts = actor.inserts.clone();
    let client = actor.client;
    app.clone().layer(middleware::from_fn(
        move |mut request: Request, next: Next| {
            for insert in &inserts {
                insert(request.extensions_mut());
            }
            if let Some(client) = client {
                request.extensions_mut().insert(ConnectInfo(client));
            }
            next.run(request)
        },
    ))
}

/// A reply's status code, followed by its error key when the body is Trio's error
/// envelope, such as `200` or `403 trio.administrators_only`.
#[must_use]
pub fn outcome(reply: &Reply) -> String {
    let status = reply.status.as_u16();
    match reply.body["error"]["key"].as_str() {
        Some(key) => format!("{status} {key}"),
        None => status.to_string(),
    }
}

/// Sends a request as `actor` and reads the whole reply. The request carries `headers`
/// and `body` as they are, and no client address unless the actor has one.
pub async fn send(
    app: &Router,
    actor: &TestActor,
    method: Method,
    path: &str,
    headers: &[(HeaderName, &str)],
    body: Body,
) -> Reply {
    let mut call = Call::new(method, path).without_client_address();
    for (name, value) in headers {
        call = call.header(name.as_str(), value);
    }
    call.body(body).send(&acting(app, actor)).await
}

/// Sends a request as `actor` with a JSON body, when there is one, and
/// `Content-Type: application/json` only then.
pub async fn send_json(
    app: &Router,
    actor: &TestActor,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Reply {
    let mut call = Call::new(method, path).without_client_address();
    if let Some(body) = body {
        call = call.json(body);
    }
    call.send(&acting(app, actor)).await
}

/// The text record of a golden test: headings, lines, and requests with their outcomes.
#[derive(Clone, Debug, Default)]
pub struct Script(String);

impl Script {
    /// Adds the heading `## text`, after a blank line unless it is the first line.
    pub fn heading(&mut self, text: &str) {
        if !self.0.is_empty() {
            self.0.push('\n');
        }
        let _ = writeln!(self.0, "## {text}");
    }

    /// Adds a line.
    pub fn line(&mut self, line: impl Display) {
        let _ = writeln!(self.0, "{line}");
    }

    /// Sends a request as `actor`, as [`send_json`] does, records the line
    /// `{METHOD} {path} as {actor} -> {outcome}`, and returns the reply.
    pub async fn step(
        &mut self,
        app: &Router,
        actor: &TestActor,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
        let line = format!("{method} {path} as {}", actor.name);
        let reply = send_json(app, actor, method, path, body).await;
        self.line(format_args!("{line} -> {}", outcome(&reply)));
        reply
    }

    /// The record so far.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A request for `endpoint` that its handler is not meant to accept: every parameter
/// replaced by `filler`; for a JSON body, `Content-Type: application/json` with the
/// malformed body `{not json`; for bytes, `Content-Type: text/plain` with an empty
/// body; otherwise no header and an empty body.
pub fn probe<A: Copy>(
    endpoint: &Endpoint<A>,
    filler: &str,
) -> (Method, String, Vec<(HeaderName, &'static str)>, Body) {
    let (headers, body) = match endpoint.body {
        endpoints::Body::Json => (
            vec![(header::CONTENT_TYPE, "application/json")],
            Body::from("{not json"),
        ),
        endpoints::Body::Bytes => (vec![(header::CONTENT_TYPE, "text/plain")], Body::empty()),
        endpoints::Body::None => (Vec::new(), Body::empty()),
    };
    (
        endpoint.method.http(),
        endpoint.path_filled_with(filler),
        headers,
        body,
    )
}

/// What [`matrix`] sends and how it renders the answers.
#[derive(Clone, Copy, Debug)]
pub struct Matrix<'a, A: Copy + 'static> {
    /// The endpoints, in the order the text lists them.
    pub endpoints: &'a [Endpoint<A>],
    /// The actors each endpoint is sent as, in order.
    pub actors: &'a [TestActor],
    /// The text before the first endpoint.
    pub preamble: &'a str,
    /// The paths of endpoints sent after all the others, such as those whose requests
    /// change what the others answer; the text still lists them in registry order.
    pub run_last: &'a [&'a str],
    /// What each path parameter is replaced by, as [`probe`] does.
    pub filler: &'a str,
    /// The width each actor's name is padded to.
    pub name_width: usize,
}

/// Sends a [`probe`] of every endpoint as every actor and renders the outcomes: the
/// preamble, then for each endpoint in registry order a blank line, `{METHOD} {path}`,
/// and a line `  {actor}{outcome}` per actor, the name padded to `name_width`.
/// Endpoints whose path is in `run_last` are sent after all the others.
pub async fn matrix<A: Copy + 'static>(app: &Router, matrix: &Matrix<'_, A>) -> String {
    let last = |endpoint: &Endpoint<A>| matrix.run_last.contains(&endpoint.path);
    let mut outcomes = vec![Vec::new(); matrix.endpoints.len()];
    for run_last in [false, true] {
        for (index, endpoint) in matrix.endpoints.iter().enumerate() {
            if last(endpoint) != run_last {
                continue;
            }
            for actor in matrix.actors {
                let (method, path, headers, body) = probe(endpoint, matrix.filler);
                let reply = send(app, actor, method, &path, &headers, body).await;
                outcomes[index].push(outcome(&reply));
            }
        }
    }
    let mut text = matrix.preamble.to_owned();
    for (endpoint, outcomes) in matrix.endpoints.iter().zip(outcomes) {
        let _ = write!(text, "\n{} {}\n", endpoint.method, endpoint.path);
        for (actor, outcome) in matrix.actors.iter().zip(outcomes) {
            let _ = writeln!(
                text,
                "  {:<width$}{outcome}",
                actor.name,
                width = matrix.name_width
            );
        }
    }
    text
}

/// Replaces the values of a JSON document that change from run to run with
/// placeholders.
///
/// Inside an object, a value under a key with a rule is replaced whole, whatever it
/// holds, before anything else is looked at. A string is then a time when it starts
/// with a date and a time to the minute, `YYYY-MM-DDTHH:MM` or `YYYY-MM-DD HH:MM`, and
/// otherwise today when it equals today's date as given. Arrays and objects are
/// otherwise descended into, and every other value is kept.
#[derive(Clone, Debug, Default)]
pub struct Normaliser {
    times: Option<String>,
    today: Option<(String, String)>,
    keys: Vec<(String, String)>,
}

impl Normaliser {
    /// A normaliser that keeps every value.
    #[must_use]
    pub fn new() -> Normaliser {
        Normaliser::default()
    }

    /// Replaces every time with `placeholder`.
    #[must_use]
    pub fn times(mut self, placeholder: impl Into<String>) -> Normaliser {
        self.times = Some(placeholder.into());
        self
    }

    /// Replaces every string equal to `today` with `placeholder`.
    #[must_use]
    pub fn today(mut self, today: impl Into<String>, placeholder: impl Into<String>) -> Normaliser {
        self.today = Some((today.into(), placeholder.into()));
        self
    }

    /// Replaces the whole value under every object key `key` with `placeholder`.
    #[must_use]
    pub fn key(mut self, key: impl Into<String>, placeholder: impl Into<String>) -> Normaliser {
        self.keys.push((key.into(), placeholder.into()));
        self
    }

    /// `value` with the rules applied.
    #[must_use]
    pub fn normalise(&self, value: &Value) -> Value {
        match value {
            Value::Object(object) => Value::Object(
                object
                    .iter()
                    .map(|(key, value)| {
                        let value = match self.keys.iter().find(|(name, _)| name == key) {
                            Some((_, placeholder)) => Value::String(placeholder.clone()),
                            None => self.normalise(value),
                        };
                        (key.clone(), value)
                    })
                    .collect(),
            ),
            Value::Array(values) => {
                Value::Array(values.iter().map(|value| self.normalise(value)).collect())
            }
            Value::String(text) => {
                if let Some(placeholder) = self.times.as_ref().filter(|_| is_time(text)) {
                    Value::String(placeholder.clone())
                } else if let Some((_, placeholder)) =
                    self.today.as_ref().filter(|(today, _)| today == text)
                {
                    Value::String(placeholder.clone())
                } else {
                    value.clone()
                }
            }
            other => other.clone(),
        }
    }
}

/// Whether `text` starts with a date and a time to the minute: `YYYY-MM-DDTHH:MM` or
/// `YYYY-MM-DD HH:MM`, each letter a digit.
#[must_use]
pub fn is_time(text: &str) -> bool {
    const PATTERN: &[u8] = b"dddd-dd-dd?dd:dd";
    let bytes = text.as_bytes();
    bytes.len() >= PATTERN.len()
        && PATTERN
            .iter()
            .zip(bytes)
            .all(|(pattern, byte)| match pattern {
                b'd' => byte.is_ascii_digit(),
                b'?' => *byte == b'T' || *byte == b' ',
                other => other == byte,
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_difference_is_counted_from_one() {
        assert_eq!(first_difference("a\nb\n", "a\nc\n"), 2);
        assert_eq!(first_difference("a\n", "b\n"), 1);
        assert_eq!(first_difference("a\nb\n", "a\nb"), 3);
        assert_eq!(first_difference("a\nb\n", "a\nb\nc\n"), 3);
    }

    #[test]
    fn an_excerpt_starts_three_lines_before() {
        let text: String = (1..=20).map(|n| format!("{n}\n")).collect();
        assert_eq!(excerpt(&text, 10), "7\n8\n9\n10\n11\n12\n13\n14\n");
        assert_eq!(excerpt(&text, 2), "1\n2\n3\n4\n5\n6\n7\n8\n");
    }

    #[test]
    fn an_excerpt_marks_a_last_line_without_a_line_break() {
        let line = first_difference("a\nb\n", "a\nb");
        assert_eq!(excerpt("a\nb\n", line), "a\nb\n");
        assert_eq!(
            excerpt("a\nb", line),
            format!("a\nb\n{NO_FINAL_LINE_BREAK}")
        );
    }

    #[test]
    fn times_start_with_a_date_and_a_minute() {
        assert!(is_time("2031-04-05T06:07:08Z"));
        assert!(is_time("2031-04-05 06:07"));
        assert!(!is_time("2031-04-05"));
        assert!(!is_time("2031-04-05x06:07"));
        assert!(!is_time("20a1-04-05T06:07"));
    }
}
