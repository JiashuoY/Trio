//! The endpoint registry, with the `endpoints` feature: an application lists every
//! endpoint it serves once, and Trio looks requests up in that list, renders it as an
//! OpenAPI document, and, with the `testing` feature, checks it against the routes the
//! application serves.
//!
//! The list is a `&'static [Endpoint<A>]`. `A` is the application's own description of
//! who may call an endpoint; Trio never reads it. `tags` are labels the application
//! chooses and reads back, such as in the options of [`openapi::OpenApi`].
//!
//! ```
//! use trio_core::endpoints::{Body, Endpoint, Method, lookup, resolve};
//!
//! #[derive(Clone, Copy, Debug, PartialEq)]
//! enum Callers {
//!     Anyone,
//!     Members,
//! }
//!
//! static ENDPOINTS: &[Endpoint<Callers>] = &[
//!     Endpoint::new(Method::Get, "/notes/{id}", &[], "notes.read", Callers::Members, Body::None),
//!     Endpoint::new(Method::Get, "/notes/today", &[], "notes.today", Callers::Anyone, Body::None),
//! ];
//!
//! let today = resolve(ENDPOINTS, Method::Get, "/notes/today").unwrap();
//! assert_eq!(today.access, Callers::Anyone);
//! let one = lookup(ENDPOINTS, Method::Get, "/notes/{id}").unwrap();
//! assert_eq!(one.summary, "notes.read");
//! ```

use std::{collections::BTreeSet, fmt};

use axum::http;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::Value;

pub mod openapi;
#[cfg(feature = "testing")]
pub mod testing;

/// An HTTP method an endpoint answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`, which also answers `HEAD`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// Every method, in order.
    pub const ALL: [Method; 5] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
    ];

    /// The method of a request: `HEAD` reads as `GET`, and any other method that is not
    /// one of these as none.
    #[must_use]
    pub fn of(method: &http::Method) -> Option<Method> {
        match *method {
            http::Method::GET | http::Method::HEAD => Some(Method::Get),
            http::Method::POST => Some(Method::Post),
            http::Method::PUT => Some(Method::Put),
            http::Method::PATCH => Some(Method::Patch),
            http::Method::DELETE => Some(Method::Delete),
            _ => None,
        }
    }

    /// The method's name, such as `"GET"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }

    /// The method as an [`http::Method`].
    #[must_use]
    pub fn http(self) -> http::Method {
        match self {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
            Method::Put => http::Method::PUT,
            Method::Patch => http::Method::PATCH,
            Method::Delete => http::Method::DELETE,
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a request to an endpoint carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// Nothing.
    None,
    /// A JSON document.
    Json,
    /// A file's bytes, typed by `Content-Type`.
    Bytes,
}

/// The Rust type of a JSON request or response, which gives its schema.
#[derive(Clone, Copy)]
pub struct Shape {
    schema: fn(&mut SchemaGenerator) -> Schema,
    type_name: fn() -> &'static str,
}

/// The shape of `T`.
#[must_use]
pub const fn shape<T: JsonSchema>() -> Shape {
    Shape {
        schema: SchemaGenerator::subschema_for::<T>,
        type_name: std::any::type_name::<T>,
    }
}

impl Shape {
    /// The type's schema, a reference into `generator`'s definitions when the type has
    /// a name of its own.
    pub fn schema(&self, generator: &mut SchemaGenerator) -> Value {
        (self.schema)(generator).to_value()
    }

    /// The type's full Rust name, as [`std::any::type_name`] gives it, such as for a test
    /// that compares it with a handler's signature.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        (self.type_name)()
    }
}

impl fmt::Debug for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Shape").field(&self.type_name()).finish()
    }
}

/// One endpoint an application serves.
#[derive(Clone, Copy, Debug)]
pub struct Endpoint<A: Copy + 'static> {
    /// The method it answers.
    pub method: Method,
    /// The full path, with each parameter in braces, such as `/notes/{id}`.
    pub path: &'static str,
    /// Labels the application chooses; Trio does not read them.
    pub tags: &'static [&'static str],
    /// The message key of what the endpoint does.
    pub summary: &'static str,
    /// Who may call it, in the application's own terms.
    pub access: A,
    /// What a request carries.
    pub body: Body,
    /// The shape of a JSON request, when it has one.
    pub request: Option<Shape>,
    /// The shape of a successful answer, when it is JSON.
    pub response: Option<Shape>,
}

impl<A: Copy + 'static> Endpoint<A> {
    /// An endpoint without request or response shapes.
    #[must_use]
    pub const fn new(
        method: Method,
        path: &'static str,
        tags: &'static [&'static str],
        summary: &'static str,
        access: A,
        body: Body,
    ) -> Self {
        Endpoint {
            method,
            path,
            tags,
            summary,
            access,
            body,
            request: None,
            response: None,
        }
    }

    /// The endpoint with the shape of its JSON request.
    #[must_use]
    pub const fn request(mut self, shape: Shape) -> Self {
        self.request = Some(shape);
        self
    }

    /// The endpoint with the shape of its successful answer.
    #[must_use]
    pub const fn response(mut self, shape: Shape) -> Self {
        self.response = Some(shape);
        self
    }

    /// The names of the path's parameters, in order.
    pub fn parameters(&self) -> impl Iterator<Item = &'static str> {
        self.path.split('/').filter_map(parameter)
    }

    /// The path with every parameter replaced by `filler`, such as `/notes/x` for
    /// `/notes/{id}`.
    #[must_use]
    pub fn path_filled_with(&self, filler: &str) -> String {
        self.path
            .split('/')
            .map(|segment| {
                if parameter(segment).is_some() {
                    filler
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// The name of a `{name}` segment.
fn parameter(segment: &str) -> Option<&str> {
    segment.strip_prefix('{')?.strip_suffix('}')
}

/// The endpoint whose method and path template are exactly `method` and
/// `matched_path`, such as the template axum's `MatchedPath` holds.
#[must_use]
pub fn lookup<A: Copy + 'static>(
    endpoints: &'static [Endpoint<A>],
    method: Method,
    matched_path: &str,
) -> Option<&'static Endpoint<A>> {
    endpoints
        .iter()
        .find(|endpoint| endpoint.method == method && endpoint.path == matched_path)
}

/// The endpoint a request for `path` reaches, for a path that has not been routed.
///
/// Each `{parameter}` matches one segment that is not empty, and every other segment
/// matches itself. When several endpoints match, the one with the most literal segments
/// wins, so `/notes/today` is preferred to `/notes/{id}`; among those with as many, the
/// one later in the list wins.
#[must_use]
pub fn resolve<A: Copy + 'static>(
    endpoints: &'static [Endpoint<A>],
    method: Method,
    path: &str,
) -> Option<&'static Endpoint<A>> {
    let mut best: Option<(usize, &'static Endpoint<A>)> = None;
    for endpoint in endpoints
        .iter()
        .filter(|endpoint| endpoint.method == method)
    {
        if let Some(literals) = literal_match(endpoint.path, path)
            && best.is_none_or(|(most, _)| literals >= most)
        {
            best = Some((literals, endpoint));
        }
    }
    best.map(|(_, endpoint)| endpoint)
}

/// The number of literal segments of `template` when `path` matches it.
fn literal_match(template: &str, path: &str) -> Option<usize> {
    let mut templates = template.split('/');
    let mut segments = path.split('/');
    let mut literals = 0;
    loop {
        match (templates.next(), segments.next()) {
            (None, None) => return Some(literals),
            (Some(expected), Some(segment)) => match parameter(expected) {
                Some(_) if segment.is_empty() => return None,
                Some(_) => {}
                None if expected == segment => literals += 1,
                None => return None,
            },
            _ => return None,
        }
    }
}

/// What is wrong with a list of endpoints, one line each: a path that does not start
/// with `/`, a malformed parameter, a parameter named twice in one path, a method and
/// path listed twice, an empty summary, a JSON body on `GET`, and a request shape on an
/// endpoint whose body is not JSON.
#[must_use]
pub fn problems<A: Copy + 'static>(endpoints: &[Endpoint<A>]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for endpoint in endpoints {
        let name = format!("{} {}", endpoint.method, endpoint.path);
        if !endpoint.path.starts_with('/') {
            problems.push(format!("{name}: the path does not start with '/'"));
        }
        let mut names = BTreeSet::new();
        for segment in endpoint.path.split('/') {
            match parameter(segment) {
                Some(parameter) if !valid_parameter(parameter) => {
                    problems.push(format!("{name}: malformed parameter {segment:?}"));
                }
                Some(parameter) if !names.insert(parameter) => {
                    problems.push(format!("{name}: parameter {parameter:?} appears twice"));
                }
                Some(_) => {}
                None if segment.contains(['{', '}']) => {
                    problems.push(format!("{name}: malformed parameter {segment:?}"));
                }
                None => {}
            }
        }
        if !seen.insert((endpoint.method, endpoint.path)) {
            problems.push(format!("{name}: listed twice"));
        }
        if endpoint.summary.is_empty() {
            problems.push(format!("{name}: empty summary"));
        }
        if endpoint.method == Method::Get && endpoint.body == Body::Json {
            problems.push(format!("{name}: a JSON body on GET"));
        }
        if endpoint.request.is_some() && endpoint.body != Body::Json {
            problems.push(format!("{name}: a request shape without a JSON body"));
        }
    }
    problems
}

/// A parameter name: ASCII letters, digits and `_`, not empty.
fn valid_parameter(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(test)]
mod tests;
