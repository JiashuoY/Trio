//! Checks, with the `testing` feature, that an endpoint list and the routes an
//! application serves agree: one reads the routes from the source, the other sends a
//! request for every endpoint to the router.

use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Router,
    body::Body,
    extract::{MatchedPath, Request},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use tower::ServiceExt;

use super::{Endpoint, Method};

/// Every `.route("path", ...)` call in the `.rs` files under `root`, with the method
/// routers `get`, `post`, `put`, `patch` and `delete` the call holds.
///
/// This reads the text, not the syntax tree. Comments, character literals and the
/// contents of raw strings are skipped. A method router counts only at the top level of
/// the call's arguments, so `get(a).post(b)` and `routing::get(a)` count, and a `.get(`
/// call inside a handler closure does not. The path must be a plain string literal; a
/// route built in a macro, or a `.route(` inside a string literal, is read as written.
///
/// Files in a directory named `tests`, and files whose names end in `tests.rs`, are
/// skipped. `prefix` is given each file's path relative to `root`, with `/` between its
/// parts, and answers the prefix the file's routes are nested under, or `""` for a file
/// that writes full paths. A route `/` under a prefix is the prefix itself.
///
/// # Panics
///
/// When a directory or a file under `root` cannot be read, or a `.route(` call's path is
/// not a plain string literal, such as a raw string or a constant.
pub fn routes_in_source(
    root: &Path,
    prefix: impl Fn(&str) -> &'static str,
) -> BTreeSet<(Method, String)> {
    let mut files = Vec::new();
    collect_sources(root, root, &mut files);
    let mut routes = BTreeSet::new();
    for (relative, path) in files {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        let prefix = prefix(&relative);
        for (path, methods) in route_calls(&source, &relative) {
            let full = if prefix.is_empty() {
                path
            } else if path == "/" {
                prefix.to_owned()
            } else {
                format!("{prefix}{path}")
            };
            for method in methods {
                routes.insert((method, full.clone()));
            }
        }
    }
    routes
}

/// The `.rs` files under `directory`, with their paths relative to `root`.
fn collect_sources(root: &Path, directory: &Path, files: &mut Vec<(String, std::path::PathBuf)>) {
    let entries = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()));
    let mut entries: Vec<_> = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()))
                .path()
        })
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if name != "tests" {
                collect_sources(root, &path, files);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            files.push((relative, path));
        }
    }
}

/// The path and the methods of every `.route(` call in `source`, with its comments
/// skipped.
fn route_calls(source: &str, file: &str) -> Vec<(String, Vec<Method>)> {
    let code = code_only(source);
    let mut calls = Vec::new();
    let mut rest = code.as_str();
    while let Some(start) = rest.find(".route") {
        let after = &rest[start + ".route".len()..];
        let arguments = after.trim_start();
        let Some(arguments) = arguments.strip_prefix('(') else {
            rest = after;
            continue;
        };
        let (call, remainder) = split_call(arguments);
        let path = string_literal(call).unwrap_or_else(|| {
            panic!("{file}: a .route( call whose path is not a plain string literal")
        });
        calls.push((path, methods_in(call)));
        rest = remainder;
    }
    calls
}

/// `source` with its comments, the contents of its raw strings and its character
/// literals replaced by spaces, so that what they hold is not read as code. Plain string
/// literals stay as they are.
fn code_only(source: &str) -> String {
    let characters: Vec<char> = source.chars().collect();
    let mut code = String::with_capacity(source.len());
    let mut index = 0;
    let blank = |code: &mut String, count: usize| code.extend(std::iter::repeat_n(' ', count));
    while index < characters.len() {
        let character = characters[index];
        let next = characters.get(index + 1).copied();
        let follows_identifier = index
            .checked_sub(1)
            .is_some_and(|before| is_identifier_char(characters[before]));
        if character == '/' && next == Some('/') {
            let end = characters[index..]
                .iter()
                .position(|&character| character == '\n')
                .map_or(characters.len(), |offset| index + offset);
            blank(&mut code, end - index);
            index = end;
        } else if character == '/' && next == Some('*') {
            let mut depth = 0usize;
            let mut end = index;
            while end < characters.len() {
                match (characters[end], characters.get(end + 1).copied()) {
                    ('/', Some('*')) => {
                        depth += 1;
                        end += 2;
                    }
                    ('*', Some('/')) => {
                        depth -= 1;
                        end += 2;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => end += 1,
                }
            }
            let end = end.min(characters.len());
            blank(&mut code, end - index);
            index = end;
        } else if character == '"' {
            let mut end = index + 1;
            while end < characters.len() && characters[end] != '"' {
                end += if characters[end] == '\\' { 2 } else { 1 };
            }
            let end = (end + 1).min(characters.len());
            code.extend(&characters[index..end]);
            index = end;
        } else if character == 'r'
            && !follows_identifier
            && matches!(next, Some('"' | '#'))
            && let Some(hashes) = characters[index + 1..]
                .iter()
                .position(|&character| character != '#')
                .filter(|&hashes| characters.get(index + 1 + hashes) == Some(&'"'))
        {
            let open = index + 2 + hashes;
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            let end = (open..characters.len())
                .find(|&at| characters[at..].starts_with(&close))
                .unwrap_or(characters.len());
            code.extend(&characters[index..open]);
            blank(&mut code, end - open);
            let after = (end + close.len()).min(characters.len());
            code.extend(&characters[end..after]);
            index = after;
        } else if character == '\'' {
            // A character literal, such as '(' or '\'', and not a lifetime such as 'a.
            let end = if next == Some('\\') {
                characters[index + 2..]
                    .iter()
                    .skip(1)
                    .position(|&character| character == '\'')
                    .map(|offset| index + 4 + offset)
            } else if characters.get(index + 2) == Some(&'\'') {
                Some(index + 3)
            } else {
                None
            };
            match end {
                Some(end) => {
                    let end = end.min(characters.len());
                    blank(&mut code, end - index);
                    index = end;
                }
                None => {
                    code.push(character);
                    index += 1;
                }
            }
        } else {
            code.push(character);
            index += 1;
        }
    }
    code
}

/// The text of a call's arguments up to its closing parenthesis, and the text after it.
fn split_call(arguments: &str) -> (&str, &str) {
    let mut depth = 0usize;
    for (index, character, in_string) in outside_strings(arguments) {
        if in_string {
            continue;
        }
        match character {
            '(' => depth += 1,
            ')' if depth == 0 => return (&arguments[..index], &arguments[index + 1..]),
            ')' => depth -= 1,
            _ => {}
        }
    }
    (arguments, "")
}

/// Every character of `text` with its byte index, and whether it is part of a string
/// literal, quotes included.
fn outside_strings(text: &str) -> impl Iterator<Item = (usize, char, bool)> + '_ {
    let mut in_string = false;
    let mut escaped = false;
    text.char_indices().map(move |(index, character)| {
        if in_string {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            (index, character, true)
        } else {
            in_string = character == '"';
            (index, character, in_string)
        }
    })
}

/// The first argument, when it is a plain string literal.
fn string_literal(call: &str) -> Option<String> {
    let literal = call.trim_start().strip_prefix('"')?;
    let end = literal.find('"')?;
    Some(literal[..end].to_owned())
}

/// The method routers named at the top level of a call, such as `get(a).post(b)` or
/// `routing::get(a)`; a name inside another call's arguments, such as the `get` of
/// `post(|| async { map.get(&key) })`, is not one.
fn methods_in(call: &str) -> Vec<Method> {
    let mut methods = Vec::new();
    let mut depth = 0usize;
    let mut previous = ' ';
    let mut word_start = None;
    for (index, character, in_string) in outside_strings(call).chain([(call.len(), ' ', false)]) {
        if in_string {
            previous = '"';
            word_start = None;
            continue;
        }
        if is_identifier_char(character) {
            if !is_identifier_char(previous) {
                word_start = Some(index);
            }
        } else if let Some(start) = word_start.take()
            && depth == 0
            && call[index..].trim_start().starts_with('(')
            && let Some(method) = Method::ALL
                .into_iter()
                .find(|method| method.as_str().to_ascii_lowercase() == call[start..index])
            && !methods.contains(&method)
        {
            methods.push(method);
        }
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        previous = character;
    }
    methods
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Checks that `served` holds exactly the methods and paths of `endpoints`.
///
/// # Panics
///
/// With `routes missing from the endpoint registry: [...]` for a route no endpoint
/// lists, `registry entries no route serves: [...]` for an endpoint no route serves, and
/// `an endpoint is listed twice` when two endpoints share a method and path.
pub fn assert_routes_match<A: Copy + 'static>(
    endpoints: &[Endpoint<A>],
    served: &BTreeSet<(Method, String)>,
) {
    let listed: BTreeSet<(Method, String)> = endpoints
        .iter()
        .map(|endpoint| (endpoint.method, endpoint.path.to_owned()))
        .collect();
    assert_eq!(listed.len(), endpoints.len(), "an endpoint is listed twice");
    let missing: Vec<String> = served.difference(&listed).map(route).collect();
    assert!(
        missing.is_empty(),
        "routes missing from the endpoint registry: {missing:?}"
    );
    let unserved: Vec<String> = listed.difference(served).map(route).collect();
    assert!(
        unserved.is_empty(),
        "registry entries no route serves: {unserved:?}"
    );
}

fn route((method, path): &(Method, String)) -> String {
    format!("{method} {path}")
}

/// Checks that `router` routes a request for every endpoint to that endpoint's own path
/// template.
///
/// Each endpoint is sent with its parameters replaced by `filler`. A layer added to every
/// route records the template the request matched and answers 204 without calling the
/// handler, so no handler runs and no state is needed. A request whose method the matched
/// route does not serve counts as matching no route. A matched template matches the
/// endpoint's path as written or, when it is longer than `/`, without one trailing `/`.
///
/// # Panics
///
/// Listing every endpoint whose request matched no route, or matched another template.
/// Like [`Router::route_layer`], when `router` has no routes.
pub async fn assert_routes_served<A: Copy + 'static>(
    router: Router,
    endpoints: &[Endpoint<A>],
    filler: &str,
) {
    let matched: Arc<Mutex<Option<String>>> = Arc::default();
    let recorder = matched.clone();
    let router = router.route_layer(middleware::from_fn(
        move |path: MatchedPath, _request: Request, _next: Next| {
            let recorder = recorder.clone();
            async move {
                *recorder.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(path.as_str().to_owned());
                StatusCode::NO_CONTENT.into_response()
            }
        },
    ));
    let mut wrong = Vec::new();
    for endpoint in endpoints {
        let path: String = endpoint
            .path
            .split('/')
            .map(|segment| {
                if super::parameter(segment).is_some() {
                    filler
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        matched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let request = Request::builder()
            .method(endpoint.method.http())
            .uri(&path)
            .body(Body::empty())
            .expect("a request for every endpoint");
        let response: Response = router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|error| match error {});
        let template = matched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            // A method the route does not serve reaches the route's fallback, which the
            // layer wraps as well: the route then names the methods it serves in `Allow`.
            .filter(|_| {
                response.status() == StatusCode::NO_CONTENT
                    && !response.headers().contains_key(header::ALLOW)
            });
        let name = format!("{} {}", endpoint.method, endpoint.path);
        match template {
            None => wrong.push(format!("{name}: no route answers {path}")),
            Some(template) => {
                let trimmed = template
                    .strip_suffix('/')
                    .filter(|trimmed| !trimmed.is_empty());
                if template != endpoint.path && trimmed != Some(endpoint.path) {
                    wrong.push(format!("{name}: {path} matched {template}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "endpoints the router does not serve as listed: {wrong:#?}"
    );
}
