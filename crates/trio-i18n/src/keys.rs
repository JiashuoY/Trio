//! Message keys, owner namespaces, and `{name}` placeholders.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// The namespace Trio keeps for its own messages. No profile or module key may start
/// with `trio.`, and no module's namespace may be `trio`.
pub const RESERVED_NAMESPACE: &str = "trio";

/// Whether `key` is a message key: dot-separated segments of lowercase ASCII letters,
/// digits, and `_`, at least two of them, the first starting with a letter, as in
/// `greetings.hello`. The first segment is the key's namespace.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    let mut segments = key.split('.');
    let first = segments.next().unwrap_or_default();
    if !first.starts_with(|c: char| c.is_ascii_lowercase()) || !segment(first) {
        return false;
    }
    let mut more = false;
    for rest in segments {
        if !segment(rest) {
            return false;
        }
        more = true;
    }
    more
}

fn segment(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The namespace of a module's keys: its ID with each `-` replaced by `_`, so the
/// module `weather-notes` owns keys starting with `weather_notes.`.
#[must_use]
pub fn namespace(module_id: &str) -> String {
    module_id.replace('-', "_")
}

/// The first segment of a key.
pub(crate) fn key_namespace(key: &str) -> &str {
    key.split('.').next().unwrap_or_default()
}

fn placeholder_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase()) && segment(name)
}

/// A piece of a template: plain text, or a placeholder's name.
enum Piece<'a> {
    Text(&'a str),
    Placeholder(&'a str),
}

/// Splits a template into plain text and placeholders. A `{` starts a placeholder when
/// the text up to the next `}` is a placeholder name; otherwise it is plain text.
fn pieces(template: &str) -> Vec<Piece<'_>> {
    let mut pieces = Vec::new();
    let mut text_start = 0;
    let mut position = 0;
    while let Some(offset) = template[position..].find('{') {
        let open = position + offset;
        let Some(length) = template[open + 1..].find('}') else {
            break;
        };
        let close = open + 1 + length;
        let name = &template[open + 1..close];
        if placeholder_name(name) {
            if text_start < open {
                pieces.push(Piece::Text(&template[text_start..open]));
            }
            pieces.push(Piece::Placeholder(name));
            text_start = close + 1;
            position = close + 1;
        } else {
            position = open + 1;
        }
    }
    if text_start < template.len() {
        pieces.push(Piece::Text(&template[text_start..]));
    }
    pieces
}

/// The placeholders of a text: each `{name}` whose name is a lowercase ASCII letter
/// followed by lowercase letters, digits, and `_`. Text in braces that does not match
/// is plain text.
#[must_use]
pub fn placeholders(text: &str) -> BTreeSet<&str> {
    pieces(text)
        .into_iter()
        .filter_map(|piece| match piece {
            Piece::Placeholder(name) => Some(name),
            Piece::Text(_) => None,
        })
        .collect()
}

/// Renders a template, replacing each placeholder whose value `parameter` gives. A
/// placeholder it does not know stays as written, braces included.
#[must_use]
pub fn render(template: &str, parameter: &dyn Fn(&str) -> Option<String>) -> String {
    let mut rendered = String::with_capacity(template.len());
    for piece in pieces(template) {
        match piece {
            Piece::Text(text) => rendered.push_str(text),
            Piece::Placeholder(name) => match parameter(name) {
                Some(value) => rendered.push_str(&value),
                None => {
                    rendered.push('{');
                    rendered.push_str(name);
                    rendered.push('}');
                }
            },
        }
    }
    rendered
}

/// Renders a template with the values of a JSON object: a string without its quotes,
/// any other value as [`Value::to_string`] writes it.
#[must_use]
pub fn render_map(template: &str, parameters: &Map<String, Value>) -> String {
    render(template, &|name| {
        parameters.get(name).map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
    })
}
