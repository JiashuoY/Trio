//! Checks of language tags, names, and texts.
//!
//! `None` for the policy means a trusted pack compiled into the program: the same
//! checks, without the size caps and without the bidirectional-control option.

use crate::PackPolicy;

/// Whether `c` is a bidirectional embedding, override, or isolate control.
fn bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn refuses_bidi(policy: Option<&PackPolicy>) -> bool {
    policy.is_some_and(|policy| policy.refuse_bidi_controls)
}

fn within(count: usize, max: Option<usize>) -> bool {
    max.is_none_or(|max| count <= max)
}

/// Whether `tag` is a language tag: ASCII letters, digits, and `-`, starting with a
/// letter, not ending with `-`, holding no `--`, and at most `max_language_chars` long.
pub(crate) fn valid_language(tag: &str, policy: Option<&PackPolicy>) -> bool {
    !tag.is_empty()
        && within(tag.len(), policy.map(|policy| policy.max_language_chars))
        && tag.starts_with(|c: char| c.is_ascii_alphabetic())
        && !tag.ends_with('-')
        && !tag.contains("--")
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The trimmed name, when it is not empty, at most `max_name_chars` long, and holds no
/// control character and, when the policy refuses them, no bidirectional control.
pub(crate) fn checked_name(name: &str, policy: Option<&PackPolicy>) -> Option<String> {
    let name = name.trim();
    let valid = !name.is_empty()
        && within(
            name.chars().count(),
            policy.map(|policy| policy.max_name_chars),
        )
        && !name.chars().any(char::is_control)
        && !(refuses_bidi(policy) && name.chars().any(bidi_control));
    valid.then(|| name.to_owned())
}

/// Whether `text` is not empty or whitespace only, is at most `max_text_chars` long,
/// and holds no control character, a newline included, and, when the policy refuses
/// them, no bidirectional control.
pub(crate) fn valid_text(text: &str, policy: Option<&PackPolicy>) -> bool {
    !text.trim().is_empty()
        && within(
            text.chars().count(),
            policy.map(|policy| policy.max_text_chars),
        )
        && !text.chars().any(char::is_control)
        && !(refuses_bidi(policy) && text.chars().any(bidi_control))
}
