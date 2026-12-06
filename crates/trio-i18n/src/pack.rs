//! The pack file format.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The direction a language is written in, serialized as `"ltr"` or `"rtl"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Left to right.
    Ltr,
    /// Right to left.
    Rtl,
}

impl Direction {
    /// The value of an HTML `dir` attribute for this direction: `"ltr"` or `"rtl"`.
    #[must_use]
    pub fn attribute(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// One language's texts, as a pack file holds them:
/// `{"language": "<tag>", "name": "<name in that language>", "direction": "ltr" | "rtl",
/// "strings": {"<key>": "<text>", ...}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pack {
    /// The language tag, such as `en` or `pt-BR`.
    pub language: String,
    /// The language's name, written in that language, trimmed.
    pub name: String,
    /// The direction the language is written in.
    pub direction: Direction,
    /// The texts by message key.
    pub strings: BTreeMap<String, String>,
}

/// A pack file compiled into the program: the language it must hold and its JSON text,
/// which the application fills with `include_str!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackSource {
    /// The language tag the pack must declare.
    pub language: &'static str,
    /// The pack's JSON text.
    pub json: &'static str,
}
