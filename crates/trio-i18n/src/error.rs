//! Why a pack, an upload, or a merge was refused.

use std::fmt;

use crate::Owner;

/// How many keys of each list [`PackError::Incomplete`] shows; the lists themselves are
/// complete.
const SHOWN_KEYS: usize = 20;

/// Why a pack, an upload, or a merge was refused. [`PackError::code`] gives a stable code
/// that an application maps to its own messages; the [`Display`](fmt::Display) text is
/// plain English.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// The pack is larger than the policy's `max_pack_bytes`.
    TooLarge {
        /// The pack's size in bytes.
        bytes: usize,
        /// The policy's limit.
        max: usize,
    },
    /// The pack is not JSON.
    NotJson {
        /// What the JSON parser reported.
        detail: String,
    },
    /// A shipped pack has an unknown or a missing field, or a field of the wrong type.
    Shape {
        /// What is wrong.
        detail: String,
    },
    /// A key or field appears twice in one pack, or two owners ship the same key.
    DuplicateKey {
        /// The repeated key or field.
        key: String,
    },
    /// The pack's language is missing or is not a language tag within the policy.
    InvalidLanguage {
        /// The language as written; empty when the pack has none.
        language: String,
    },
    /// The pack's name is missing, empty, too long, or holds a refused character.
    InvalidName {
        /// The pack's language.
        language: String,
    },
    /// An uploaded pack's direction is missing or is not `"ltr"` or `"rtl"`.
    InvalidDirection {
        /// The pack's language.
        language: String,
    },
    /// A key is not a message key.
    InvalidKey {
        /// The key.
        key: String,
    },
    /// A text is empty, whitespace only, too long, or holds a refused character.
    InvalidText {
        /// The text's key.
        key: String,
    },
    /// An uploaded pack would replace the catalog's base language.
    ReplacesBase {
        /// The pack's language.
        language: String,
    },
    /// An uploaded pack has no `strings` object.
    NoStrings {
        /// The pack's language.
        language: String,
    },
    /// A numeric limit of the policy is zero.
    LimitZero {
        /// The policy field.
        field: &'static str,
    },
    /// A pack's language differs from the language its source declares.
    LanguageMismatch {
        /// The set the pack belongs to.
        owner: Owner,
        /// The language the source declares.
        expected: String,
        /// The language the pack holds.
        found: String,
    },
    /// Two module sets share a namespace, or a module's namespace is the reserved one.
    NamespaceTaken {
        /// The namespace.
        namespace: String,
    },
    /// A key is outside its owner's namespace.
    OutsideNamespace {
        /// The set that ships the key.
        owner: Owner,
        /// The key.
        key: String,
    },
    /// A set does not ship the base language, ships one language twice, or ships other
    /// languages than the first set.
    LanguagesDiffer {
        /// The set.
        owner: Owner,
    },
    /// A language's name or direction differs between sets.
    PackIdentityDiffers {
        /// The language.
        language: String,
    },
    /// A pack lacks keys its owner's base pack has, or has keys that pack lacks.
    Incomplete {
        /// The set.
        owner: Owner,
        /// The incomplete pack's language.
        language: String,
        /// Keys the base pack has and this pack lacks, sorted.
        missing: Vec<String>,
        /// Keys this pack has and the base pack lacks, sorted.
        extra: Vec<String>,
    },
    /// A text's placeholders differ from the base language's text of the same key.
    PlaceholdersDiffer {
        /// The text's language.
        language: String,
        /// The key.
        key: String,
    },
}

impl PackError {
    /// A stable snake_case code for the variant.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => "too_large",
            Self::NotJson { .. } => "not_json",
            Self::Shape { .. } => "shape",
            Self::DuplicateKey { .. } => "duplicate_key",
            Self::InvalidLanguage { .. } => "invalid_language",
            Self::InvalidName { .. } => "invalid_name",
            Self::InvalidDirection { .. } => "invalid_direction",
            Self::InvalidKey { .. } => "invalid_key",
            Self::InvalidText { .. } => "invalid_text",
            Self::ReplacesBase { .. } => "replaces_base",
            Self::NoStrings { .. } => "no_strings",
            Self::LimitZero { .. } => "limit_zero",
            Self::LanguageMismatch { .. } => "language_mismatch",
            Self::NamespaceTaken { .. } => "namespace_taken",
            Self::OutsideNamespace { .. } => "outside_namespace",
            Self::LanguagesDiffer { .. } => "languages_differ",
            Self::PackIdentityDiffers { .. } => "pack_identity_differs",
            Self::Incomplete { .. } => "incomplete",
            Self::PlaceholdersDiffer { .. } => "placeholders_differ",
        }
    }
}

fn shown(keys: &[String]) -> String {
    let mut text = keys
        .iter()
        .take(SHOWN_KEYS)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if keys.len() > SHOWN_KEYS {
        text.push_str(&format!(" and {} more", keys.len() - SHOWN_KEYS));
    }
    text
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { bytes, max } => {
                write!(f, "The pack is {bytes} bytes, more than the {max} allowed")
            }
            Self::NotJson { detail } => write!(f, "The pack is not JSON: {detail}"),
            Self::Shape { detail } => write!(f, "The pack's fields are wrong: {detail}"),
            Self::DuplicateKey { key } => write!(f, "The key {key} appears more than once"),
            Self::InvalidLanguage { language } if language.is_empty() => {
                write!(f, "The pack names no language")
            }
            Self::InvalidLanguage { language } => {
                write!(
                    f,
                    "The pack's language {language:?} is not a valid language tag"
                )
            }
            Self::InvalidName { language } => {
                write!(
                    f,
                    "The name of the pack for {language} is missing or invalid"
                )
            }
            Self::InvalidDirection { language } => write!(
                f,
                "The direction of the pack for {language} is missing or is not \"ltr\" or \"rtl\""
            ),
            Self::InvalidKey { key } => write!(f, "The key {key:?} is not a valid message key"),
            Self::InvalidText { key } => write!(f, "The text of {key} is empty or invalid"),
            Self::ReplacesBase { language } => write!(
                f,
                "The pack for {language} would replace the base language, which cannot be uploaded"
            ),
            Self::NoStrings { language } => {
                write!(f, "The pack for {language} has no strings object")
            }
            Self::LimitZero { field } => write!(f, "The pack policy's {field} is zero"),
            Self::LanguageMismatch {
                owner,
                expected,
                found,
            } => write!(
                f,
                "A pack of {owner} declared as {expected} holds the language {found}"
            ),
            Self::NamespaceTaken { namespace } => {
                write!(
                    f,
                    "The namespace {namespace} is reserved or taken by another module"
                )
            }
            Self::OutsideNamespace { owner, key } => {
                write!(f, "The key {key} of {owner} is outside its namespace")
            }
            Self::LanguagesDiffer { owner } => write!(
                f,
                "The languages of {owner} lack the base language or differ from the other owners'"
            ),
            Self::PackIdentityDiffers { language } => write!(
                f,
                "The name or direction of the language {language} differs between owners"
            ),
            Self::Incomplete {
                owner,
                language,
                missing,
                extra,
            } => {
                write!(f, "The pack for {language} of {owner} is incomplete")?;
                if !missing.is_empty() {
                    write!(f, "; missing: {}", shown(missing))?;
                }
                if !extra.is_empty() {
                    write!(f, "; extra: {}", shown(extra))?;
                }
                Ok(())
            }
            Self::PlaceholdersDiffer { language, key } => write!(
                f,
                "The placeholders of {key} in {language} differ from the base language's"
            ),
        }
    }
}

impl std::error::Error for PackError {}
