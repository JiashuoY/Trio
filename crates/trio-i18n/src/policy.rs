//! The profile's limits for message packs.

use crate::PackError;

/// The limits packs are checked against. The profile chooses every value: Trio has no
/// default for any of them.
///
/// Keys get no length cap: shipped keys are the application's own source, and an upload
/// keeps only keys the catalog already knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackPolicy {
    /// The largest pack file, in bytes of JSON.
    pub max_pack_bytes: usize,
    /// The longest text, in characters.
    pub max_text_chars: usize,
    /// The longest language name, in characters, after trimming.
    pub max_name_chars: usize,
    /// The longest language tag, in characters.
    pub max_language_chars: usize,
    /// Whether names and texts may not hold bidirectional embedding, override, or
    /// isolate controls (U+202A to U+202E and U+2066 to U+2069). A shipped pack holding
    /// one is refused; an uploaded text holding one is ignored. The marks U+200E and
    /// U+200F are always allowed.
    pub refuse_bidi_controls: bool,
}

impl PackPolicy {
    /// Refuses a policy with a zero limit, which no pack could meet.
    ///
    /// # Errors
    ///
    /// [`PackError::LimitZero`] naming the first zero field.
    pub fn check(&self) -> Result<(), PackError> {
        let limits = [
            ("max_pack_bytes", self.max_pack_bytes),
            ("max_text_chars", self.max_text_chars),
            ("max_name_chars", self.max_name_chars),
            ("max_language_chars", self.max_language_chars),
        ];
        match limits.into_iter().find(|(_, value)| *value == 0) {
            Some((field, _)) => Err(PackError::LimitZero { field }),
            None => Ok(()),
        }
    }
}
