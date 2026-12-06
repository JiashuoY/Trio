//! Showing errors in the application's own words: the profile's catalog of message packs
//! and its map from each [`Reason`] to one of its own keys.
//!
//! A service built from a profile carries one [`Localizer`] in every request's
//! extensions, as an `Arc<Localizer>`, so a layer or a handler can render the
//! profile's texts without a catalog of its own.

use std::borrow::Cow;

use trio_i18n::Catalog;

use crate::{error::ApiError, reason::Reason};

/// Renders errors from the profile's catalog in its base language: Trio's refusals
/// under the key the profile maps their reason to, and an application's errors under
/// their own key when the catalog knows it.
#[derive(Clone, Debug)]
pub struct Localizer {
    catalog: Catalog,
    refusal_key: fn(Reason) -> &'static str,
}

impl Localizer {
    /// A localizer of `catalog`, showing each reason under the key `refusal_key` maps it
    /// to.
    #[must_use]
    pub fn new(catalog: Catalog, refusal_key: fn(Reason) -> &'static str) -> Self {
        Self {
            catalog,
            refusal_key,
        }
    }

    /// The catalog the texts come from.
    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The profile's key for `reason`.
    #[must_use]
    pub fn refusal_key(&self, reason: Reason) -> &'static str {
        (self.refusal_key)(reason)
    }

    /// `error` in the profile's words, in the base language. One of Trio's refusals
    /// takes the key its reason maps to and that key's text; an application's error
    /// whose key the catalog knows takes that key's text. The text is rendered with the
    /// error's parameters. Any other error, such as one whose message the application
    /// set with [`ApiError::with_message`] under a key outside its packs, is returned
    /// unchanged. The status, the code, the parameters, and the reason are always kept.
    #[must_use]
    pub fn localize(&self, error: &ApiError) -> ApiError {
        let key: Cow<'static, str> = match error.reason {
            Some(reason) => Cow::Borrowed(self.refusal_key(reason)),
            None if self.catalog.knows(&error.key) => error.key.clone(),
            None => return error.clone(),
        };
        let message = self
            .catalog
            .render(self.catalog.base_language(), &key, &error.parameters);
        ApiError {
            key,
            message,
            ..error.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use trio_i18n::{Owner, PackPolicy, PackSet, PackSource};

    use super::*;

    static PACKS: &[PackSet] = &[PackSet {
        owner: Owner::Core,
        packs: &[PackSource {
            language: "en",
            json: r#"{"language": "en", "name": "English", "direction": "ltr",
                     "strings": {"core.signed_out": "Made-up: sign in.",
                                 "core.missing": "Made-up: no module {module_id}.",
                                 "greetings.refused": "Made-up: {name} is not greeted."}}"#,
        }],
    }];

    fn made_up_key(reason: Reason) -> &'static str {
        match reason {
            Reason::ModuleNotFound => "core.missing",
            _ => "core.signed_out",
        }
    }

    fn localizer() -> Localizer {
        let policy = PackPolicy {
            max_pack_bytes: 4096,
            max_text_chars: 120,
            max_name_chars: 30,
            max_language_chars: 20,
            refuse_bidi_controls: true,
        };
        Localizer::new(Catalog::merge("en", PACKS, &policy).unwrap(), made_up_key)
    }

    #[test]
    fn refusals_take_the_mapped_key_and_its_text() {
        let localizer = localizer();
        let refused = ApiError::refused(Reason::ModuleNotFound).with("module_id", "x");
        let shown = localizer.localize(&refused);
        assert_eq!(shown.key, "core.missing");
        assert_eq!(shown.message, "Made-up: no module x.");
        assert_eq!(shown.code, refused.code);
        assert_eq!(shown.status, refused.status);
        assert_eq!(shown.parameters, refused.parameters);
        assert_eq!(shown.reason, Some(Reason::ModuleNotFound));
        // Localizing again changes nothing.
        assert_eq!(localizer.localize(&shown), shown);
        assert_eq!(localizer.refusal_key(Reason::Internal), "core.signed_out");
        assert!(localizer.catalog().knows("greetings.refused"));
    }

    #[test]
    fn known_application_keys_are_rendered_and_others_pass() {
        let localizer = localizer();
        let keyed = ApiError::keyed(StatusCode::CONFLICT, "refused", "greetings.refused")
            .with("name", "Ada");
        let shown = localizer.localize(&keyed);
        assert_eq!(shown.message, "Made-up: Ada is not greeted.");
        assert_eq!(shown.key, "greetings.refused");
        assert_eq!(shown.reason, None);
        let own = ApiError::keyed(StatusCode::CONFLICT, "fixed", "greetings.fixed")
            .with_message("Fixed.");
        assert_eq!(localizer.localize(&own), own);
    }
}
