//! Showing errors in the application's own words: the profile's catalog of message packs
//! and its map from each [`Reason`] to one of its own keys.
//!
//! A service built from a profile carries one [`Localizer`] in every request's
//! extensions, as an `Arc<Localizer>`, so a layer or a handler can render the
//! profile's texts without a catalog of its own.

use std::borrow::Cow;

use serde_json::{Map, Value};
use trio_i18n::Catalog;

use crate::{
    error::{ApiError, KeyReference},
    reason::Reason,
};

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
    /// error's parameters, each [key reference](ApiError::with_key_reference) shown as
    /// the text of the key it names, in the same language. Any other error, such as one
    /// whose message the application set with [`ApiError::with_message`] under a key
    /// outside its packs, is returned unchanged. The status, the code, the parameters, and the reason are always kept.
    #[must_use]
    pub fn localize(&self, error: &ApiError) -> ApiError {
        let key: Cow<'static, str> = match error.reason {
            Some(reason) => Cow::Borrowed(self.refusal_key(reason)),
            None if self.catalog.knows(&error.key) => error.key.clone(),
            None => return error.clone(),
        };
        let language = self.catalog.base_language();
        let message = self
            .catalog
            .render(language, &key, &self.shown(language, error));
        ApiError {
            key,
            message,
            ..error.clone()
        }
    }

    /// The error's parameters as its message shows them in `language`: each key
    /// reference replaced by the text it names, when the catalog has one.
    fn shown(&self, language: &str, error: &ApiError) -> Map<String, Value> {
        let mut parameters = error.parameters.clone();
        for (name, reference) in &error.key_references {
            if let Some(value) = parameters.get_mut(name)
                && let Some(text) = self.referenced(language, reference, value)
            {
                *value = Value::String(text);
            }
        }
        parameters
    }

    /// The text `value` names under `reference` in `language`: a string's key's text,
    /// or a nonempty list's texts joined by the separator's text; `None` to show `value`
    /// as it is.
    fn referenced(
        &self,
        language: &str,
        reference: &KeyReference,
        value: &Value,
    ) -> Option<String> {
        let text_of = |value: &str| {
            self.catalog
                .text(language, &reference.key(value))
                .unwrap_or(value)
                .to_owned()
        };
        match (value, reference.separator) {
            (Value::String(value), None) => self
                .catalog
                .text(language, &reference.key(value))
                .map(str::to_owned),
            (Value::Array(values), Some(separator)) if !values.is_empty() => {
                let separator = self.catalog.text(language, separator)?;
                let texts = values
                    .iter()
                    .map(|value| value.as_str().map(text_of))
                    .collect::<Option<Vec<String>>>()?;
                Some(texts.join(separator))
            }
            _ => None,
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
                                 "greetings.refused": "Made-up: {name} is not greeted.",
                                 "greetings.kept": "Made-up: {name} is kept by {kept_by}.",
                                 "greetings.kind.rain": "rainy days",
                                 "greetings.kind.snow": "snowy days",
                                 "greetings.and": " and "}}"#,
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
    fn a_refusal_shows_its_key_references_under_the_mapped_key() {
        let localizer = localizer();
        let refused = ApiError::refused(Reason::ModuleNotFound).with_key_reference(
            "module_id",
            "greetings.kind",
            "rain",
        );
        let shown = localizer.localize(&refused);
        assert_eq!(shown.key, "core.missing");
        assert_eq!(shown.message, "Made-up: no module rainy days.");
        assert_eq!(shown.parameters["module_id"], "rain");
        assert_eq!(shown.reason, Some(Reason::ModuleNotFound));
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

    #[test]
    fn key_references_show_the_text_of_the_key_they_name() {
        let localizer = localizer();
        let kept = |error: ApiError| localizer.localize(&error.with("name", "Ada")).message;
        let keyed = || ApiError::keyed(StatusCode::CONFLICT, "kept", "greetings.kept");
        let one = keyed().with_key_reference("kept_by", "greetings.kind", "rain");
        assert_eq!(kept(one.clone()), "Made-up: Ada is kept by rainy days.");
        // The parameters keep the value itself.
        let shown = localizer.localize(&one);
        assert_eq!(shown.parameters["kept_by"], "rain");
        assert_eq!(localizer.localize(&shown), shown);
        // A list joins the texts with the separator's text from the packs.
        let both = keyed().with_key_references(
            "kept_by",
            "greetings.kind",
            ["rain", "snow"],
            "greetings.and",
        );
        assert_eq!(
            kept(both.clone()),
            "Made-up: Ada is kept by rainy days and snowy days."
        );
        assert_eq!(
            localizer.localize(&both).parameters["kept_by"],
            serde_json::json!(["rain", "snow"])
        );
        // A value whose key the catalog lacks is shown as it is.
        let unknown = keyed().with_key_reference("kept_by", "greetings.kind", "fog");
        assert_eq!(kept(unknown), "Made-up: Ada is kept by fog.");
        let mixed = keyed().with_key_references(
            "kept_by",
            "greetings.kind",
            ["fog", "snow"],
            "greetings.and",
        );
        assert_eq!(kept(mixed), "Made-up: Ada is kept by fog and snowy days.");
        // Without the separator's text, the list is shown as the parameters hold it.
        let unjoined =
            keyed().with_key_references("kept_by", "greetings.kind", ["rain"], "greetings.or");
        assert_eq!(kept(unjoined), r#"Made-up: Ada is kept by ["rain"]."#);
        // An empty list is shown as the parameters hold it, not as an empty text.
        let none = keyed().with_key_references(
            "kept_by",
            "greetings.kind",
            Vec::<String>::new(),
            "greetings.and",
        );
        assert_eq!(kept(none), "Made-up: Ada is kept by [].");
        // A plain parameter of the same name drops the mark.
        let plain = keyed()
            .with_key_reference("kept_by", "greetings.kind", "rain")
            .with("kept_by", "rain");
        assert!(plain.key_references.is_empty());
        assert_eq!(kept(plain), "Made-up: Ada is kept by rain.");
        // The body carries no mark.
        let body = one.envelope();
        assert_eq!(
            body["error"]["parameters"],
            serde_json::json!({"kept_by": "rain"})
        );
    }
}
