//! Errors as every Trio endpoint answers them: one JSON envelope with a stable machine
//! code, a message key, a message, and the parameters the message was rendered with.
//!
//! ```json
//! {"error": {"code": "module_not_found", "key": "trio.module_not_found",
//!            "message": "No module has the ID x.", "parameters": {"module_id": "x"}}}
//! ```
//!
//! `parameters` is left out when it is empty. Trio's own refusals are typed
//! [reasons](Reason) with `trio.*` keys and English texts from Trio's own pack; an
//! application's errors carry the application's own keys.
//!
//! A parameter may name message keys instead of holding words, such as the kind of
//! record that keeps another from deletion. [`ApiError::with_key_reference`] and
//! [`ApiError::with_key_references`] mark it, so the [`Localizer`](crate::Localizer)
//! shows the text of the key it names, while `parameters` keeps the value itself.

use std::{borrow::Cow, collections::BTreeMap, sync::LazyLock};

use axum::{
    Json,
    extract::{FromRequest, Request, rejection::JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use trio_i18n::{Pack, parse_trusted, render_map};

use crate::reason::Reason;

/// Trio's own pack: the English text of every [`Reason`], compiled into the program.
pub(crate) const TRIO_PACK_JSON: &str = include_str!("../packs/en.json");

static TRIO_PACK: LazyLock<Pack> = LazyLock::new(|| {
    parse_trusted(TRIO_PACK_JSON).unwrap_or_else(|error| panic!("Trio's own pack: {error}"))
});

/// The English text of `reason` from Trio's own pack, with its placeholders unfilled.
fn english(reason: Reason) -> &'static str {
    TRIO_PACK
        .strings
        .get(reason.key())
        .map_or(reason.key(), String::as_str)
}

/// How the [`Localizer`](crate::Localizer) shows a parameter whose value names message
/// keys rather than holding words: a value `v` names the key `<prefix>.v`.
///
/// A string value is shown as the text of the key it names. A list of strings is shown
/// as the text of each key, joined by the text of the `separator` key, so the packs
/// choose how a list reads in each language; Trio has no separator of its own. A value
/// whose key the catalog lacks is shown as it is, and so is an empty list, a list
/// without a separator, or a list with a separator key the catalog lacks. A list has one
/// separator, so its last two texts cannot be joined by other words than the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyReference {
    /// What the value is appended to, after a `.`, to make the key, such as
    /// `weather_notes.kind` for keys like `weather_notes.kind.rain`.
    pub prefix: &'static str,
    /// The key whose text joins the texts of a list; `None` for a single value.
    pub separator: Option<&'static str>,
}

impl KeyReference {
    /// The key a value names.
    #[must_use]
    pub fn key(&self, value: &str) -> String {
        format!("{}.{value}", self.prefix)
    }
}

/// An error answer: an HTTP status, a stable snake_case code, a message key, a message,
/// and the parameters the message was rendered with.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    /// The HTTP status.
    pub status: StatusCode,
    /// A stable snake_case machine code, such as `unauthenticated`. Several keys may
    /// share one.
    pub code: &'static str,
    /// The message key, such as `trio.unauthenticated`.
    pub key: Cow<'static, str>,
    /// The message for people.
    pub message: String,
    /// The values the message was rendered with, which a program can act on too; left
    /// out of the body when empty.
    pub parameters: Map<String, Value>,
    /// The parameters whose values name message keys, by parameter name; see
    /// [`KeyReference`]. They are not part of the body.
    pub key_references: BTreeMap<String, KeyReference>,
    /// The reason for one of Trio's own refusals; `None` for an application's error.
    pub reason: Option<Reason>,
}

impl ApiError {
    /// One of Trio's own refusals: the status, code, and key come from `reason`, and
    /// the message from Trio's own pack.
    #[must_use]
    pub fn refused(reason: Reason) -> Self {
        Self {
            status: reason.status(),
            code: reason.code(),
            key: Cow::Borrowed(reason.key()),
            message: english(reason).to_owned(),
            parameters: Map::new(),
            key_references: BTreeMap::new(),
            reason: Some(reason),
        }
    }

    /// An application's own error, naming a key in the application's packs. The message
    /// starts as the key itself until the application renders it, or sets it with
    /// [`ApiError::with_message`].
    #[must_use]
    pub fn keyed(
        status: StatusCode,
        code: &'static str,
        key: impl Into<Cow<'static, str>>,
    ) -> Self {
        let key = key.into();
        Self {
            status,
            code,
            message: key.clone().into_owned(),
            key,
            parameters: Map::new(),
            key_references: BTreeMap::new(),
            reason: None,
        }
    }

    /// Adds one parameter, replacing one of the same name. A value that cannot be
    /// serialized is recorded as `null`. A refusal for a [`Reason`] renders its message
    /// again with the new parameter; an application's error keeps its message.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: impl Serialize) -> Self {
        self.parameters.insert(
            name.to_owned(),
            serde_json::to_value(value).unwrap_or(Value::Null),
        );
        self.key_references.remove(name);
        if let Some(reason) = self.reason {
            debug_assert!(
                reason.parameters().contains(&name),
                "{reason:?} has no parameter {name}"
            );
            self.message = render_map(english(reason), &self.parameters);
        }
        self
    }

    /// Adds one parameter whose value names the message key `<prefix>.<value>`. The
    /// parameters keep `value`; the [`Localizer`](crate::Localizer) shows the text of
    /// that key in the message, or `value` itself when its catalog lacks the key.
    #[must_use]
    pub fn with_key_reference(
        self,
        name: &'static str,
        prefix: &'static str,
        value: impl Into<String>,
    ) -> Self {
        self.with(name, value.into()).referring(
            name,
            KeyReference {
                prefix,
                separator: None,
            },
        )
    }

    /// Adds one parameter whose values each name the message key `<prefix>.<value>`.
    /// The parameters keep the list of values; the [`Localizer`](crate::Localizer)
    /// shows the text of each key, joined by the text of the `separator` key. A value
    /// whose key its catalog lacks is shown as it is; an empty list, or one without a
    /// text for `separator`, is shown as the parameters hold it.
    #[must_use]
    pub fn with_key_references<V: Into<String>>(
        self,
        name: &'static str,
        prefix: &'static str,
        values: impl IntoIterator<Item = V>,
        separator: &'static str,
    ) -> Self {
        let values: Vec<String> = values.into_iter().map(Into::into).collect();
        self.with(name, values).referring(
            name,
            KeyReference {
                prefix,
                separator: Some(separator),
            },
        )
    }

    fn referring(mut self, name: &'static str, reference: KeyReference) -> Self {
        self.key_references.insert(name.to_owned(), reference);
        self
    }

    /// Sets the message, for an application that renders its own text.
    #[must_use]
    pub fn with_message(mut self, text: impl Into<String>) -> Self {
        self.message = text.into();
        self
    }

    /// 500 for a storage failure, which is logged; the caller only learns that storage
    /// is unavailable.
    pub fn storage(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "storage failed");
        Self::refused(Reason::StorageUnavailable)
    }
}

impl ApiError {
    /// The JSON body of the answer: `{"error": {"code", "key", "message", "parameters"}}`,
    /// with `parameters` left out when it is empty.
    #[must_use]
    pub fn envelope(&self) -> Value {
        let mut error = json!({"code": self.code, "key": self.key, "message": self.message});
        if !self.parameters.is_empty() {
            error["parameters"] = Value::Object(self.parameters.clone());
        }
        json!({ "error": error })
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}: {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

/// Writes the envelope, and keeps a clone of the error in the response's extensions, so
/// outer layers can read its reason, key, and parameters.
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.envelope())).into_response();
        response.extensions_mut().insert(self);
        response
    }
}

/// A JSON request body whose rejections answer in the error envelope: 415
/// `unsupported_media_type` without a JSON content type, 413 `body_too_large` for a
/// body over the service's limit, and 400 `invalid_body` when the body cannot be read
/// as the expected input.
#[derive(Clone, Copy, Debug, Default)]
pub struct Payload<T>(pub T);

impl<T, S> FromRequest<S> for Payload<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(JsonRejection::MissingJsonContentType(_)) => {
                Err(ApiError::refused(Reason::UnsupportedMediaType))
            }
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::refused(Reason::BodyTooLarge))
            }
            Err(rejection) => {
                Err(ApiError::refused(Reason::InvalidBody).with("detail", rejection.body_text()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, header},
        routing::post,
    };
    use serde::Deserialize;
    use tower::ServiceExt;

    use super::*;
    use crate::actor::Actor;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        name: String,
    }

    async fn send(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn post_body(content_type: Option<&str>, body: &str) -> Request<Body> {
        let mut request = Request::post("/");
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    #[tokio::test]
    async fn payload_rejections_use_the_envelope() {
        let router = Router::new().route(
            "/",
            post(|Payload(input): Payload<Input>| async move { input.name }),
        );
        let json = Some("application/json");
        let (status, _) = send(&router, post_body(json, r#"{"name":"ada"}"#)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = send(&router, post_body(None, r#"{"name":"ada"}"#)).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body["error"]["code"], "unsupported_media_type");
        for bad in [r#"{"name":"ada","extra":1}"#, "{", r#"{"name":7}"#, ""] {
            let (status, body) = send(&router, post_body(json, bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(body["error"]["code"], "invalid_body", "{bad}");
            assert_eq!(body["error"]["key"], "trio.invalid_body", "{bad}");
            let detail = body["error"]["parameters"]["detail"].as_str().unwrap();
            assert!(!detail.is_empty(), "{body}");
            assert_eq!(
                body["error"]["message"],
                format!("The body is not valid: {detail}."),
                "{body}"
            );
        }
        // A body over the service's limit answers 413.
        let limited = router.layer(axum::extract::DefaultBodyLimit::max(8));
        let (status, body) = send(&limited, post_body(json, r#"{"name":"ada lovelace"}"#)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["error"]["code"], "body_too_large");
    }

    #[tokio::test]
    async fn the_actor_extractor_answers_401_without_an_actor() {
        let router = Router::new()
            .route(
                "/",
                axum::routing::get(|actor: Actor| async move { actor.id }),
            )
            .route(
                "/maybe",
                axum::routing::get(|actor: Option<Actor>| async move {
                    actor.map_or("nobody".to_owned(), |actor| actor.id)
                }),
            );
        let (status, body) = send(&router, Request::get("/").body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            body,
            json!({"error": {
                "code": "unauthenticated",
                "key": "trio.unauthenticated",
                "message": "Sign in first."
            }})
        );
        let response = router
            .oneshot(Request::get("/maybe").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn parameters_appear_only_when_given() {
        let plain = ApiError::keyed(StatusCode::CONFLICT, "taken", "greetings.taken");
        assert_eq!(plain.status, StatusCode::CONFLICT);
        assert_eq!(plain.message, "greetings.taken");
        assert_eq!(plain.reason, None);
        let body = plain.clone().into_response();
        assert_eq!(body.extensions().get::<ApiError>(), Some(&plain));
        let parameters = ApiError::keyed(StatusCode::BAD_REQUEST, "wait", "greetings.wait")
            .with_message("Wait.")
            .with("seconds", 3);
        assert_eq!(parameters.parameters["seconds"], json!(3));
        // An application's error keeps its message when a parameter is added.
        assert_eq!(parameters.message, "Wait.");
        assert_eq!(ApiError::refused(Reason::Internal).code, "internal_error");
        assert_eq!(
            ApiError::refused(Reason::NothingServed).status,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn the_envelope_carries_the_key_and_the_parameters() {
        let router = Router::new().route(
            "/",
            axum::routing::get(|| async {
                ApiError::refused(Reason::ModuleNotFound).with("module_id", "x")
            }),
        );
        let (status, body) = send(&router, Request::get("/").body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"error":{"code":"module_not_found","key":"trio.module_not_found","message":"No module has the ID x.","parameters":{"module_id":"x"}}}"#
        );
        // Outer layers read the error from the response's extensions.
        let response = router
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let error = response.extensions().get::<ApiError>().unwrap();
        assert_eq!(error.reason, Some(Reason::ModuleNotFound));
        assert_eq!(error.parameters["module_id"], "x");
    }

    #[test]
    fn a_refusal_renders_its_parameters() {
        let refused = ApiError::refused(Reason::PasswordLength)
            .with("min", 8)
            .with("max", 64);
        assert_eq!(refused.message, "A password is 8 to 64 characters.");
        assert_eq!(refused.key, "trio.password_length");
        // A parameter the text does not show is carried all the same.
        let missing = ApiError::refused(Reason::AccountNotFound).with("person_id", "ada");
        assert_eq!(missing.message, "No local account has this person ID.");
        assert_eq!(missing.parameters["person_id"], "ada");
    }

    #[test]
    fn trios_pack_holds_a_text_for_every_reason() {
        let pack = parse_trusted(TRIO_PACK_JSON).unwrap();
        assert_eq!(pack.language, "en");
        let keys: std::collections::BTreeSet<_> = pack.strings.keys().map(String::as_str).collect();
        let reasons: std::collections::BTreeSet<_> = Reason::ALL.iter().map(|r| r.key()).collect();
        assert_eq!(keys, reasons);
        for reason in Reason::ALL {
            let text = &pack.strings[reason.key()];
            for placeholder in trio_i18n::placeholders(text) {
                assert!(
                    reason.parameters().contains(&placeholder),
                    "{reason:?} shows {placeholder}"
                );
            }
        }
        // It keeps to the format of a shipped pack, too, under made-up caps with room for
        // the texts it holds.
        let policy = trio_i18n::PackPolicy {
            max_pack_bytes: 6144,
            max_text_chars: 120,
            max_name_chars: 30,
            max_language_chars: 20,
            refuse_bidi_controls: true,
        };
        assert_eq!(
            trio_i18n::parse_shipped(TRIO_PACK_JSON, &policy).unwrap(),
            pack
        );
    }
}
