//! Errors as every Trio endpoint answers them: one JSON envelope with a stable machine
//! code and an English message.
//!
//! ```json
//! {"error": {"code": "administrators_only", "message": "Only administrators may do this."}}
//! ```
//!
//! Some errors add a `details` object with values a program can act on, such as the
//! number of seconds to wait.

use axum::{
    Json,
    extract::{FromRequest, Request, rejection::JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

/// An error answer: an HTTP status, a stable snake_case code, an English message, and
/// optional details.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    /// The HTTP status.
    pub status: StatusCode,
    /// A stable snake_case machine code, such as `unauthenticated`.
    pub code: &'static str,
    /// An English sentence for people.
    pub message: String,
    /// Values a program can act on; left out of the body when empty.
    pub details: Map<String, Value>,
}

impl ApiError {
    /// An error with this status, code, and message, and no details.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: Map::new(),
        }
    }

    /// Adds one detail. A value that cannot be serialized is recorded as `null`.
    pub fn with_detail(mut self, key: &str, value: impl Serialize) -> Self {
        self.details.insert(
            key.to_owned(),
            serde_json::to_value(value).unwrap_or(Value::Null),
        );
        self
    }

    /// 400 Bad Request.
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// 403 Forbidden.
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    /// 404 Not Found.
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    /// 409 Conflict.
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// 401: the request names nobody who has signed in.
    pub fn unauthenticated() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Sign in first.",
        )
    }

    /// 500 for a failure the caller cannot act on.
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Something went wrong; try again.",
        )
    }

    /// 500 for a storage failure, which is logged; the caller only learns that storage
    /// is unavailable.
    pub fn storage(error: impl std::fmt::Display) -> Self {
        tracing::error!(%error, "storage failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage_error",
            "Storage is unavailable; try again.",
        )
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}: {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = json!({"code": self.code, "message": self.message});
        if !self.details.is_empty() {
            error["details"] = Value::Object(self.details);
        }
        (self.status, Json(json!({ "error": error }))).into_response()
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
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Send the body as JSON with the header Content-Type: application/json.",
            )),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    "The body is larger than this service accepts.",
                ))
            }
            Err(rejection) => Err(ApiError::bad_request(
                "invalid_body",
                format!("The body is not valid: {}.", rejection.body_text()),
            )),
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
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("The body is not valid: "),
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
            json!({"error": {"code": "unauthenticated", "message": "Sign in first."}})
        );
        let response = router
            .oneshot(Request::get("/maybe").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn details_appear_only_when_given() {
        let plain = ApiError::conflict("taken", "Taken.");
        assert_eq!(plain.status, StatusCode::CONFLICT);
        let detailed = ApiError::bad_request("wait", "Wait.").with_detail("seconds", 3);
        assert_eq!(detailed.details["seconds"], json!(3));
        assert_eq!(ApiError::internal().code, "internal_error");
        assert_eq!(
            ApiError::not_found("not_found", "Gone.").status,
            StatusCode::NOT_FOUND
        );
    }
}
