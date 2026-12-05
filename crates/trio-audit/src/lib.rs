//! The audit trail of Trio's hardened core: append-only events that say who changed or
//! was refused what, when, and from which client address.
//!
//! A change is recorded with [`Audit::record`] inside the transaction that makes it, so
//! a rollback discards the event with the change. A refusal is recorded with
//! [`Audit::record_refusal`] on its own, since nothing was changed. Events cannot be
//! updated, deleted, or truncated: triggers refuse it.
//!
//! The [`Audit`] component brings the `trio_audit` schema, a layer that records every
//! change an actor was refused with 403, and the administrators' read endpoint
//! `GET /api/v1/trio/audit/events`. Every request inside the hardened core carries the
//! [`Audit`], so handlers take it as an extractor.
//!
//! The audit trail cannot be switched off. Its size caps come from the application's
//! [`AuditPolicy`]; Trio holds no values of its own.

use std::{
    collections::VecDeque,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes, HttpBody},
    extract::{FromRequestParts, Query, Request, State, rejection::QueryRejection},
    http::{Method, StatusCode, request::Parts},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use http_body::{Frame, SizeHint};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use trio_core::{
    Actor, ActorKind, ApiError, Catalog, Component, Schema, Stage, Store, client_address,
};

mod policy;

pub use policy::{AuditPolicy, widest_text};

/// The PostgreSQL schema the audit trail lives in.
pub const SCHEMA_NAME: &str = "trio_audit";
/// The SQL that creates the audit trail.
pub const SCHEMA_SQL: &str = include_str!("../schema.sql");

/// The longest action name, as the `action` column allows.
const MAX_ACTION_CHARS: usize = 200;

/// The path administrators read the audit trail at.
pub const EVENTS_PATH: &str = "/api/v1/trio/audit/events";

/// A change to record.
#[derive(Clone, Debug, PartialEq)]
pub struct Change<'a> {
    /// A dotted machine name, such as `identity.revoke_sessions`: 1 to 200 characters,
    /// no control characters.
    pub action: &'a str,
    /// What was changed, such as a person's ID.
    pub target: Option<&'a str>,
    /// A JSON object of at most [`AuditPolicy::max_detail_bytes`] bytes once serialized.
    pub detail: Value,
}

/// A refused request to record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal<'a> {
    /// What was attempted, such as `POST /api/v1/sales/orders`.
    pub action: &'a str,
    /// What it was attempted on.
    pub target: Option<&'a str>,
    /// The error code the caller received.
    pub code: &'a str,
    /// The error message the caller received.
    pub message: &'a str,
}

fn kind(actor: &Actor) -> &'static str {
    match actor.kind {
        ActorKind::Person => "person",
        ActorKind::Service => "service",
    }
}

fn plain(text: &str, max_chars: usize) -> bool {
    let count = text.chars().count();
    (1..=max_chars).contains(&count) && !text.chars().any(char::is_control)
}

/// The size of a detail in bytes, as PostgreSQL writes `jsonb` as text and
/// [`AuditPolicy::max_detail_bytes`] counts it: a space follows each colon and comma.
pub fn detail_bytes(detail: &Value) -> usize {
    struct Spaced;
    impl serde_json::ser::Formatter for Spaced {
        fn begin_array_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_key<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
        ) -> std::io::Result<()> {
            writer.write_all(b": ")
        }
    }
    let mut text = Vec::new();
    serde::Serialize::serialize(
        detail,
        &mut serde_json::Serializer::with_formatter(&mut text, Spaced),
    )
    .map_or(usize::MAX, |()| text.len())
}

/// Why a change cannot be recorded under `policy`, if it cannot.
fn check(policy: &AuditPolicy, change: &Change<'_>) -> Result<(), String> {
    let max_target_chars = policy.max_target_chars;
    let max_detail_bytes = policy.max_detail_bytes;
    if !plain(change.action, MAX_ACTION_CHARS) {
        return Err(format!(
            "an audit action must be 1 to {MAX_ACTION_CHARS} characters without control \
             characters, not {:?}",
            change.action
        ));
    }
    if change
        .target
        .is_some_and(|target| !plain(target, max_target_chars))
    {
        return Err(format!(
            "an audit target must be 1 to {max_target_chars} characters without control \
             characters"
        ));
    }
    if !change.detail.is_object() {
        return Err("an audit detail must be a JSON object".into());
    }
    if detail_bytes(&change.detail) > max_detail_bytes {
        return Err(format!(
            "an audit detail must be at most {max_detail_bytes} bytes"
        ));
    }
    Ok(())
}

async fn insert(
    policy: &AuditPolicy,
    connection: &mut PgConnection,
    actor: &Actor,
    client_address: Option<IpAddr>,
    outcome: &str,
    change: &Change<'_>,
) -> Result<(), sqlx::Error> {
    check(policy, change).map_err(sqlx::Error::InvalidArgument)?;
    sqlx::query(
        "INSERT INTO trio_audit.events
             (actor_id, actor_kind, client_address, action, target, outcome, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&actor.id)
    .bind(kind(actor))
    .bind(client_address.map(|address| address.to_string()))
    .bind(change.action)
    .bind(change.target)
    .bind(outcome)
    .bind(&change.detail)
    .execute(connection)
    .await?;
    Ok(())
}

/// The code and message recorded for a refusal whose body names none.
const FALLBACK_CODE: &str = "forbidden";
const FALLBACK_MESSAGE: &str = "Refused.";

/// The detail of a refusal: its code and message, the message cut to the longest
/// that fits the policy's largest detail, and the code too when even an empty message
/// leaves no room for it. [`AuditPolicy::validate`] makes sure an empty code and
/// message always fit.
fn refusal_detail(policy: &AuditPolicy, code: &str, message: &str) -> Value {
    let detail = |code: &str, message: &str| json!({"code": code, "message": message});
    let fits =
        |code: &str, message: &str| detail_bytes(&detail(code, message)) <= policy.max_detail_bytes;
    if fits(code, message) {
        return detail(code, message);
    }
    if fits(code, "") {
        let chars = longest_fitting(message, |cut| fits(code, cut));
        return detail(code, truncate(message, chars));
    }
    let chars = longest_fitting(code, |cut| fits(cut, ""));
    detail(truncate(code, chars), "")
}

/// The most characters of `text` whose prefix `fits`, by bisection; `fits` holds for
/// the empty prefix or the answer is 0.
fn longest_fitting(text: &str, fits: impl Fn(&str) -> bool) -> usize {
    let (mut low, mut high) = (0, text.chars().count());
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if fits(truncate(text, middle)) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    low
}

/// At most `limit` characters of `text`, cut on a character boundary.
fn truncate(text: &str, limit: usize) -> &str {
    match text.char_indices().nth(limit) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

/// The audit trail as a component of the hardened core, and the handle that records
/// changes and refusals in it.
#[derive(Clone)]
pub struct Audit {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    policy: AuditPolicy,
}

impl Audit {
    /// The audit trail kept in `store`, bounded by `policy`. Refuses a policy that does
    /// not hold together.
    pub fn new(store: Store, policy: AuditPolicy) -> Result<Audit, String> {
        policy.validate()?;
        Ok(Audit {
            inner: Arc::new(Inner { store, policy }),
        })
    }

    /// The policy the audit trail keeps to.
    pub fn policy(&self) -> &AuditPolicy {
        &self.inner.policy
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Records a change in the caller's transaction: pass `&mut *transaction`. A
    /// rollback discards the event with the change. A change outside the policy's caps
    /// is refused with [`sqlx::Error::InvalidArgument`].
    pub async fn record(
        &self,
        connection: &mut PgConnection,
        actor: &Actor,
        client_address: Option<IpAddr>,
        change: Change<'_>,
    ) -> Result<(), sqlx::Error> {
        insert(
            self.policy(),
            connection,
            actor,
            client_address,
            "changed",
            &change,
        )
        .await
    }

    /// Records a refused request on its own, with the error code and message as
    /// detail. A failure is logged and otherwise ignored: the caller has already been
    /// refused.
    pub async fn record_refusal(
        &self,
        actor: &Actor,
        client_address: Option<IpAddr>,
        refusal: Refusal<'_>,
    ) {
        // Cut what a refusal names to the limits, so that a long path or message still
        // leaves a record.
        let change = Change {
            action: truncate(refusal.action, MAX_ACTION_CHARS),
            target: refusal
                .target
                .map(|target| truncate(target, self.policy().max_target_chars)),
            detail: refusal_detail(self.policy(), refusal.code, refusal.message),
        };
        let recorded = async {
            let mut connection = self.store().pool().acquire().await?;
            insert(
                self.policy(),
                &mut connection,
                actor,
                client_address,
                "refused",
                &change,
            )
            .await
        };
        if let Err(error) = recorded.await {
            tracing::error!(%error, action = refusal.action, "could not record a refusal");
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Audit {
    type Rejection = ApiError;

    /// The audit trail the hardened core attached to the request; 500 for a service
    /// built without one.
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Audit>().cloned().ok_or_else(|| {
            tracing::error!("a handler asked for the audit trail, but the service has none");
            ApiError::internal()
        })
    }
}

impl Component for Audit {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: SCHEMA_NAME.to_owned(),
            sql: SCHEMA_SQL,
        })
    }

    fn paths(&self) -> &'static [&'static str] {
        &["/api/v1/trio/audit"]
    }

    fn stages(&self) -> &'static [Stage] {
        &[Stage::Refusals]
    }

    fn routes(&self, _catalog: Catalog) -> Router {
        Router::new()
            .route(EVENTS_PATH, get(list_events))
            .with_state(self.clone())
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        if stage == Stage::Refusals {
            // Every route sits inside this layer, so every handler can take the audit
            // trail as an extractor.
            router
                .layer(middleware::from_fn_with_state(
                    self.clone(),
                    record_refusals,
                ))
                .layer(Extension(self.clone()))
        } else {
            router
        }
    }
}

/// Records each change an actor's request was refused with 403, wherever inside this
/// layer the refusal came from. Reads, anonymous requests and every other status pass
/// through untouched; failing to record, or to read the body, leaves the response as it
/// was.
async fn record_refusals(State(audit): State<Audit>, request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return next.run(request).await;
    }
    let Some(actor) = request.extensions().get::<Actor>().cloned() else {
        return next.run(request).await;
    };
    let action = format!("{} {}", request.method(), request.uri().path());
    let address = client_address(request.extensions());
    let response = next.run(request).await;
    if response.status() != StatusCode::FORBIDDEN {
        return response;
    }
    let (parts, body) = response.into_parts();
    let (envelope, body) = read_refusal(body, audit.policy().max_refusal_body_bytes).await;
    let code = envelope["error"]["code"].as_str().unwrap_or(FALLBACK_CODE);
    let message = envelope["error"]["message"]
        .as_str()
        .unwrap_or(FALLBACK_MESSAGE);
    audit
        .record_refusal(
            &actor,
            address,
            Refusal {
                action: &action,
                target: None,
                code,
                message,
            },
        )
        .await;
    Response::from_parts(parts, body)
}

/// Reads the error envelope of a refusal body of at most `max_bytes`, and gives back a
/// body that answers exactly what `body` would have: the same frames, then the rest of
/// the body or the error reading it failed with. A body that may be larger, or that is
/// not an error envelope, gives `Value::Null`.
async fn read_refusal(body: Body, max_bytes: usize) -> (Value, Body) {
    let small = body
        .size_hint()
        .upper()
        .is_some_and(|upper| upper <= max_bytes as u64);
    if !small {
        // It may exceed any error envelope, so it passes through unread.
        return (Value::Null, body);
    }
    let mut body = body;
    let mut frames = VecDeque::new();
    let mut read = Vec::new();
    let rest = loop {
        match std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
            None => break Rest::End,
            Some(Err(error)) => {
                tracing::warn!(%error, "reading a refusal body failed");
                break Rest::Failed(Some(error));
            }
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    read.extend_from_slice(data);
                }
                frames.push_back(frame);
                if read.len() > max_bytes {
                    break Rest::Body(body);
                }
            }
        }
    };
    let envelope = match rest {
        Rest::End => serde_json::from_slice::<Value>(&read).unwrap_or(Value::Null),
        Rest::Failed(_) | Rest::Body(_) => Value::Null,
    };
    (envelope, Body::new(Replay { frames, rest }))
}

/// What follows the frames a refusal body was read up to.
enum Rest {
    /// Nothing: the body ended.
    End,
    /// The error reading it failed with, until it is answered.
    Failed(Option<axum::Error>),
    /// The rest of the body, unread.
    Body(Body),
}

/// A body answering frames already read, then the rest of the original body.
struct Replay {
    frames: VecDeque<Frame<Bytes>>,
    rest: Rest,
}

impl HttpBody for Replay {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.frames.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        match &mut this.rest {
            Rest::End => Poll::Ready(None),
            Rest::Failed(error) => Poll::Ready(error.take().map(Err)),
            Rest::Body(body) => Pin::new(body).poll_frame(context),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
            && match &self.rest {
                Rest::End => true,
                Rest::Failed(error) => error.is_none(),
                Rest::Body(body) => body.is_end_stream(),
            }
    }

    fn size_hint(&self) -> SizeHint {
        let read: u64 = self
            .frames
            .iter()
            .filter_map(Frame::data_ref)
            .map(|data| data.len() as u64)
            .sum();
        match &self.rest {
            Rest::End => SizeHint::with_exact(read),
            Rest::Failed(_) => {
                let mut hint = SizeHint::new();
                hint.set_lower(read);
                hint
            }
            Rest::Body(body) => {
                let rest = body.size_hint();
                let mut hint = SizeHint::new();
                hint.set_lower(read + rest.lower());
                if let Some(upper) = rest.upper() {
                    hint.set_upper(read + upper);
                }
                hint
            }
        }
    }
}

/// Whether an event records a change or a refusal.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Changed,
    Refused,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Refused => "refused",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFilter {
    actor_id: Option<String>,
    target: Option<String>,
    action: Option<String>,
    outcome: Option<Outcome>,
    before: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Event {
    position: i64,
    occurred_at: String,
    actor_id: String,
    actor_kind: String,
    client_address: Option<String>,
    action: String,
    target: Option<String>,
    outcome: String,
    detail: Value,
}

fn invalid_query(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_query", message)
}

/// Lists events newest first, for administrators.
async fn list_events(
    actor: Actor,
    State(audit): State<Audit>,
    query: Result<Query<EventFilter>, QueryRejection>,
) -> Result<Json<Vec<Event>>, ApiError> {
    actor.require_administrator()?;
    let Query(filter) =
        query.map_err(|rejection| invalid_query(format!("{}.", rejection.body_text())))?;
    if filter.before.is_some_and(|before| before < 1) {
        return Err(invalid_query("before must be a position of at least 1."));
    }
    let events_per_read = i64::from(audit.policy().events_per_read);
    let limit = filter.limit.unwrap_or(events_per_read);
    if !(1..=events_per_read).contains(&limit) {
        return Err(
            invalid_query(format!("limit must be between 1 and {events_per_read}."))
                .with_detail("max", events_per_read),
        );
    }
    let events = sqlx::query_as::<_, Event>(
        "SELECT position,
                to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')
                    AS occurred_at,
                actor_id, actor_kind, client_address, action, target, outcome, detail
         FROM trio_audit.events
         WHERE ($1::text IS NULL OR actor_id = $1)
           AND ($2::text IS NULL OR target = $2)
           AND ($3::text IS NULL OR action = $3)
           AND ($4::text IS NULL OR outcome = $4)
           AND ($5::bigint IS NULL OR position < $5)
         ORDER BY position DESC
         LIMIT $6",
    )
    .bind(&filter.actor_id)
    .bind(&filter.target)
    .bind(&filter.action)
    .bind(filter.outcome.map(Outcome::as_str))
    .bind(filter.before)
    .bind(limit)
    .fetch_all(audit.store().pool())
    .await
    .map_err(|error| ApiError::storage(&error))?;
    Ok(Json(events))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use trio_core::{
        Schema, Store,
        testing::{TestDatabase, administrator, service},
    };

    use super::*;

    async fn audited() -> (TestDatabase, Store, Audit) {
        let database = TestDatabase::new().await;
        let store = database.store().await;
        store
            .apply(&[Schema {
                name: SCHEMA_NAME.into(),
                sql: SCHEMA_SQL,
            }])
            .await
            .unwrap();
        let audit = Audit::new(store.clone(), AuditPolicy::for_tests()).unwrap();
        (database, store, audit)
    }

    async fn events(store: &Store) -> Vec<(String, String, Option<String>, String, String, Value)> {
        sqlx::query_as(
            "SELECT actor_id, actor_kind, client_address, action, outcome, detail
             FROM trio_audit.events ORDER BY position",
        )
        .fetch_all(store.pool())
        .await
        .unwrap()
    }

    fn change(action: &str) -> Change<'_> {
        Change {
            action,
            target: Some("ada"),
            detail: json!({"n": 1}),
        }
    }

    #[test]
    fn refusal_details_are_cut_to_fit() {
        let policy = AuditPolicy {
            max_detail_bytes: 64,
            ..AuditPolicy::for_tests()
        };
        let detail = refusal_detail(&policy, "too_long", &"é".repeat(500));
        assert!(detail_bytes(&detail) <= 64, "{detail}");
        assert_eq!(detail["code"], "too_long");
        // The message is cut to the longest that fits: one more character would not.
        let kept = detail["message"].as_str().unwrap().chars().count();
        assert!(kept > 0);
        assert_eq!(detail["message"], json!("é".repeat(kept)));
        let one_more = json!({"code": "too_long", "message": "é".repeat(kept + 1)});
        assert!(detail_bytes(&one_more) > 64);
        let small = refusal_detail(&policy, "off", "Off.");
        assert_eq!(small, json!({"code": "off", "message": "Off."}));
        // A code too long for even an empty message is cut too.
        let code = refusal_detail(&policy, &"c".repeat(500), "message");
        assert_eq!(code["message"], "");
        assert!(detail_bytes(&code) == 64, "{code}");
        // The smallest detail a policy may have still records an empty refusal.
        let smallest = AuditPolicy {
            max_detail_bytes: detail_bytes(&json!({"code": "", "message": ""})),
            ..AuditPolicy::for_tests()
        };
        assert_eq!(
            refusal_detail(&smallest, "forbidden", "Refused."),
            json!({"code": "", "message": ""})
        );
    }

    /// A body answering these frames, or errors, with this size hint.
    struct Scripted {
        frames: VecDeque<Result<Frame<Bytes>, axum::Error>>,
        hint: SizeHint,
    }

    impl HttpBody for Scripted {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
            Poll::Ready(self.get_mut().frames.pop_front())
        }

        fn size_hint(&self) -> SizeHint {
            self.hint
        }
    }

    fn scripted(parts: Vec<Result<&'static str, &'static str>>, hint: u64) -> Body {
        Body::new(Scripted {
            frames: parts
                .into_iter()
                .map(|part| {
                    part.map(|data| Frame::data(Bytes::from_static(data.as_bytes())))
                        .map_err(axum::Error::new)
                })
                .collect(),
            hint: SizeHint::with_exact(hint),
        })
    }

    /// Everything a body answers: its data, and the error it ends with, if any.
    async fn drain(mut body: Body) -> (String, Option<String>) {
        let mut data = Vec::new();
        while let Some(frame) =
            std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await
        {
            match frame {
                Ok(frame) => data.extend_from_slice(frame.data_ref().unwrap()),
                Err(error) => return (String::from_utf8(data).unwrap(), Some(error.to_string())),
            }
        }
        (String::from_utf8(data).unwrap(), None)
    }

    #[tokio::test]
    async fn reading_a_refusal_leaves_its_body_as_it_was() {
        let envelope = r#"{"error": {"code": "no", "message": "No."}}"#;
        // A whole body is read, and answered again.
        let (read, body) = read_refusal(Body::from(envelope), 1_000).await;
        assert_eq!(read["error"]["code"], "no");
        assert_eq!(body.size_hint().exact(), Some(envelope.len() as u64));
        assert_eq!(drain(body).await, (envelope.to_owned(), None));
        // A body that fails while it is read answers what came before, then the failure.
        let failing = scripted(vec![Ok(r#"{"error": "#), Err("connection reset")], 40);
        let (read, body) = read_refusal(failing, 1_000).await;
        assert_eq!(read, Value::Null);
        assert_eq!(
            drain(body).await,
            (
                r#"{"error": "#.to_owned(),
                Some("connection reset".to_owned())
            )
        );
        // A body larger than its size hint said is read only up to the cap, and the
        // rest still follows.
        let lying = scripted(vec![Ok("0123456789"), Ok("abcdefghij"), Ok("tail")], 5);
        let (read, body) = read_refusal(lying, 8).await;
        assert_eq!(read, Value::Null);
        assert_eq!(
            drain(body).await,
            ("0123456789abcdefghijtail".to_owned(), None)
        );
        // A body that may be larger than the cap passes through unread.
        let (read, body) = read_refusal(Body::from(envelope), 10).await;
        assert_eq!(read, Value::Null);
        assert_eq!(drain(body).await, (envelope.to_owned(), None));
    }

    #[test]
    fn truncation_keeps_whole_characters() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc");
        assert_eq!(truncate("äöüß", 2), "äö");
        assert_eq!(truncate("", 0), "");
    }

    #[tokio::test]
    async fn events_live_and_die_with_the_callers_transaction() {
        let (_database, store, audit) = audited().await;
        let ada = administrator("ada");
        let mut transaction = store.pool().begin().await.unwrap();
        audit
            .record(&mut transaction, &ada, None, change("test.rolled_back"))
            .await
            .unwrap();
        transaction.rollback().await.unwrap();
        assert!(events(&store).await.is_empty());

        let address = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
        let mut transaction = store.pool().begin().await.unwrap();
        audit
            .record(&mut transaction, &ada, address, change("test.committed"))
            .await
            .unwrap();
        transaction.commit().await.unwrap();
        assert_eq!(
            events(&store).await,
            vec![(
                "ada".into(),
                "person".into(),
                Some("10.0.0.7".into()),
                "test.committed".into(),
                "changed".into(),
                json!({"n": 1})
            )]
        );
    }

    #[tokio::test]
    async fn refusals_are_recorded_on_their_own_and_failures_are_swallowed() {
        let (_database, store, audit) = audited().await;
        let refusal = Refusal {
            action: "POST /api/v1/sales/orders",
            target: None,
            code: "module_switched_off",
            message: "Off.",
        };
        audit.record_refusal(&service("robot"), None, refusal).await;
        let found = events(&store).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "service:robot");
        assert_eq!(found[0].1, "service");
        assert_eq!(found[0].4, "refused");
        assert_eq!(
            found[0].5,
            json!({"code": "module_switched_off", "message": "Off."})
        );

        // Without the table the refusal is logged and the caller carries on.
        sqlx::query("DROP SCHEMA trio_audit CASCADE")
            .execute(store.pool())
            .await
            .unwrap();
        audit.record_refusal(&service("robot"), None, refusal).await;
    }

    #[tokio::test]
    async fn events_cannot_be_changed_or_removed() {
        let (_database, store, audit) = audited().await;
        let mut connection = store.pool().acquire().await.unwrap();
        audit
            .record(
                &mut connection,
                &administrator("ada"),
                None,
                change("test.kept"),
            )
            .await
            .unwrap();
        for statement in [
            "UPDATE trio_audit.events SET action = 'forged'",
            "DELETE FROM trio_audit.events",
            "TRUNCATE trio_audit.events",
        ] {
            let error = sqlx::query(statement)
                .execute(store.pool())
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("append-only"),
                "{statement}: {error}"
            );
        }
        assert_eq!(events(&store).await.len(), 1);
    }

    #[tokio::test]
    async fn malformed_changes_are_refused() {
        let (_database, store, audit) = audited().await;
        let ada = administrator("ada");
        let long = "a".repeat(201);
        let policy = AuditPolicy::for_tests();
        let big = json!({"text": "x".repeat(policy.max_detail_bytes)});
        let long_target = "t".repeat(policy.max_target_chars + 1);
        for bad in [
            change(""),
            change(&long),
            change("line\nbreak"),
            Change {
                detail: json!([1]),
                ..change("test.array")
            },
            Change {
                detail: big,
                ..change("test.big")
            },
            Change {
                target: Some(""),
                ..change("test.empty_target")
            },
            Change {
                target: Some(&long_target),
                ..change("test.long_target")
            },
        ] {
            let mut connection = store.pool().acquire().await.unwrap();
            let error = audit
                .record(&mut connection, &ada, None, bad.clone())
                .await
                .unwrap_err();
            assert!(
                matches!(error, sqlx::Error::InvalidArgument(_)),
                "{bad:?}: {error}"
            );
        }
        assert!(events(&store).await.is_empty());

        // The longest target and the largest detail are kept.
        let longest_target = "t".repeat(policy.max_target_chars);
        let largest =
            json!({"text": "x".repeat(policy.max_detail_bytes - r#"{"text": ""}"#.len())});
        assert_eq!(detail_bytes(&largest), policy.max_detail_bytes);
        assert_eq!(
            detail_bytes(&json!({"a": [1, {"b": null}], "c": "d"})),
            r#"{"a": [1, {"b": null}], "c": "d"}"#.len()
        );
        let mut connection = store.pool().acquire().await.unwrap();
        audit
            .record(
                &mut connection,
                &ada,
                None,
                Change {
                    target: Some(&longest_target),
                    detail: largest,
                    ..change("test.limits")
                },
            )
            .await
            .unwrap();
        assert_eq!(events(&store).await.len(), 1);
    }
}
