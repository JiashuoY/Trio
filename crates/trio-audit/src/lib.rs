//! The audit trail, a hardening option around Trio's core: append-only events that say
//! who changed or was refused what, when, and from which client address.
//!
//! A change is recorded with [`Audit::record`] inside the transaction that makes it, so
//! a rollback discards the event with the change. A refusal is recorded with
//! [`Audit::record_refusal`] on its own, since nothing was changed. Events can only be
//! appended: the [`AuditStore`] every storage adapter implements has no way to change
//! or remove one.
//!
//! The [`Audit`] component brings a layer that records every change an actor was
//! refused with 403, and the administrators' read endpoint
//! `GET /api/v1/trio/audit/events`. Every request carries the [`Audit`], so handlers
//! take it as an extractor.
//!
//! The audit trail is an option, off unless the application turns it on with its
//! [`AuditPolicy`], which gives its size caps; Trio holds no values of its own. With it
//! off, [`Audit::off`] stands in: handlers record their changes the same way, and
//! nothing is kept, refused requests are not recorded, and there is no read endpoint.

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
use trio_core::{
    Actor, ActorKind, ApiError, Catalog, Component, Localizer, Reason, Schema, Stage, StorageError,
    StorageFuture, Store, Transaction, client_address,
};

mod policy;

pub use policy::{AuditPolicy, widest_text};

/// The longest action name, in characters.
pub const MAX_ACTION_CHARS: usize = 200;

/// The path administrators read the audit trail at.
pub const EVENTS_PATH: &str = "/api/v1/trio/audit/events";

/// Where the audit trail keeps its events: each storage adapter implements it. Events
/// are only ever appended; there is no way to change or remove one.
pub trait AuditStore: Send + Sync + 'static {
    /// The schema the adapter keeps the events in, prepared at start with the others,
    /// if the adapter keeps schemas.
    fn schema(&self) -> Option<Schema>;

    /// Appends an event in `transaction`, at the next position, stamped with the
    /// storage's current time.
    fn append<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        event: &'a Event,
    ) -> StorageFuture<'a, ()>;

    /// The events `query` asks for, newest first.
    fn events<'a>(&'a self, query: &'a EventQuery) -> StorageFuture<'a, Vec<StoredEvent>>;
}

/// Whether an event records a change or a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Something was changed.
    Changed,
    /// A change was refused.
    Refused,
}

impl Outcome {
    /// `changed` or `refused`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Refused => "refused",
        }
    }

    /// The outcome `text` names, if any.
    pub fn parse(text: &str) -> Option<Outcome> {
        match text {
            "changed" => Some(Self::Changed),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

/// An event to append, already checked against the audit policy.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Who acted.
    pub actor_id: String,
    /// Whether a person or a program acted.
    pub actor_kind: ActorKind,
    /// The client address the request came from, if known.
    pub client_address: Option<IpAddr>,
    /// What was done.
    pub action: String,
    /// What it was done to.
    pub target: Option<String>,
    /// Whether it was done or refused.
    pub outcome: Outcome,
    /// A JSON object with the particulars.
    pub detail: Value,
}

/// An event as kept, with its position and time.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StoredEvent {
    /// The event's place in the trail, counting up from 1.
    pub position: i64,
    /// When it was appended, in UTC with milliseconds, such as
    /// `2026-12-05T10:00:00.000Z`.
    pub occurred_at: String,
    /// Who acted.
    pub actor_id: String,
    /// Whether a person or a program acted.
    pub actor_kind: ActorKind,
    /// The client address the request came from, if known.
    pub client_address: Option<String>,
    /// What was done.
    pub action: String,
    /// What it was done to.
    pub target: Option<String>,
    /// Whether it was done or refused.
    pub outcome: Outcome,
    /// A JSON object with the particulars.
    pub detail: Value,
}

/// Which events a read returns: those matching every filter given, before a position,
/// newest first, at most `limit`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventQuery {
    /// Only events of this actor.
    pub actor_id: Option<String>,
    /// Only events with this target.
    pub target: Option<String>,
    /// Only events with this action.
    pub action: Option<String>,
    /// Only events with this outcome.
    pub outcome: Option<Outcome>,
    /// Only events before this position.
    pub before: Option<i64>,
    /// The most events returned.
    pub limit: u32,
}

/// The kind an actor is stored as: `person` or `service`.
pub fn actor_kind_text(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Person => "person",
        ActorKind::Service => "service",
    }
}

/// The actor kind `text` names, if any.
pub fn parse_actor_kind(text: &str) -> Option<ActorKind> {
    match text {
        "person" => Some(ActorKind::Person),
        "service" => Some(ActorKind::Service),
        _ => None,
    }
}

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
    /// The message key the caller received, if the answer named one.
    pub key: Option<&'a str>,
    /// The error message the caller received.
    pub message: &'a str,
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

/// The event a change makes under `policy`, or why it cannot be recorded.
fn event(
    policy: &AuditPolicy,
    actor: &Actor,
    client_address: Option<IpAddr>,
    outcome: Outcome,
    change: Change<'_>,
) -> Result<Event, StorageError> {
    check(policy, &change).map_err(StorageError::Invalid)?;
    Ok(Event {
        actor_id: actor.id.clone(),
        actor_kind: actor.kind,
        client_address,
        action: change.action.to_owned(),
        target: change.target.map(str::to_owned),
        outcome,
        detail: change.detail,
    })
}

/// The code and message recorded for a refusal whose body names none.
const FALLBACK_CODE: &str = "forbidden";
const FALLBACK_MESSAGE: &str = "Refused.";

/// The detail of a refusal: its code, its key when the answer named one, and its
/// message. When they do not fit the policy's largest detail, they are cut in this
/// order: the message to the longest that fits; then, when even an empty message leaves
/// no room, the key; then, when even an empty key leaves none, the code.
/// [`AuditPolicy::validate`] makes sure an empty code, key, and message always fit.
fn refusal_detail(policy: &AuditPolicy, code: &str, key: Option<&str>, message: &str) -> Value {
    let detail = |code: &str, shown_key: &str, message: &str| match key {
        Some(_) => json!({"code": code, "key": shown_key, "message": message}),
        None => json!({"code": code, "message": message}),
    };
    // Without a key, the key is empty and left out.
    let key_text = key.unwrap_or_default();
    let fits = |code: &str, key: &str, message: &str| {
        detail_bytes(&detail(code, key, message)) <= policy.max_detail_bytes
    };
    if fits(code, key_text, message) {
        return detail(code, key_text, message);
    }
    if fits(code, key_text, "") {
        let chars = longest_fitting(message, |cut| fits(code, key_text, cut));
        return detail(code, key_text, truncate(message, chars));
    }
    if fits(code, "", "") {
        let chars = longest_fitting(key_text, |cut| fits(code, cut, ""));
        return detail(code, truncate(key_text, chars), "");
    }
    let chars = longest_fitting(code, |cut| fits(cut, "", ""));
    detail(truncate(code, chars), "", "")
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

/// The audit trail as a component, and the handle that records changes and refusals in
/// it; or, with the trail off, a stand-in that records nothing.
#[derive(Clone)]
pub struct Audit {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    store: Store,
    events: Arc<dyn AuditStore>,
    policy: AuditPolicy,
}

impl Audit {
    /// The audit trail kept in `events`, in the storage `store` opens transactions on,
    /// bounded by `policy`. Refuses a policy that does not hold together.
    pub fn new(
        store: Store,
        events: Arc<dyn AuditStore>,
        policy: AuditPolicy,
    ) -> Result<Audit, String> {
        policy.validate()?;
        Ok(Audit {
            inner: Some(Arc::new(Inner {
                store,
                events,
                policy,
            })),
        })
    }

    /// The audit trail switched off: it records nothing, keeps no records, and serves no
    /// endpoint, so handlers record their changes the same way either way.
    pub fn off() -> Audit {
        Audit { inner: None }
    }

    /// The policy the audit trail keeps to; `None` with the trail off.
    pub fn policy(&self) -> Option<&AuditPolicy> {
        self.inner.as_ref().map(|inner| &inner.policy)
    }

    /// Where the events are kept; `None` with the trail off.
    pub fn store(&self) -> Option<&dyn AuditStore> {
        self.inner.as_ref().map(|inner| &*inner.events)
    }

    /// Records a change in the caller's transaction, so a rollback discards the event
    /// with the change. A change outside the policy's caps is refused with
    /// [`StorageError::Invalid`].
    pub async fn record(
        &self,
        transaction: &mut dyn Transaction,
        actor: &Actor,
        client_address: Option<IpAddr>,
        change: Change<'_>,
    ) -> Result<(), StorageError> {
        let Some(inner) = &self.inner else {
            return Ok(());
        };
        let event = event(
            &inner.policy,
            actor,
            client_address,
            Outcome::Changed,
            change,
        )?;
        inner.events.append(transaction, &event).await
    }

    /// Records a refused request on its own, with the error code, the key when it has
    /// one, and the message as detail. A failure is logged and otherwise ignored: the caller has already been
    /// refused.
    pub async fn record_refusal(
        &self,
        actor: &Actor,
        client_address: Option<IpAddr>,
        refusal: Refusal<'_>,
    ) {
        let Some(inner) = &self.inner else {
            return;
        };
        let policy = &inner.policy;
        // Cut what a refusal names to the limits, so that a long path or message still
        // leaves a record.
        let change = Change {
            action: truncate(refusal.action, MAX_ACTION_CHARS),
            target: refusal
                .target
                .map(|target| truncate(target, policy.max_target_chars)),
            detail: refusal_detail(policy, refusal.code, refusal.key, refusal.message),
        };
        let recorded = async {
            let event = event(policy, actor, client_address, Outcome::Refused, change)?;
            let mut transaction = inner.store.begin().await?;
            inner.events.append(&mut *transaction, &event).await?;
            transaction.commit().await
        };
        if let Err(error) = recorded.await {
            tracing::error!(%error, action = refusal.action, "could not record a refusal");
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Audit {
    type Rejection = ApiError;

    /// The audit trail, or its stand-in, attached to the request; 500 for a service
    /// built without either.
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Audit>().cloned().ok_or_else(|| {
            tracing::error!("a handler asked for the audit trail, but the service has none");
            ApiError::refused(Reason::Internal)
        })
    }
}

impl Component for Audit {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn schema(&self) -> Option<Schema> {
        self.store().and_then(AuditStore::schema)
    }

    fn paths(&self) -> &'static [&'static str] {
        if self.inner.is_some() {
            &["/api/v1/trio/audit"]
        } else {
            &[]
        }
    }

    fn stages(&self) -> &'static [Stage] {
        &[Stage::Refusals]
    }

    fn routes(&self, _catalog: Catalog) -> Router {
        if self.inner.is_none() {
            return Router::new();
        }
        Router::new()
            .route(EVENTS_PATH, get(list_events))
            .with_state(self.clone())
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        if stage != Stage::Refusals {
            return router;
        }
        // Every route sits inside this layer, so every handler can take the audit trail
        // as an extractor.
        let router = if self.inner.is_some() {
            router.layer(middleware::from_fn_with_state(
                self.clone(),
                record_refusals,
            ))
        } else {
            router
        };
        router.layer(Extension(self.clone()))
    }
}

/// Records each change an actor's request was refused with 403, wherever inside this
/// layer the refusal came from. Reads, anonymous requests and every other status pass
/// through untouched; failing to record, or to read the body, leaves the response as it
/// was.
///
/// The error is read from the response's extensions first, where [`ApiError`] keeps
/// itself, and recorded in the profile's words when the request carries a
/// [`Localizer`], as a service built from a profile does: this layer sits inside the one
/// that localizes the answer, so it records what the caller is shown. A response
/// without the error, such as a 403 an application writes by hand, has its body read,
/// up to [`AuditPolicy::max_refusal_body_bytes`], for the code, the key, and the
/// message of its envelope.
async fn record_refusals(State(audit): State<Audit>, request: Request, next: Next) -> Response {
    let Some(max_refusal_body_bytes) = audit.policy().map(|policy| policy.max_refusal_body_bytes)
    else {
        return next.run(request).await;
    };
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
    let localizer = request.extensions().get::<Arc<Localizer>>().cloned();
    let response = next.run(request).await;
    if response.status() != StatusCode::FORBIDDEN {
        return response;
    }
    if let Some(error) = response.extensions().get::<ApiError>() {
        let error = match &localizer {
            Some(localizer) => localizer.localize(error),
            None => error.clone(),
        };
        audit
            .record_refusal(
                &actor,
                address,
                Refusal {
                    action: &action,
                    target: None,
                    code: error.code,
                    key: Some(&error.key),
                    message: &error.message,
                },
            )
            .await;
        return response;
    }
    let (parts, body) = response.into_parts();
    let (envelope, body) = read_refusal(body, max_refusal_body_bytes).await;
    let code = envelope["error"]["code"].as_str().unwrap_or(FALLBACK_CODE);
    let key = envelope["error"]["key"].as_str();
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
                key,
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

/// Lists events newest first, for administrators.
async fn list_events(
    actor: Actor,
    State(audit): State<Audit>,
    query: Result<Query<EventFilter>, QueryRejection>,
) -> Result<Json<Vec<StoredEvent>>, ApiError> {
    actor.require_administrator()?;
    let Query(filter) = query.map_err(|rejection| {
        ApiError::refused(Reason::InvalidQuery).with("detail", rejection.body_text())
    })?;
    if filter.before.is_some_and(|before| before < 1) {
        return Err(ApiError::refused(Reason::QueryBeforeTooSmall));
    }
    let events_per_read = audit
        .policy()
        .ok_or_else(|| ApiError::refused(Reason::Internal))?
        .events_per_read;
    let limit = filter.limit.unwrap_or(i64::from(events_per_read));
    let Some(limit) = u32::try_from(limit)
        .ok()
        .filter(|limit| (1..=events_per_read).contains(limit))
    else {
        return Err(ApiError::refused(Reason::QueryLimitOutOfRange).with("max", events_per_read));
    };
    let events = audit
        .store()
        .ok_or_else(|| ApiError::refused(Reason::Internal))?
        .events(&EventQuery {
            actor_id: filter.actor_id,
            target: filter.target,
            action: filter.action,
            outcome: filter.outcome,
            before: filter.before,
            limit,
        })
        .await
        .map_err(ApiError::storage)?;
    Ok(Json(events))
}

#[cfg(test)]
mod tests {
    use trio_core::testing::administrator;

    use super::*;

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
        let detail = refusal_detail(&policy, "too_long", None, &"é".repeat(500));
        assert!(detail_bytes(&detail) <= 64, "{detail}");
        assert_eq!(detail["code"], "too_long");
        // The message is cut to the longest that fits: one more character would not.
        let kept = detail["message"].as_str().unwrap().chars().count();
        assert!(kept > 0);
        assert_eq!(detail["message"], json!("é".repeat(kept)));
        let one_more = json!({"code": "too_long", "message": "é".repeat(kept + 1)});
        assert!(detail_bytes(&one_more) > 64);
        let small = refusal_detail(&policy, "off", None, "Off.");
        assert_eq!(small, json!({"code": "off", "message": "Off."}));
        let keyed = refusal_detail(&policy, "off", Some("greetings.off"), "Off.");
        assert_eq!(
            keyed,
            json!({"code": "off", "key": "greetings.off", "message": "Off."})
        );
        // A code too long for even an empty message is cut too.
        let code = refusal_detail(&policy, &"c".repeat(500), None, "message");
        assert_eq!(code["message"], "");
        assert!(detail_bytes(&code) == 64, "{code}");
        // The smallest detail a policy may have still records an empty refusal.
        let empty = json!({"code": "", "key": "", "message": ""});
        let smallest = AuditPolicy {
            max_detail_bytes: detail_bytes(&empty),
            ..AuditPolicy::for_tests()
        };
        assert_eq!(
            refusal_detail(&smallest, "forbidden", Some("test.refused"), "Refused."),
            empty
        );
    }

    #[test]
    fn refusal_details_cut_the_message_then_the_key_then_the_code() {
        let policy = AuditPolicy {
            max_detail_bytes: 64,
            ..AuditPolicy::for_tests()
        };
        let base = detail_bytes(&json!({"code": "", "key": "", "message": ""}));
        let room = 64 - base;
        // Code and key fit with room to spare: only the message is cut.
        let detail = refusal_detail(&policy, "code", Some("made.up"), &"m".repeat(100));
        assert_eq!(detail["code"], "code");
        assert_eq!(detail["key"], "made.up");
        assert_eq!(
            detail["message"],
            "m".repeat(room - "code".len() - "made.up".len())
        );
        // A key too long for even an empty message is cut next, keeping the code.
        let detail = refusal_detail(&policy, "code", Some(&"k".repeat(100)), "message");
        assert_eq!(detail["code"], "code");
        assert_eq!(detail["key"], "k".repeat(room - "code".len()));
        assert_eq!(detail["message"], "");
        // A code too long for even an empty key and message is cut last.
        let detail = refusal_detail(&policy, &"c".repeat(100), Some("made.up"), "message");
        assert_eq!(
            detail,
            json!({"code": "c".repeat(room), "key": "", "message": ""})
        );
        assert_eq!(detail_bytes(&detail), 64);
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

    #[test]
    fn malformed_changes_are_refused() {
        let ada = administrator("ada");
        let long = "a".repeat(MAX_ACTION_CHARS + 1);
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
            let error = event(&policy, &ada, None, Outcome::Changed, bad.clone()).unwrap_err();
            assert!(
                matches!(error, StorageError::Invalid(_)),
                "{bad:?}: {error}"
            );
        }

        // The longest target and the largest detail are kept.
        let longest_target = "t".repeat(policy.max_target_chars);
        let largest =
            json!({"text": "x".repeat(policy.max_detail_bytes - r#"{"text": ""}"#.len())});
        assert_eq!(detail_bytes(&largest), policy.max_detail_bytes);
        assert_eq!(
            detail_bytes(&json!({"a": [1, {"b": null}], "c": "d"})),
            r#"{"a": [1, {"b": null}], "c": "d"}"#.len()
        );
        let kept = event(
            &policy,
            &ada,
            None,
            Outcome::Changed,
            Change {
                target: Some(&longest_target),
                detail: largest.clone(),
                ..change("test.limits")
            },
        )
        .unwrap();
        assert_eq!(kept.target.as_deref(), Some(longest_target.as_str()));
        assert_eq!(kept.detail, largest);
        assert_eq!(kept.actor_kind, ActorKind::Person);
    }

    #[test]
    fn outcomes_and_actor_kinds_have_stable_names() {
        for outcome in [Outcome::Changed, Outcome::Refused] {
            assert_eq!(Outcome::parse(outcome.as_str()), Some(outcome));
            assert_eq!(json!(outcome), json!(outcome.as_str()));
        }
        for kind in [ActorKind::Person, ActorKind::Service] {
            assert_eq!(parse_actor_kind(actor_kind_text(kind)), Some(kind));
            assert_eq!(json!(kind), json!(actor_kind_text(kind)));
        }
        assert_eq!(Outcome::parse("maybe"), None);
        assert_eq!(parse_actor_kind("robot"), None);
    }
}
