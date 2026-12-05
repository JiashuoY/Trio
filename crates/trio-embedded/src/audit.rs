//! The audit trail's events, in table `trio_audit.events`, keyed by position. The
//! adapter only ever appends to it.

use redb::{ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use trio_audit::{AuditStore, Event, EventQuery, Outcome, StoredEvent};
use trio_core::{ActorKind, Schema, StorageError, StorageFuture, Transaction, utc_text};

use crate::{Embedded, failed, now, writing};

pub(crate) const EVENTS: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("trio_audit.events");

/// An event as kept.
#[derive(Serialize, Deserialize)]
pub(crate) struct EventRecord {
    occurred_at: i64,
    actor_id: String,
    actor_kind: String,
    client_address: Option<String>,
    action: String,
    target: Option<String>,
    outcome: String,
    detail: Value,
}

impl EventRecord {
    fn into_event(self, position: u64) -> Result<StoredEvent, StorageError> {
        let unreadable = |what: &str| {
            StorageError::Invalid(format!("audit event {position} has an unreadable {what}"))
        };
        Ok(StoredEvent {
            position: i64::try_from(position).map_err(|_| unreadable("position"))?,
            occurred_at: utc_text(self.occurred_at),
            actor_kind: trio_audit::parse_actor_kind(&self.actor_kind)
                .ok_or_else(|| unreadable("actor kind"))?,
            outcome: Outcome::parse(&self.outcome).ok_or_else(|| unreadable("outcome"))?,
            actor_id: self.actor_id,
            client_address: self.client_address,
            action: self.action,
            target: self.target,
            detail: self.detail,
        })
    }

    fn matches(&self, query: &EventQuery) -> bool {
        query
            .actor_id
            .as_ref()
            .is_none_or(|id| *id == self.actor_id)
            && query
                .target
                .as_ref()
                .is_none_or(|target| self.target.as_ref() == Some(target))
            && query
                .action
                .as_ref()
                .is_none_or(|action| *action == self.action)
            && query
                .outcome
                .is_none_or(|outcome| outcome.as_str() == self.outcome)
    }
}

fn kind_text(kind: ActorKind) -> String {
    trio_audit::actor_kind_text(kind).to_owned()
}

impl AuditStore for Embedded {
    fn schema(&self) -> Option<Schema> {
        None
    }

    fn append<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        event: &'a Event,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            if !event.detail.is_object() {
                return Err(StorageError::Invalid(
                    "an audit event's detail must be a JSON object".to_owned(),
                ));
            }
            let record = EventRecord {
                occurred_at: now(),
                actor_id: event.actor_id.clone(),
                actor_kind: kind_text(event.actor_kind),
                client_address: event.client_address.map(|address| address.to_string()),
                action: event.action.clone(),
                target: event.target.clone(),
                outcome: event.outcome.as_str().to_owned(),
                detail: event.detail.clone(),
            };
            let bytes = crate::encode(&record)?;
            let transaction = writing(transaction)?;
            let mut events = transaction.inner.open_table(EVENTS).map_err(failed)?;
            let position = match events.last().map_err(failed)? {
                Some((last, _)) => last.value() + 1,
                None => 1,
            };
            events.insert(position, bytes.as_slice()).map_err(failed)?;
            Ok(())
        })
    }

    fn events<'a>(&'a self, query: &'a EventQuery) -> StorageFuture<'a, Vec<StoredEvent>> {
        Box::pin(async move {
            let read = self.read()?;
            let events = match read.inner.open_table(EVENTS) {
                Ok(events) => events,
                Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
                Err(error) => return Err(failed(error)),
            };
            let before = match query.before {
                Some(before) => u64::try_from(before).unwrap_or(0),
                None => u64::MAX,
            };
            let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
            let mut found = Vec::new();
            for entry in events.range(..before).map_err(failed)?.rev() {
                if found.len() >= limit {
                    break;
                }
                let (position, bytes) = entry.map_err(failed)?;
                let position = position.value();
                let record: EventRecord =
                    crate::decode("trio_audit.events", &position.to_string(), bytes.value())?;
                if record.matches(query) {
                    found.push(record.into_event(position)?);
                }
            }
            Ok(found)
        })
    }
}
