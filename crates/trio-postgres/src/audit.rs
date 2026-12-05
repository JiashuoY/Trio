//! The audit trail's events in PostgreSQL, in schema `trio_audit`. Triggers keep the
//! events append-only.

use serde_json::Value;
use trio_audit::{AuditStore, Event, EventQuery, Outcome, StoredEvent};
use trio_core::{Schema, StorageError, StorageFuture, Transaction};

use crate::{AUDIT_SCHEMA, Postgres, connection, failed, utc};

#[derive(sqlx::FromRow)]
struct Row {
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

impl Row {
    fn into_event(self) -> Result<StoredEvent, StorageError> {
        let unreadable = |what: &str| {
            StorageError::Invalid(format!(
                "audit event {} has an unreadable {what}",
                self.position
            ))
        };
        Ok(StoredEvent {
            actor_kind: trio_audit::parse_actor_kind(&self.actor_kind)
                .ok_or_else(|| unreadable("actor kind"))?,
            outcome: Outcome::parse(&self.outcome).ok_or_else(|| unreadable("outcome"))?,
            position: self.position,
            occurred_at: self.occurred_at,
            actor_id: self.actor_id,
            client_address: self.client_address,
            action: self.action,
            target: self.target,
            detail: self.detail,
        })
    }
}

impl AuditStore for Postgres {
    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: AUDIT_SCHEMA.to_owned(),
            sql: Some(include_str!("../sql/audit.sql")),
            tables: &[],
        })
    }

    fn append<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        event: &'a Event,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO trio_audit.events
                     (actor_id, actor_kind, client_address, action, target, outcome, detail)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&event.actor_id)
            .bind(trio_audit::actor_kind_text(event.actor_kind))
            .bind(event.client_address.map(|address| address.to_string()))
            .bind(&event.action)
            .bind(&event.target)
            .bind(event.outcome.as_str())
            .bind(&event.detail)
            .execute(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(())
        })
    }

    fn events<'a>(&'a self, query: &'a EventQuery) -> StorageFuture<'a, Vec<StoredEvent>> {
        Box::pin(async move {
            let rows = sqlx::query_as::<_, Row>(concat!(
                "SELECT position, ",
                utc!("occurred_at"),
                " AS occurred_at,
                        actor_id, actor_kind, client_address, action, target, outcome, detail
                 FROM trio_audit.events
                 WHERE ($1::text IS NULL OR actor_id = $1)
                   AND ($2::text IS NULL OR target = $2)
                   AND ($3::text IS NULL OR action = $3)
                   AND ($4::text IS NULL OR outcome = $4)
                   AND ($5::bigint IS NULL OR position < $5)
                 ORDER BY position DESC
                 LIMIT $6"
            ))
            .bind(&query.actor_id)
            .bind(&query.target)
            .bind(&query.action)
            .bind(query.outcome.map(Outcome::as_str))
            .bind(query.before)
            .bind(i64::from(query.limit))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)?;
            rows.into_iter().map(Row::into_event).collect()
        })
    }
}
