//! The guard's settings, switches, and lockdown in PostgreSQL, in schema `trio_guard`.

use trio_core::{Schema, StorageFuture, Transaction};
use trio_guard::{GuardStore, Settings, StoredLockdown, StoredSettings, StoredSwitch, SwitchState};

use crate::{GUARD_SCHEMA, Postgres, connection, failed, utc};

/// A limit as the schema's integer columns keep it. Values above the column's range are
/// kept as its largest, which every policy refuses on the next read.
fn signed(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

const SETTINGS_COLUMNS: &str = concat!(
    "protection, requests_per_minute, request_timeout_seconds, refusal_wait_seconds, ",
    utc!("changed_at"),
    " AS changed_at, changed_by"
);

type SettingsRow = (String, i32, i32, i32, String, String);

fn settings_from(row: SettingsRow) -> StoredSettings {
    let (protection, per_minute, timeout, refusal_wait, changed_at, changed_by) = row;
    StoredSettings {
        protection,
        requests_per_minute: per_minute.into(),
        request_timeout_seconds: timeout.into(),
        refusal_wait_seconds: refusal_wait.into(),
        changed_at,
        changed_by,
    }
}

const SWITCH_COLUMNS: &str = concat!(
    "module_id, state, reason, ",
    utc!("changed_at"),
    " AS changed_at, changed_by"
);

type SwitchRow = (String, String, String, String, String);

fn switch_from((module_id, state, reason, changed_at, changed_by): SwitchRow) -> StoredSwitch {
    StoredSwitch {
        module_id,
        state: SwitchState::parse(&state),
        reason,
        changed_at,
        changed_by,
    }
}

const LOCKDOWN_COLUMNS: &str = concat!(
    "state, reason, ",
    utc!("changed_at"),
    " AS changed_at, changed_by"
);

type LockdownRow = (String, String, String, String);

fn lockdown_from((state, reason, changed_at, changed_by): LockdownRow) -> StoredLockdown {
    StoredLockdown {
        state: SwitchState::parse(&state),
        reason,
        changed_at,
        changed_by,
    }
}

impl GuardStore for Postgres {
    fn schema(&self) -> Option<Schema> {
        Some(Schema {
            name: GUARD_SCHEMA.to_owned(),
            sql: Some(include_str!("../sql/guard.sql")),
            tables: &[],
        })
    }

    fn prepare<'a>(
        &'a self,
        initial: Option<&'a Settings>,
        lockdown: bool,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            if lockdown {
                // Off, as `trio`, by the table's defaults.
                sqlx::query(
                    "INSERT INTO trio_guard.lockdown DEFAULT VALUES
                     ON CONFLICT (singleton) DO NOTHING",
                )
                .execute(&self.pool)
                .await
                .map_err(failed)?;
            }
            let Some(initial) = initial else {
                return Ok(());
            };
            sqlx::query(
                "INSERT INTO trio_guard.settings
                     (protection, requests_per_minute, request_timeout_seconds,
                      refusal_wait_seconds, changed_by)
                 VALUES ($1, $2, $3, $4, 'trio')
                 ON CONFLICT (singleton) DO NOTHING",
            )
            .bind(initial.protection.as_str())
            .bind(signed(initial.requests_per_minute))
            .bind(signed(initial.request_timeout_seconds))
            .bind(signed(initial.refusal_wait_seconds))
            .execute(&self.pool)
            .await
            .map_err(failed)?;
            Ok(())
        })
    }

    fn settings(&self) -> StorageFuture<'_, Option<StoredSettings>> {
        Box::pin(async move {
            let row: Option<SettingsRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SETTINGS_COLUMNS} FROM trio_guard.settings"
            )))
            .fetch_optional(&self.pool)
            .await
            .map_err(failed)?;
            Ok(row.map(settings_from))
        })
    }

    fn put_settings<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        settings: &'a Settings,
        by: &'a str,
    ) -> StorageFuture<'a, StoredSettings> {
        Box::pin(async move {
            let row: SettingsRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "INSERT INTO trio_guard.settings
                     (protection, requests_per_minute, request_timeout_seconds,
                      refusal_wait_seconds, changed_by)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (singleton) DO UPDATE
                 SET protection = excluded.protection,
                     requests_per_minute = excluded.requests_per_minute,
                     request_timeout_seconds = excluded.request_timeout_seconds,
                     refusal_wait_seconds = excluded.refusal_wait_seconds,
                     changed_at = now(), changed_by = excluded.changed_by
                 RETURNING {SETTINGS_COLUMNS}"
            )))
            .bind(settings.protection.as_str())
            .bind(signed(settings.requests_per_minute))
            .bind(signed(settings.request_timeout_seconds))
            .bind(signed(settings.refusal_wait_seconds))
            .bind(by)
            .fetch_one(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(settings_from(row))
        })
    }

    fn switches(&self) -> StorageFuture<'_, Vec<StoredSwitch>> {
        Box::pin(async move {
            let rows: Vec<SwitchRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SWITCH_COLUMNS} FROM trio_guard.switches ORDER BY module_id"
            )))
            .fetch_all(&self.pool)
            .await
            .map_err(failed)?;
            Ok(rows.into_iter().map(switch_from).collect())
        })
    }

    fn put_switch<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        module_id: &'a str,
        state: SwitchState,
        reason: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, StoredSwitch> {
        Box::pin(async move {
            let row: SwitchRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "INSERT INTO trio_guard.switches (module_id, state, reason, changed_by)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (module_id) DO UPDATE
                 SET state = excluded.state, reason = excluded.reason,
                     changed_at = now(), changed_by = excluded.changed_by
                 RETURNING {SWITCH_COLUMNS}"
            )))
            .bind(module_id)
            .bind(state.as_str())
            .bind(reason)
            .bind(by)
            .fetch_one(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(switch_from(row))
        })
    }

    fn lockdown(&self) -> StorageFuture<'_, StoredLockdown> {
        Box::pin(async move {
            let row: LockdownRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {LOCKDOWN_COLUMNS} FROM trio_guard.lockdown"
            )))
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
            Ok(lockdown_from(row))
        })
    }

    fn put_lockdown<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        state: SwitchState,
        reason: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, StoredLockdown> {
        Box::pin(async move {
            let row: LockdownRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "UPDATE trio_guard.lockdown
                 SET state = $1, reason = $2, changed_at = now(), changed_by = $3
                 RETURNING {LOCKDOWN_COLUMNS}"
            )))
            .bind(state.as_str())
            .bind(reason)
            .bind(by)
            .fetch_one(connection(transaction)?)
            .await
            .map_err(failed)?;
            Ok(lockdown_from(row))
        })
    }
}
