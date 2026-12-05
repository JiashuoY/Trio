//! The guard's records, in tables whose names start with `trio_guard.`: the request
//! limits, the module switches, and lockdown. Times are kept as milliseconds since 1970.

use serde::{Deserialize, Serialize};
use trio_core::{Schema, StorageError, StorageFuture, Transaction, utc_text};
use trio_guard::{GuardStore, Settings, StoredLockdown, StoredSettings, StoredSwitch, SwitchState};

use crate::{Embedded, JsonTable, now, writing};

/// The request limits, under [`LIMITS_KEY`].
pub(crate) const SETTINGS: JsonTable = JsonTable::new("trio_guard.settings");
pub(crate) const LIMITS_KEY: &str = "limits";
/// Module switches, keyed by module ID. A module without one is on.
pub(crate) const SWITCHES: JsonTable = JsonTable::new("trio_guard.switches");
/// Lockdown, under [`LOCKDOWN_KEY`].
pub(crate) const LOCKDOWN: JsonTable = JsonTable::new("trio_guard.lockdown");
pub(crate) const LOCKDOWN_KEY: &str = "lockdown";

#[derive(Serialize, Deserialize)]
struct SettingsRecord {
    protection: String,
    requests_per_minute: i64,
    request_timeout_seconds: i64,
    refusal_wait_seconds: i64,
    changed_at: i64,
    changed_by: String,
}

impl SettingsRecord {
    fn new(settings: &Settings, by: &str) -> SettingsRecord {
        SettingsRecord {
            protection: settings.protection.as_str().to_owned(),
            requests_per_minute: settings.requests_per_minute.into(),
            request_timeout_seconds: settings.request_timeout_seconds.into(),
            refusal_wait_seconds: settings.refusal_wait_seconds.into(),
            changed_at: now(),
            changed_by: by.to_owned(),
        }
    }

    fn view(self) -> StoredSettings {
        StoredSettings {
            protection: self.protection,
            requests_per_minute: self.requests_per_minute,
            request_timeout_seconds: self.request_timeout_seconds,
            refusal_wait_seconds: self.refusal_wait_seconds,
            changed_at: utc_text(self.changed_at),
            changed_by: self.changed_by,
        }
    }
}

/// A module switch, or lockdown, as kept.
#[derive(Serialize, Deserialize)]
struct SwitchRecord {
    state: SwitchState,
    reason: String,
    changed_at: i64,
    changed_by: String,
}

impl SwitchRecord {
    fn new(state: SwitchState, reason: &str, by: &str) -> SwitchRecord {
        SwitchRecord {
            state,
            reason: reason.to_owned(),
            changed_at: now(),
            changed_by: by.to_owned(),
        }
    }

    fn switch(self, module_id: String) -> StoredSwitch {
        StoredSwitch {
            module_id,
            state: self.state,
            reason: self.reason,
            changed_at: utc_text(self.changed_at),
            changed_by: self.changed_by,
        }
    }

    fn lockdown(self) -> StoredLockdown {
        StoredLockdown {
            state: self.state,
            reason: self.reason,
            changed_at: utc_text(self.changed_at),
            changed_by: self.changed_by,
        }
    }
}

impl GuardStore for Embedded {
    fn schema(&self) -> Option<Schema> {
        None
    }

    fn prepare<'a>(
        &'a self,
        initial: Option<&'a Settings>,
        lockdown: bool,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            if initial.is_none() && !lockdown {
                return Ok(());
            }
            let mut write = self.write().await?;
            if lockdown
                && write
                    .get_from::<SwitchRecord>(LOCKDOWN, LOCKDOWN_KEY)?
                    .is_none()
            {
                let off = SwitchRecord::new(SwitchState::Off, "", "trio");
                write.put_into(LOCKDOWN, LOCKDOWN_KEY, &off)?;
            }
            if let Some(initial) = initial {
                // Read as raw JSON, so kept limits the guard cannot read are kept too.
                if write
                    .get_from::<serde_json::Value>(SETTINGS, LIMITS_KEY)?
                    .is_none()
                {
                    write.put_into(SETTINGS, LIMITS_KEY, &SettingsRecord::new(initial, "trio"))?;
                }
            }
            write.commit().await
        })
    }

    fn settings(&self) -> StorageFuture<'_, Option<StoredSettings>> {
        Box::pin(async move {
            Ok(self
                .read()?
                .get_from::<SettingsRecord>(SETTINGS, LIMITS_KEY)?
                .map(SettingsRecord::view))
        })
    }

    fn put_settings<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        settings: &'a Settings,
        by: &'a str,
    ) -> StorageFuture<'a, StoredSettings> {
        Box::pin(async move {
            let record = SettingsRecord::new(settings, by);
            writing(transaction)?.put_into(SETTINGS, LIMITS_KEY, &record)?;
            Ok(record.view())
        })
    }

    fn switches(&self) -> StorageFuture<'_, Vec<StoredSwitch>> {
        Box::pin(async move {
            Ok(self
                .read()?
                .entries_from::<SwitchRecord>(SWITCHES, "")?
                .into_iter()
                .map(|(module_id, switch)| switch.switch(module_id))
                .collect())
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
            let record = SwitchRecord::new(state, reason, by);
            writing(transaction)?.put_into(SWITCHES, module_id, &record)?;
            Ok(record.switch(module_id.to_owned()))
        })
    }

    fn lockdown(&self) -> StorageFuture<'_, StoredLockdown> {
        Box::pin(async move {
            self.read()?
                .get_from::<SwitchRecord>(LOCKDOWN, LOCKDOWN_KEY)?
                .map(SwitchRecord::lockdown)
                .ok_or_else(|| {
                    StorageError::Invalid(
                        "lockdown is not kept; the guard was not started".to_owned(),
                    )
                })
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
            let record = SwitchRecord::new(state, reason, by);
            writing(transaction)?.put_into(LOCKDOWN, LOCKDOWN_KEY, &record)?;
            Ok(record.lockdown())
        })
    }
}
