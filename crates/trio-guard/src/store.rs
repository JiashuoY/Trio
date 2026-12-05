//! Where the guard keeps the request limits, the module switches, and lockdown. Each
//! storage adapter implements [`GuardStore`]; the guard itself holds no storage
//! language.

use serde::{Deserialize, Serialize};
use trio_core::{Schema, StorageFuture, Transaction};

use crate::Settings;

/// Whether a module, or lockdown, is on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchState {
    /// The module serves; lockdown is in force.
    On,
    /// The module is switched off; lockdown is not in force.
    Off,
}

impl SwitchState {
    /// `on` or `off`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// The state `text` names: `off` is off, anything else on.
    pub fn parse(text: &str) -> SwitchState {
        if text == "off" { Self::Off } else { Self::On }
    }
}

/// The request limits as kept, unchecked: every read checks them against the policy's
/// bounds, and ignores them when they fall outside.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSettings {
    /// `on` or `off`.
    pub protection: String,
    /// Requests each client may send a minute.
    pub requests_per_minute: i64,
    /// How long a request may run, in seconds.
    pub request_timeout_seconds: i64,
    /// How long a refused client stays refused, in seconds.
    pub refusal_wait_seconds: i64,
    /// When they were last changed, in UTC with milliseconds.
    pub changed_at: String,
    /// Who changed them last: an actor ID, or `trio` for the initial settings.
    pub changed_by: String,
}

/// A module switch as kept. A module without one is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSwitch {
    /// The module's ID.
    pub module_id: String,
    /// Whether the module is on or off.
    pub state: SwitchState,
    /// Why, as shown to the people it refuses.
    pub reason: String,
    /// When it was last changed, in UTC with milliseconds.
    pub changed_at: String,
    /// Who changed it last.
    pub changed_by: String,
}

/// Lockdown as kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLockdown {
    /// Whether lockdown is in force.
    pub state: SwitchState,
    /// Why, as shown to the people it refuses; empty before it was ever changed.
    pub reason: String,
    /// When it was last changed, in UTC with milliseconds.
    pub changed_at: String,
    /// Who changed it last: an actor ID, or `trio` before anyone did.
    pub changed_by: String,
}

/// Where the guard keeps its settings, switches, and lockdown. Methods that take a
/// transaction change them in it, with the audit record of the change.
pub trait GuardStore: Send + Sync + 'static {
    /// The schema the adapter keeps these records in, prepared at start with the
    /// others, if the adapter keeps schemas.
    fn schema(&self) -> Option<Schema>;

    /// Keeps `initial` as the request limits, changed by `trio`, unless limits are kept
    /// already, and, with `lockdown` on, keeps lockdown off, changed by `trio`, unless
    /// lockdown is kept already. With neither, it keeps nothing.
    fn prepare<'a>(
        &'a self,
        initial: Option<&'a Settings>,
        lockdown: bool,
    ) -> StorageFuture<'a, ()>;

    /// The request limits as kept, if any. A record the adapter cannot read is
    /// [`StorageError::Invalid`](trio_core::StorageError::Invalid).
    fn settings(&self) -> StorageFuture<'_, Option<StoredSettings>>;

    /// Replaces the request limits, as changed by `by`.
    fn put_settings<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        settings: &'a Settings,
        by: &'a str,
    ) -> StorageFuture<'a, StoredSettings>;

    /// Every module switch kept.
    fn switches(&self) -> StorageFuture<'_, Vec<StoredSwitch>>;

    /// Switches a module on or off, as changed by `by`.
    fn put_switch<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        module_id: &'a str,
        state: SwitchState,
        reason: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, StoredSwitch>;

    /// Lockdown as kept.
    fn lockdown(&self) -> StorageFuture<'_, StoredLockdown>;

    /// Enters or leaves lockdown, as changed by `by`.
    fn put_lockdown<'a>(
        &'a self,
        transaction: &'a mut dyn Transaction,
        state: SwitchState,
        reason: &'a str,
        by: &'a str,
    ) -> StorageFuture<'a, StoredLockdown>;
}
