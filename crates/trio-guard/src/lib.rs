//! The guard: request limits, module switches, and lockdown, three hardening options
//! around Trio's core.
//!
//! What the guard does comes from the application's [`GuardPolicy`]. Request limits,
//! module switches, and lockdown can each safely be off, so each is off unless the
//! policy turns it on with its values; Trio holds no values of its own.
//!
//! **Limits.** Each client has a token bucket holding [`LimitPolicy::burst_seconds`] of
//! its allowance, so a burst such as opening a screen passes and a flood is slowed. A client is the
//! signed-in actor, or the client address of a request that carries no credential. A
//! refused request answers 429 with `Retry-After` before any handler runs, so it
//! changes nothing. Once refused, a client stays refused for the refusal wait. A
//! request that runs past the request timeout answers 408 and its handler is dropped,
//! which rolls back its open transaction. Requests whose credential is refused with 401
//! count against the client address in a separate bucket, which throttles floods of
//! forged cookies or tokens before they reach the database, and so do passwords refused
//! at sign-in with local accounts, so passwords cannot be guessed at speed; a credential that
//! authenticated within [`LimitPolicy::recent_authentication`] passes that bucket, so a
//! flood from a shared address does not lock out the people behind it. An IPv6 client
//! address counts as its network of [`LimitPolicy::ipv6_client_prefix_bits`]. An
//! administrator may turn protection off,
//! which lifts every rate limit; the timeout still applies. The liveness check is never
//! limited. The buckets live in memory, per process, and start empty at every restart;
//! idle clients are forgotten, and at most [`LimitPolicy::max_clients`] are remembered.
//!
//! A new database starts with the policy's initial settings. Administrators change them
//! within the policy's bounds; a stored row outside them, or otherwise unusable, is
//! ignored with a warning, and the last valid settings stay in force.
//!
//! **Switches.** An administrator switches a module off by its ID, with a reason, and
//! its API prefix then answers 403 to everyone but administrators. **Lockdown**, an
//! option of its own, switches every module off at once. Trio's own routes are never
//! switched off: modules may not claim them, so sign-in, the session, the liveness
//! check, the catalog, and these switches always answer.
//!
//! The settings and switches are kept through the [`GuardStore`] of the application's
//! storage adapter. Every process reads them at start, and again every
//! [`LimitPolicy::refresh_interval`], [`SwitchPolicy::refresh_interval`], and
//! [`LockdownPolicy::refresh_interval`], so a change made through one process applies
//! in all of them soon after. Every change is recorded in the audit trail.

mod buckets;
mod endpoints;
mod layers;
mod policy;
mod recent;
pub mod store;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError, RwLock, Weak},
    time::{Duration, Instant},
};

use axum::{Router, middleware};
use serde::{Deserialize, Serialize};
use trio_audit::Audit;
use trio_core::{ApiError, Catalog, Component, Schema, Stage, StartFuture, StorageError, Store};

pub use buckets::Refused;
pub use policy::{GuardPolicy, LimitPolicy, LockdownPolicy, SwitchPolicy};
pub use store::{GuardStore, StoredLockdown, StoredSettings, StoredSwitch, SwitchState};

use buckets::Buckets;
use recent::{Fingerprint, Recent};

/// The prefix of the guard's endpoints.
pub const API_PREFIX: &str = "/api/v1/trio/guard";

/// Whether the rate limits are on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Every client is limited.
    On,
    /// No client is limited; the request timeout still applies.
    Off,
}

impl Protection {
    /// `on` or `off`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// The protection `text` names, if any.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// The request limits, as stored and as an administrator sends them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct Settings {
    /// Whether the rate limits are on.
    pub protection: Protection,
    /// Requests each client may send a minute, 1 to
    /// [`LimitPolicy::max_requests_per_minute`].
    pub requests_per_minute: u32,
    /// How long a request may run, 1 to [`LimitPolicy::max_request_timeout_seconds`]
    /// seconds.
    pub request_timeout_seconds: u32,
    /// How long a refused client stays refused, 0 to
    /// [`LimitPolicy::max_refusal_wait_seconds`] seconds.
    pub refusal_wait_seconds: u32,
}

impl LimitPolicy {
    /// Why `settings` lie outside this policy's bounds, as the answer to an
    /// administrator, if they do.
    pub fn check(&self, settings: &Settings) -> Result<(), ApiError> {
        let max = self.max_requests_per_minute;
        if !(1..=max).contains(&settings.requests_per_minute) {
            return Err(ApiError::bad_request(
                "requests_per_minute_out_of_range",
                format!("Requests per minute must be 1 to {max}."),
            )
            .with_detail("max", max));
        }
        let max = self.max_request_timeout_seconds;
        if !(1..=max).contains(&settings.request_timeout_seconds) {
            return Err(ApiError::bad_request(
                "request_timeout_out_of_range",
                format!("The request timeout must be 1 to {max} seconds."),
            )
            .with_detail("max", max));
        }
        let max = self.max_refusal_wait_seconds;
        if settings.refusal_wait_seconds > max {
            return Err(ApiError::bad_request(
                "refusal_wait_out_of_range",
                format!("The refusal wait must be 0 to {max} seconds."),
            )
            .with_detail("max", max));
        }
        Ok(())
    }
}

impl Settings {
    /// Whether the rate limits apply.
    fn limited(&self) -> bool {
        self.protection == Protection::On
    }

    /// How long a request may run.
    fn timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.request_timeout_seconds))
    }
}

/// The switches in force: the modules switched off with their reasons, and the reason
/// lockdown is on, if it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct InForce {
    off: BTreeMap<String, String>,
    lockdown: Option<String>,
}

struct Inner {
    store: Store,
    records: Arc<dyn GuardStore>,
    audit: Audit,
    policy: GuardPolicy,
    /// The settings in force; `None` when the policy has no limits.
    settings: RwLock<Option<Settings>>,
    in_force: RwLock<InForce>,
    buckets: Mutex<Option<Buckets>>,
    recent: Mutex<Option<Recent>>,
    /// Held while the stored settings and switches are read into memory, and while a
    /// change is applied, so the last read to finish began after every change
    /// committed before it.
    reading: tokio::sync::Mutex<()>,
}

/// The guard component: request limits, module switches, and lockdown.
#[derive(Clone)]
pub struct Guard {
    inner: Arc<Inner>,
}

impl Guard {
    /// A guard keeping to `policy`, keeping its settings and switches in `records`, in
    /// the storage `store` opens transactions on, and recording changes in `audit`. It
    /// starts with the policy's initial settings and nothing switched off until it is
    /// started. A policy that does not hold together, or that the audit trail's caps
    /// leave no room for, is refused.
    pub fn new(
        store: Store,
        records: Arc<dyn GuardStore>,
        audit: Audit,
        policy: GuardPolicy,
    ) -> Result<Guard, String> {
        policy.validate()?;
        if let Some(caps) = audit.policy() {
            policy.audit_room(caps)?;
        }
        let limits = policy.limits.as_ref();
        Ok(Guard {
            inner: Arc::new(Inner {
                store,
                records,
                audit,
                settings: RwLock::new(limits.map(LimitPolicy::initial_settings)),
                in_force: RwLock::new(InForce::default()),
                buckets: Mutex::new(limits.map(Buckets::new)),
                recent: Mutex::new(limits.map(|limits| {
                    Recent::new(limits.recent_authentication, limits.max_recent_credentials)
                })),
                reading: tokio::sync::Mutex::new(()),
                policy,
            }),
        })
    }

    /// The policy the guard keeps to.
    pub fn policy(&self) -> &GuardPolicy {
        &self.inner.policy
    }

    /// Reads the stored settings and switches into this process. A stored settings row
    /// the policy does not allow is ignored with a warning, and the settings in force
    /// stay.
    pub async fn reload(&self) -> Result<(), StorageError> {
        self.reload_only(&[Follow::Settings, Follow::Switches, Follow::Lockdown])
            .await
    }

    /// Reads the stored settings, switches, or lockdown, as the policy has them.
    async fn reload_only(&self, what: &[Follow]) -> Result<(), StorageError> {
        let settings = what.contains(&Follow::Settings);
        let _reading = self.inner.reading.lock().await;
        if let Some(limits) = self.inner.policy.limits.as_ref().filter(|_| settings) {
            let checked = match self.records().settings().await {
                Ok(Some(row)) => settings_from_row(
                    limits,
                    &row.protection,
                    row.requests_per_minute,
                    row.request_timeout_seconds,
                    row.refusal_wait_seconds,
                ),
                Ok(None) => Err("the settings row is missing".to_owned()),
                Err(StorageError::Invalid(problem)) => Err(problem),
                Err(error) => return Err(error),
            };
            match checked {
                Ok(settings) => {
                    *self
                        .inner
                        .settings
                        .write()
                        .unwrap_or_else(PoisonError::into_inner) = Some(settings);
                }
                Err(problem) => tracing::warn!(
                    problem,
                    "ignored the stored request limits; the last valid settings stay in force"
                ),
            }
        }
        let policy = &self.inner.policy;
        if let Some(switches) = policy
            .switches
            .as_ref()
            .filter(|_| what.contains(&Follow::Switches))
        {
            let off = load_switches(self.records(), switches.max_reason_chars).await?;
            self.inner
                .in_force
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .off = off;
        }
        if let Some(lockdown) = policy
            .lockdown
            .as_ref()
            .filter(|_| what.contains(&Follow::Lockdown))
        {
            let reason = load_lockdown(self.records(), lockdown.max_reason_chars).await?;
            self.inner
                .in_force
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .lockdown = reason;
        }
        Ok(())
    }

    /// How many leading bits of an IPv6 client address name one client. Only the limit
    /// layers ask, and they exist only with limits on; without them every address is
    /// its own client.
    fn ipv6_client_prefix_bits(&self) -> u8 {
        self.inner
            .policy
            .limits
            .as_ref()
            .map_or(128, |limits| limits.ipv6_client_prefix_bits)
    }

    /// The settings in force in this process; `None` when the policy has no limits.
    pub fn settings(&self) -> Option<Settings> {
        *self
            .inner
            .settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The clients the limits have refused in this process, most refused first; none
    /// when the policy has no limits.
    pub fn refused(&self) -> Vec<Refused> {
        self.buckets()
            .as_ref()
            .map(Buckets::refused)
            .unwrap_or_default()
    }

    fn in_force(&self) -> InForce {
        self.inner
            .in_force
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    fn records(&self) -> &dyn GuardStore {
        &*self.inner.records
    }

    fn audit(&self) -> &Audit {
        &self.inner.audit
    }

    fn buckets(&self) -> std::sync::MutexGuard<'_, Option<Buckets>> {
        self.inner
            .buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Admits one request of `client`, taking a token when `take` is set, or answers
    /// how long the client must wait.
    fn admit(&self, client: &str, take: bool) -> Result<(), Duration> {
        let Some(settings) = self.settings().filter(Settings::limited) else {
            return Ok(());
        };
        match self.buckets().as_mut() {
            Some(buckets) => buckets.admit(client, &settings, Instant::now(), take),
            None => Ok(()),
        }
    }

    /// Takes a token from `client` without refusing anything.
    fn charge(&self, client: &str) {
        let Some(settings) = self.settings().filter(Settings::limited) else {
            return;
        };
        if let Some(buckets) = self.buckets().as_mut() {
            buckets.charge(client, &settings, Instant::now());
        }
    }

    fn recent(&self) -> std::sync::MutexGuard<'_, Option<Recent>> {
        self.inner
            .recent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The fingerprint of the credential a request carries, if any.
    fn fingerprint(&self, headers: &axum::http::HeaderMap) -> Option<Fingerprint> {
        self.recent()
            .as_ref()
            .and_then(|recent| recent.fingerprint(headers))
    }

    /// Whether the credential authenticated recently in this process.
    fn recently_authenticated(&self, fingerprint: Fingerprint) -> bool {
        self.recent()
            .as_ref()
            .is_some_and(|recent| recent.contains(fingerprint, Instant::now()))
    }

    /// Remembers that a credential authenticated.
    fn authenticated(&self, fingerprint: Fingerprint) {
        if let Some(recent) = self.recent().as_mut() {
            recent.remember(fingerprint, Instant::now());
        }
    }

    /// Forgets a credential that was refused.
    fn refused_credential(&self, fingerprint: Fingerprint) {
        if let Some(recent) = self.recent().as_mut() {
            recent.forget(fingerprint);
        }
    }

    /// Applies settings this process has just stored, after any read in progress.
    async fn apply_settings(&self, settings: Settings) {
        let _reading = self.inner.reading.lock().await;
        *self
            .inner
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(settings);
    }

    /// Reads the switches again after this process changed them. A failure leaves the
    /// change to the next periodic read.
    async fn reload_after_change(&self) {
        if let Err(error) = self.reload().await {
            tracing::warn!(%error, "could not read the guard settings and switches again");
        }
    }
}

/// What a follower reads again.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Follow {
    Settings,
    Switches,
    Lockdown,
}

/// Reads the stored settings or switches every `refresh` for as long as the guard is in
/// use, so a change made through another process applies here too.
async fn follow(guard: Weak<Inner>, what: Follow, refresh: Duration) {
    loop {
        tokio::time::sleep(refresh).await;
        let Some(inner) = guard.upgrade() else {
            return;
        };
        let guard_now = Guard { inner };
        if let Err(error) = guard_now.reload_only(&[what]).await {
            tracing::warn!(%error, "could not read the guard settings and switches");
        }
    }
}

/// The settings a stored row holds, checked against the policy's bounds.
fn settings_from_row(
    limits: &LimitPolicy,
    protection: &str,
    per_minute: i64,
    timeout: i64,
    refusal_wait: i64,
) -> Result<Settings, String> {
    let whole = |name: &str, value: i64| {
        u32::try_from(value).map_err(|_| format!("{name} is {value}, outside 0 to {}", u32::MAX))
    };
    let settings = Settings {
        protection: Protection::parse(protection)
            .ok_or_else(|| format!("protection is {protection:?}, neither on nor off"))?,
        requests_per_minute: whole("requests_per_minute", per_minute)?,
        request_timeout_seconds: whole("request_timeout_seconds", timeout)?,
        refusal_wait_seconds: whole("refusal_wait_seconds", refusal_wait)?,
    };
    limits
        .check(&settings)
        .map_err(|error| error.message.clone())?;
    Ok(settings)
}

/// A reason longer than the policy allows stays in force, cut to the longest allowed:
/// refusing too much is safer than switching a module back on.
fn cut(reason: String, max_reason_chars: usize) -> String {
    if reason.chars().count() > max_reason_chars {
        tracing::warn!("a stored switch reason is longer than the policy allows; cut it");
        reason.chars().take(max_reason_chars).collect()
    } else {
        reason
    }
}

/// The modules switched off, with their reasons.
async fn load_switches(
    records: &dyn GuardStore,
    max_reason_chars: usize,
) -> Result<BTreeMap<String, String>, StorageError> {
    Ok(records
        .switches()
        .await?
        .into_iter()
        .filter(|switch| switch.state == SwitchState::Off)
        .map(|switch| (switch.module_id, cut(switch.reason, max_reason_chars)))
        .collect())
}

/// The reason lockdown is in force, if it is.
async fn load_lockdown(
    records: &dyn GuardStore,
    max_reason_chars: usize,
) -> Result<Option<String>, StorageError> {
    let lockdown = records.lockdown().await?;
    Ok((lockdown.state == SwitchState::On).then(|| cut(lockdown.reason, max_reason_chars)))
}

impl Component for Guard {
    fn name(&self) -> &'static str {
        "guard"
    }

    fn schema(&self) -> Option<Schema> {
        self.records().schema()
    }

    fn paths(&self) -> &'static [&'static str] {
        &[API_PREFIX]
    }

    fn stages(&self) -> &'static [Stage] {
        let policy = self.policy();
        let switches = policy.switches.is_some() || policy.lockdown.is_some();
        match (policy.limits.is_some(), switches) {
            (true, true) => &[Stage::Limits, Stage::Admission, Stage::Switches],
            (true, false) => &[Stage::Limits, Stage::Admission],
            (false, true) => &[Stage::Switches],
            (false, false) => &[],
        }
    }

    fn start<'a>(&'a self, _store: &'a Store) -> StartFuture<'a> {
        Box::pin(async move {
            let policy = self.policy();
            let initial = policy.limits.as_ref().map(LimitPolicy::initial_settings);
            self.records()
                .prepare(initial.as_ref(), policy.lockdown.is_some())
                .await
                .map_err(|error| format!("could not store the initial settings: {error}"))?;
            self.reload().await.map_err(|error| {
                format!("could not read the guard settings and switches: {error}")
            })?;
            if let Some(limits) = &policy.limits {
                tokio::spawn(follow(
                    Arc::downgrade(&self.inner),
                    Follow::Settings,
                    limits.refresh_interval,
                ));
            }
            if let Some(switches) = &policy.switches {
                tokio::spawn(follow(
                    Arc::downgrade(&self.inner),
                    Follow::Switches,
                    switches.refresh_interval,
                ));
            }
            if let Some(lockdown) = &policy.lockdown {
                tokio::spawn(follow(
                    Arc::downgrade(&self.inner),
                    Follow::Lockdown,
                    lockdown.refresh_interval,
                ));
            }
            Ok(())
        })
    }

    fn routes(&self, catalog: Catalog) -> Router {
        endpoints::routes(self.clone(), catalog)
    }

    fn wrap(&self, stage: Stage, router: Router, catalog: Catalog) -> Router {
        match stage {
            Stage::Limits => {
                router.layer(middleware::from_fn_with_state(self.clone(), layers::limit))
            }
            Stage::Admission => {
                router.layer(middleware::from_fn_with_state(self.clone(), layers::admit))
            }
            Stage::Switches => router.layer(middleware::from_fn_with_state(
                (self.clone(), catalog),
                layers::switch,
            )),
            _ => router,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_settings_are_the_policys_initial_values() {
        let limits = LimitPolicy::for_tests();
        let initial = limits.initial_settings();
        assert_eq!(initial.protection, Protection::On);
        assert_eq!(
            initial.requests_per_minute,
            limits.initial_requests_per_minute
        );
        assert_eq!(
            initial.request_timeout_seconds,
            limits.initial_request_timeout_seconds
        );
        assert_eq!(
            initial.refusal_wait_seconds,
            limits.initial_refusal_wait_seconds
        );
    }

    #[test]
    fn stored_rows_are_checked_against_the_policy() {
        let limits = LimitPolicy::for_tests();
        let max_rpm = i64::from(limits.max_requests_per_minute);
        let max_timeout = i64::from(limits.max_request_timeout_seconds);
        let max_wait = i64::from(limits.max_refusal_wait_seconds);
        let row = |protection, rpm, timeout, wait| {
            settings_from_row(&limits, protection, rpm, timeout, wait)
        };
        assert_eq!(
            row("off", max_rpm, max_timeout, max_wait),
            Ok(Settings {
                protection: Protection::Off,
                requests_per_minute: limits.max_requests_per_minute,
                request_timeout_seconds: limits.max_request_timeout_seconds,
                refusal_wait_seconds: limits.max_refusal_wait_seconds,
            })
        );
        assert!(row("on", 1, 1, 0).is_ok());
        for broken in [
            row("maybe", 1, 1, 0),
            row("on", 0, 1, 0),
            row("on", max_rpm + 1, 1, 0),
            row("on", 1, 0, 0),
            row("on", 1, max_timeout + 1, 0),
            row("on", 1, 1, -1),
            row("on", 1, 1, max_wait + 1),
            row("on", i64::from(u32::MAX) + 1, 1, 0),
        ] {
            assert!(broken.is_err(), "{broken:?}");
        }
    }
}
