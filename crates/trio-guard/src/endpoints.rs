//! The guard's endpoints under `/api/v1/trio/guard`: the limits, the clients refused,
//! the module switches, lockdown, and what is switched off for the caller.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use trio_audit::Change;
use trio_core::{Actor, ApiError, Catalog, ClientAddress, Payload, Status};

use crate::{API_PREFIX, Guard, LimitPolicy, Refused, Settings, SwitchPolicy, buckets::capacity};

/// A time column as `YYYY-MM-DDTHH:MM:SS.mmmZ` in UTC.
macro_rules! utc {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')"
        )
    };
}

#[derive(Clone)]
struct Control {
    guard: Guard,
    catalog: Catalog,
}

/// The endpoints of what the policy turns on: the limits and the clients refused with
/// limits, the switches and lockdown with switches.
pub(crate) fn routes(guard: Guard, catalog: Catalog) -> Router {
    let mut router = Router::new();
    if guard.policy().limits.is_some() {
        router = router
            .route(
                &format!("{API_PREFIX}/limits"),
                get(get_limits).put(put_limits),
            )
            .route(&format!("{API_PREFIX}/refusals"), get(refusals));
    }
    if guard.policy().switches.is_some() {
        router = router
            .route(&format!("{API_PREFIX}/switches"), get(list_switches))
            .route(
                &format!("{API_PREFIX}/switches/{{module_id}}"),
                axum::routing::put(put_switch),
            )
            .route(
                &format!("{API_PREFIX}/lockdown"),
                get(get_lockdown).put(put_lockdown),
            )
            .route(&format!("{API_PREFIX}/switched-off"), get(switched_off));
    }
    router.with_state(Control { guard, catalog })
}

impl Control {
    /// The limit policy; the limit endpoints are served only when it exists.
    fn limits(&self) -> Result<&LimitPolicy, ApiError> {
        self.guard
            .policy()
            .limits
            .as_ref()
            .ok_or_else(ApiError::internal)
    }

    /// The switch policy; the switch endpoints are served only when it exists.
    fn switches(&self) -> Result<&SwitchPolicy, ApiError> {
        self.guard
            .policy()
            .switches
            .as_ref()
            .ok_or_else(ApiError::internal)
    }
}

/// Whether a module, or lockdown, is on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SwitchState {
    On,
    Off,
}

impl SwitchState {
    fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    fn parse(text: &str) -> Self {
        if text == "off" { Self::Off } else { Self::On }
    }
}

/// What an administrator sends to switch a module, or lockdown, on or off.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchInput {
    state: SwitchState,
    /// Why, shown to the people the switch refuses; 1 to
    /// [`SwitchPolicy::max_reason_chars`] characters once trimmed.
    reason: String,
}

/// The settings in force, with when they were last stored and the bounds an
/// administrator may set them within.
#[derive(Debug, Serialize)]
struct LimitsView {
    #[serde(flatten)]
    settings: Settings,
    /// The most requests a client may send at once.
    burst: u32,
    changed_at: String,
    changed_by: String,
    max_requests_per_minute: u32,
    max_request_timeout_seconds: u32,
    max_refusal_wait_seconds: u32,
}

/// One active module's switch.
#[derive(Debug, Serialize)]
struct SwitchView {
    module_id: &'static str,
    name: &'static str,
    api_prefix: Option<&'static str>,
    state: SwitchState,
    reason: String,
    changed_at: Option<String>,
    changed_by: Option<String>,
}

/// Lockdown as stored.
#[derive(Debug, Serialize)]
struct LockdownView {
    state: SwitchState,
    reason: String,
    changed_at: String,
    changed_by: String,
}

/// A module that is switched off.
#[derive(Debug, Serialize)]
struct OffModule {
    module_id: &'static str,
    api_prefix: Option<&'static str>,
    reason: String,
}

/// What is switched off, for a signed-in person's screens to hide.
#[derive(Debug, Serialize)]
struct SwitchedOff {
    lockdown: bool,
    lockdown_reason: Option<String>,
    modules: Vec<OffModule>,
    /// Whether any of it refuses the caller; never for administrators.
    applies_to_you: bool,
}

fn stored<T>(result: Result<T, sqlx::Error>) -> Result<T, ApiError> {
    result.map_err(|error| ApiError::storage(&error))
}

/// The administrator check, made before the body is read, so that nobody else learns
/// how the body would be judged.
fn administrator_with<T>(
    actor: &Actor,
    payload: Result<Payload<T>, ApiError>,
) -> Result<T, ApiError> {
    actor.require_administrator()?;
    payload.map(|Payload(input)| input)
}

fn checked_reason(policy: &SwitchPolicy, reason: &str) -> Result<String, ApiError> {
    let max = policy.max_reason_chars;
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request(
            "reason_required",
            "Give a reason; the people it refuses are shown it.",
        ));
    }
    if reason.chars().count() > max {
        return Err(ApiError::bad_request(
            "reason_too_long",
            format!("A reason may be at most {max} characters."),
        )
        .with_detail("max", max));
    }
    Ok(reason.to_owned())
}

async fn limits_view(
    connection: &mut PgConnection,
    limits: &LimitPolicy,
    settings: Settings,
) -> Result<LimitsView, ApiError> {
    let (changed_at, changed_by): (String, String) = stored(
        sqlx::query_as(concat!(
            "SELECT ",
            utc!("changed_at"),
            ", changed_by FROM trio_guard.settings"
        ))
        .fetch_one(connection)
        .await,
    )?;
    // A whole number of requests: the capacity is at least one and fits a u32.
    let burst = capacity(&settings, limits.burst_seconds).floor() as u32;
    Ok(LimitsView {
        settings,
        burst,
        changed_at,
        changed_by,
        max_requests_per_minute: limits.max_requests_per_minute,
        max_request_timeout_seconds: limits.max_request_timeout_seconds,
        max_refusal_wait_seconds: limits.max_refusal_wait_seconds,
    })
}

async fn get_limits(
    actor: Actor,
    State(control): State<Control>,
) -> Result<Json<LimitsView>, ApiError> {
    actor.require_administrator()?;
    let limits = control.limits()?;
    // Read the stored settings afresh; a row the policy does not allow is ignored, and
    // the settings in force are shown.
    stored(control.guard.reload().await)?;
    let settings = control.guard.settings().ok_or_else(ApiError::internal)?;
    let mut connection = stored(control.guard.store().pool().acquire().await)?;
    Ok(Json(limits_view(&mut connection, limits, settings).await?))
}

/// Replaces the limits. This process applies them at once, others within the policy's
/// refresh interval.
async fn put_limits(
    actor: Actor,
    ClientAddress(address): ClientAddress,
    State(control): State<Control>,
    payload: Result<Payload<Settings>, ApiError>,
) -> Result<Json<LimitsView>, ApiError> {
    let settings = administrator_with(&actor, payload)?;
    let limits = control.limits()?;
    limits.check(&settings)?;
    let signed = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
    let mut transaction = stored(control.guard.store().pool().begin().await)?;
    stored(
        sqlx::query(
            "UPDATE trio_guard.settings
             SET protection = $1, requests_per_minute = $2, request_timeout_seconds = $3,
                 refusal_wait_seconds = $4, changed_at = now(), changed_by = $5",
        )
        .bind(settings.protection.as_str())
        .bind(signed(settings.requests_per_minute))
        .bind(signed(settings.request_timeout_seconds))
        .bind(signed(settings.refusal_wait_seconds))
        .bind(&actor.id)
        .execute(&mut *transaction)
        .await,
    )?;
    stored(
        control
            .guard
            .audit()
            .record(
                &mut transaction,
                &actor,
                address,
                Change {
                    action: "guard.change_limits",
                    target: None,
                    detail: json!(settings),
                },
            )
            .await,
    )?;
    let view = limits_view(&mut transaction, limits, settings).await?;
    stored(transaction.commit().await)?;
    control.guard.apply_settings(settings).await;
    tracing::warn!(actor = actor.id, ?settings, "request limits changed");
    Ok(Json(view))
}

async fn refusals(
    actor: Actor,
    State(control): State<Control>,
) -> Result<Json<Vec<Refused>>, ApiError> {
    actor.require_administrator()?;
    Ok(Json(control.guard.refused()))
}

type StoredSwitch = (String, String, String, String);

async fn stored_switches(
    connection: &mut PgConnection,
) -> Result<HashMap<String, StoredSwitch>, ApiError> {
    let rows: Vec<(String, String, String, String, String)> = stored(
        sqlx::query_as(concat!(
            "SELECT module_id, state, reason, ",
            utc!("changed_at"),
            ", changed_by FROM trio_guard.switches"
        ))
        .fetch_all(connection)
        .await,
    )?;
    Ok(rows
        .into_iter()
        .map(|(module_id, state, reason, changed_at, changed_by)| {
            (module_id, (state, reason, changed_at, changed_by))
        })
        .collect())
}

fn switch_view(module: &'static trio_core::Module, row: Option<StoredSwitch>) -> SwitchView {
    let (state, reason, changed_at, changed_by) = match row {
        Some((state, reason, changed_at, changed_by)) => (
            SwitchState::parse(&state),
            reason,
            Some(changed_at),
            Some(changed_by),
        ),
        None => (SwitchState::On, String::new(), None, None),
    };
    SwitchView {
        module_id: module.id,
        name: module.name,
        api_prefix: module.api_prefix,
        state,
        reason,
        changed_at,
        changed_by,
    }
}

/// One row per active module, in catalog order.
async fn list_switches(
    actor: Actor,
    State(control): State<Control>,
) -> Result<Json<Vec<SwitchView>>, ApiError> {
    actor.require_administrator()?;
    let mut connection = stored(control.guard.store().pool().acquire().await)?;
    let mut rows = stored_switches(&mut connection).await?;
    Ok(Json(
        control
            .catalog
            .modules()
            .iter()
            .filter(|module| module.status == Status::Active)
            .map(|module| switch_view(module, rows.remove(module.id)))
            .collect(),
    ))
}

/// Switches a module off for everyone but administrators, or back on.
async fn put_switch(
    actor: Actor,
    ClientAddress(address): ClientAddress,
    State(control): State<Control>,
    Path(module_id): Path<String>,
    payload: Result<Payload<SwitchInput>, ApiError>,
) -> Result<Json<SwitchView>, ApiError> {
    actor.require_administrator()?;
    let Some(module) = control.catalog.get(&module_id) else {
        return Err(ApiError::not_found(
            "module_not_found",
            format!("No module has the ID {module_id:?}."),
        ));
    };
    if module.status == Status::Planned {
        return Err(ApiError::conflict(
            "module_planned",
            format!(
                "The {} module is planned and serves nothing to switch.",
                module.name
            ),
        )
        .with_detail("module_id", module.id));
    }
    let Payload(input) = payload?;
    let reason = checked_reason(control.switches()?, &input.reason)?;
    let mut transaction = stored(control.guard.store().pool().begin().await)?;
    stored(
        sqlx::query(
            "INSERT INTO trio_guard.switches (module_id, state, reason, changed_by)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (module_id) DO UPDATE
             SET state = excluded.state, reason = excluded.reason,
                 changed_at = now(), changed_by = excluded.changed_by",
        )
        .bind(module.id)
        .bind(input.state.as_str())
        .bind(&reason)
        .bind(&actor.id)
        .execute(&mut *transaction)
        .await,
    )?;
    stored(
        control
            .guard
            .audit()
            .record(
                &mut transaction,
                &actor,
                address,
                Change {
                    action: "guard.switch_module",
                    target: Some(module.id),
                    detail: json!({"state": input.state, "reason": reason}),
                },
            )
            .await,
    )?;
    let row = stored_switches(&mut transaction)
        .await?
        .remove(module.id)
        .ok_or_else(ApiError::internal)?;
    stored(transaction.commit().await)?;
    control.guard.reload_after_change().await;
    tracing::warn!(
        actor = actor.id,
        module = module.id,
        state = input.state.as_str(),
        reason,
        "module switch changed"
    );
    Ok(Json(switch_view(module, Some(row))))
}

async fn stored_lockdown(connection: &mut PgConnection) -> Result<LockdownView, ApiError> {
    let (state, reason, changed_at, changed_by): (String, String, String, String) = stored(
        sqlx::query_as(concat!(
            "SELECT state, reason, ",
            utc!("changed_at"),
            ", changed_by FROM trio_guard.lockdown"
        ))
        .fetch_one(connection)
        .await,
    )?;
    Ok(LockdownView {
        state: SwitchState::parse(&state),
        reason,
        changed_at,
        changed_by,
    })
}

async fn get_lockdown(
    actor: Actor,
    State(control): State<Control>,
) -> Result<Json<LockdownView>, ApiError> {
    actor.require_administrator()?;
    let mut connection = stored(control.guard.store().pool().acquire().await)?;
    Ok(Json(stored_lockdown(&mut connection).await?))
}

/// Enters or leaves lockdown.
async fn put_lockdown(
    actor: Actor,
    ClientAddress(address): ClientAddress,
    State(control): State<Control>,
    payload: Result<Payload<SwitchInput>, ApiError>,
) -> Result<Json<LockdownView>, ApiError> {
    let input = administrator_with(&actor, payload)?;
    let reason = checked_reason(control.switches()?, &input.reason)?;
    let mut transaction = stored(control.guard.store().pool().begin().await)?;
    stored(
        sqlx::query(
            "UPDATE trio_guard.lockdown
             SET state = $1, reason = $2, changed_at = now(), changed_by = $3",
        )
        .bind(input.state.as_str())
        .bind(&reason)
        .bind(&actor.id)
        .execute(&mut *transaction)
        .await,
    )?;
    stored(
        control
            .guard
            .audit()
            .record(
                &mut transaction,
                &actor,
                address,
                Change {
                    action: "guard.lockdown",
                    target: None,
                    detail: json!({"state": input.state, "reason": reason}),
                },
            )
            .await,
    )?;
    let lockdown = stored_lockdown(&mut transaction).await?;
    stored(transaction.commit().await)?;
    control.guard.reload_after_change().await;
    tracing::warn!(
        actor = actor.id,
        state = input.state.as_str(),
        reason,
        "lockdown changed"
    );
    Ok(Json(lockdown))
}

/// What is switched off in this process, for any signed-in caller.
async fn switched_off(actor: Actor, State(control): State<Control>) -> Json<SwitchedOff> {
    let in_force = control.guard.in_force();
    let modules: Vec<OffModule> = control
        .catalog
        .modules()
        .iter()
        .filter(|module| module.status == Status::Active)
        .filter_map(|module| {
            in_force.off.get(module.id).map(|reason| OffModule {
                module_id: module.id,
                api_prefix: module.api_prefix,
                reason: reason.clone(),
            })
        })
        .collect();
    let lockdown = in_force.lockdown.is_some();
    let applies_to_you = !actor.is_administrator() && (lockdown || !modules.is_empty());
    Json(SwitchedOff {
        lockdown,
        lockdown_reason: in_force.lockdown,
        modules,
        applies_to_you,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protection;

    #[test]
    fn settings_are_checked_against_the_policys_bounds() {
        let limits = LimitPolicy::for_tests();
        let good = limits.initial_settings();
        assert!(limits.check(&good).is_ok());
        let edges = Settings {
            protection: Protection::Off,
            requests_per_minute: limits.max_requests_per_minute,
            request_timeout_seconds: limits.max_request_timeout_seconds,
            refusal_wait_seconds: limits.max_refusal_wait_seconds,
        };
        assert!(limits.check(&edges).is_ok());
        let lowest = Settings {
            requests_per_minute: 1,
            request_timeout_seconds: 1,
            refusal_wait_seconds: 0,
            ..good
        };
        assert!(limits.check(&lowest).is_ok());
        let code = |settings: Settings| limits.check(&settings).unwrap_err().code;
        assert_eq!(
            code(Settings {
                requests_per_minute: 0,
                ..good
            }),
            "requests_per_minute_out_of_range"
        );
        assert_eq!(
            code(Settings {
                requests_per_minute: limits.max_requests_per_minute + 1,
                ..good
            }),
            "requests_per_minute_out_of_range"
        );
        assert_eq!(
            code(Settings {
                request_timeout_seconds: 0,
                ..good
            }),
            "request_timeout_out_of_range"
        );
        assert_eq!(
            code(Settings {
                request_timeout_seconds: limits.max_request_timeout_seconds + 1,
                ..good
            }),
            "request_timeout_out_of_range"
        );
        assert_eq!(
            code(Settings {
                refusal_wait_seconds: limits.max_refusal_wait_seconds + 1,
                ..good
            }),
            "refusal_wait_out_of_range"
        );
    }

    #[test]
    fn reasons_are_trimmed_and_bounded() {
        let policy = SwitchPolicy {
            max_reason_chars: 9,
            ..SwitchPolicy::for_tests()
        };
        assert_eq!(
            checked_reason(&policy, "  maintenance \n")
                .unwrap_err()
                .code,
            "reason_too_long"
        );
        assert_eq!(checked_reason(&policy, "  upgrade \n").unwrap(), "upgrade");
        assert_eq!(
            checked_reason(&policy, " \t ").unwrap_err().code,
            "reason_required"
        );
        assert!(checked_reason(&policy, &"é".repeat(9)).is_ok());
        assert_eq!(
            checked_reason(&policy, &"é".repeat(10)).unwrap_err().code,
            "reason_too_long"
        );
    }
}
