//! The guard's layers: limits and the timeout outermost, admission of the identified
//! actor inside authentication, and the switches inside that.

use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header::RETRY_AFTER},
    middleware::Next,
    response::{IntoResponse, Response},
};
use trio_audit::Refusal;
use trio_core::{
    Actor, ApiError, Catalog, LIVENESS_PATH, Localizer, Module, READINESS_PATH, Reason,
    carries_credential, client_address, tries_password,
};

use crate::{Guard, InForce, buckets::retry_after};

/// The longest audit action, in characters.
const MAX_ACTION_CHARS: usize = 200;

/// The client address as a bucket key. An IPv6 address counts as its network of
/// `prefix_bits` leading bits, 1 to 128, which one client may hold whole.
fn address_text(address: Option<IpAddr>, prefix_bits: u8) -> String {
    match address.map(|address| address.to_canonical()) {
        None => "unknown".to_owned(),
        Some(IpAddr::V4(address)) => address.to_string(),
        Some(IpAddr::V6(address)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix_bits))
                .unwrap_or(0);
            let network = u128::from(address) & mask;
            format!("{}/{prefix_bits}", Ipv6Addr::from(network))
        }
    }
}

/// The 429 answer for a client that must wait.
fn too_many_requests(client: &str, wait: Duration) -> Response {
    let seconds = retry_after(wait);
    tracing::warn!(client, seconds, "refused a request over the rate limit");
    let mut response = ApiError::refused(Reason::TooManyRequests)
        .with("retry_after_seconds", seconds)
        .into_response();
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// The outermost layer: limits requests without a credential by client address, and
/// requests with one by the address's failed credentials, before authentication
/// touches the database; then ends a request that runs past the timeout. A credential
/// that authenticated recently passes the failed credentials, so a flood of forged
/// ones from a shared address does not lock out the people behind it. The liveness
/// check, and readiness when the limit policy exempts it, pass untouched.
pub(crate) async fn limit(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    if guard.unlimited(request.uri().path()) {
        return next.run(request).await;
    }
    let address = address_text(
        client_address(request.extensions()),
        guard.ipv6_client_prefix_bits(),
    );
    let credential = carries_credential(request.headers())
        .then(|| guard.fingerprint(request.headers()))
        .flatten();
    let failed = format!("failed:{address}");
    // A password counts against the address's refused credentials whoever sends it, so a
    // signed-in client cannot try passwords past the throttle either.
    let password = tries_password(request.method(), request.uri().path());
    let refused = match credential.filter(|_| !password) {
        Some(fingerprint) => guard
            .admit(&failed, false)
            .or_else(|wait| {
                if guard.recently_authenticated(fingerprint) {
                    Ok(())
                } else {
                    Err(wait)
                }
            })
            .map_err(|wait| (failed.clone(), wait)),
        None => {
            let client = format!("address:{address}");
            let tried = if password {
                guard
                    .admit(&failed, false)
                    .map_err(|wait| (failed.clone(), wait))
            } else {
                Ok(())
            };
            tried.and_then(|()| guard.admit(&client, true).map_err(|wait| (client, wait)))
        }
    };
    if let Err((client, wait)) = refused {
        return too_many_requests(&client, wait);
    }
    // This layer is added only when the policy has limits, so settings are in force.
    let Some(timeout) = guard.settings().map(|settings| settings.timeout()) else {
        return next.run(request).await;
    };
    let path = request.uri().path().to_owned();
    match tokio::time::timeout(timeout, next.run(request)).await {
        Ok(response) => {
            if response.status() == StatusCode::UNAUTHORIZED {
                if password {
                    guard.charge(&failed);
                } else if let Some(fingerprint) = credential {
                    guard.refused_credential(fingerprint);
                    guard.charge(&failed);
                }
            }
            response
        }
        Err(_) => {
            let seconds = timeout.as_secs();
            tracing::warn!(path, seconds, "a request ran past the timeout");
            ApiError::refused(Reason::RequestTimedOut)
                .with("timeout_seconds", seconds)
                .into_response()
        }
    }
}

/// Just inside authentication: limits the identified actor. A request that carried a
/// credential but acts as nobody reaches here only on a public path, and counts
/// against its client address.
pub(crate) async fn admit(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    if guard.unlimited(request.uri().path()) {
        return next.run(request).await;
    }
    let client = match request.extensions().get::<Actor>() {
        Some(actor) => {
            if let Some(fingerprint) = guard.fingerprint(request.headers()) {
                guard.authenticated(fingerprint);
            }
            Some(format!("actor:{}", actor.id))
        }
        None if carries_credential(request.headers()) => Some(format!(
            "address:{}",
            address_text(
                client_address(request.extensions()),
                guard.ipv6_client_prefix_bits()
            )
        )),
        // Already counted against its address by the outer layer.
        None => None,
    };
    if let Some(client) = client
        && let Err(wait) = guard.admit(&client, true)
    {
        return too_many_requests(&client, wait);
    }
    next.run(request).await
}

impl Guard {
    /// Whether the limits leave `path` alone: the liveness check always, and readiness
    /// when the limit policy exempts it.
    fn unlimited(&self, path: &str) -> bool {
        path == LIVENESS_PATH
            || (path == READINESS_PATH
                && self
                    .policy()
                    .limits
                    .as_ref()
                    .is_some_and(|limits| limits.readiness_exempt))
    }
}

impl InForce {
    /// Why a request to `module` is refused to everyone but administrators, if it is.
    pub(crate) fn refusal(&self, module: &Module) -> Option<ApiError> {
        if let Some(reason) = &self.lockdown {
            return Some(ApiError::refused(Reason::Lockdown).with("reason", reason));
        }
        self.off.get(module.id).map(|reason| {
            ApiError::refused(Reason::ModuleSwitchedOff)
                .with("module_id", module.id)
                .with("module_name", module.name)
                .with("reason", reason)
        })
    }
}

/// `{METHOD} {path}`, cut to the longest audit action on a character boundary.
fn action(method: &Method, path: &str) -> String {
    format!("{method} {path}")
        .chars()
        .take(MAX_ACTION_CHARS)
        .collect()
}

/// Refuses a request to a switched-off module, or to any module in lockdown, unless an
/// administrator sends it. Refused changes are recorded in the audit trail.
pub(crate) async fn switch(
    State((guard, catalog)): State<(Guard, Catalog)>,
    request: Request,
    next: Next,
) -> Response {
    // Only public paths reach this layer without an actor, and they are never module
    // paths.
    let Some(actor) = request
        .extensions()
        .get::<Actor>()
        .filter(|actor| !actor.is_administrator())
    else {
        return next.run(request).await;
    };
    let path = request.uri().path();
    let Some(module) = catalog.module_for_path(path) else {
        return next.run(request).await;
    };
    let Some(error) = guard.in_force().refusal(module) else {
        return next.run(request).await;
    };
    let method = request.method();
    tracing::info!(
        actor = actor.id,
        module = module.id,
        method = %method,
        path,
        code = error.code,
        "refused a request to a switched-off module"
    );
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        // Recorded in the profile's words, as the caller is shown it.
        let shown = match request.extensions().get::<Arc<Localizer>>() {
            Some(localizer) => localizer.localize(&error),
            None => error.clone(),
        };
        guard
            .audit()
            .record_refusal(
                actor,
                client_address(request.extensions()),
                Refusal {
                    action: &action(method, path),
                    target: None,
                    code: shown.code,
                    key: Some(&shown.key),
                    message: &shown.message,
                },
            )
            .await;
    }
    error.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_clients_count_as_their_network() {
        let text = |address: &str, bits| address_text(Some(address.parse().unwrap()), bits);
        assert_eq!(text("203.0.113.9", 64), "203.0.113.9");
        assert_eq!(text("::ffff:203.0.113.9", 64), "203.0.113.9");
        assert_eq!(text("2001:db8:1:2:3:4:5:6", 64), "2001:db8:1:2::/64");
        assert_eq!(text("2001:db8:1:2:ffff::1", 64), "2001:db8:1:2::/64");
        assert_eq!(text("2001:db8:1:2:ffff::1", 48), "2001:db8:1::/48");
        assert_eq!(text("2001:db8:1:2:ffff::1", 1), "::/1");
        assert_eq!(
            text("2001:db8:1:2:ffff::1", 128),
            "2001:db8:1:2:ffff::1/128"
        );
        assert_eq!(address_text(None, 64), "unknown");
    }

    #[test]
    fn actions_are_cut_on_a_character_boundary() {
        let path = format!("/api/v1/notes/{}", "é".repeat(300));
        let long = action(&Method::POST, &path);
        assert_eq!(long.chars().count(), MAX_ACTION_CHARS);
        assert!(long.starts_with("POST /api/v1/notes/éé"));
        assert_eq!(action(&Method::PUT, "/x"), "PUT /x");
    }
}
