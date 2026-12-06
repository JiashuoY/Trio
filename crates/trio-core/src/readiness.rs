//! Readiness: whether the service can do its work now, as a load balancer or an
//! orchestrator asks before sending it requests.
//!
//! Readiness is served at [`READINESS_PATH`](crate::READINESS_PATH) only when the
//! application chooses it, with [`App::serve_readiness`](crate::App::serve_readiness).
//! It runs Trio's own storage check, named `storage`, which opens a storage transaction
//! and drops it unused, and every check the application added with
//! [`App::readiness_check`](crate::App::readiness_check), all at once, each bounded by the
//! policy's [`check_timeout`](ReadinessPolicy::check_timeout). A check that errs or runs
//! past it has failed.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tokio::task::JoinSet;

use crate::storage::Store;

/// What one readiness check gives: `Ok` when what it checks is ready, or why not. The
/// message is logged, never shown in the answer.
pub type ReadyFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// A readiness check: called once for each readiness request.
pub type ReadyCheck = Arc<dyn Fn() -> ReadyFuture + Send + Sync>;

/// The name of Trio's own storage check, which an application's check may not take.
pub const STORAGE_CHECK: &str = "storage";

/// How readiness answers. Every value is required; Trio holds no values of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessPolicy {
    /// How long one check may take before it counts as failed. Above zero.
    pub check_timeout: Duration,
    /// Whether a not-ready answer names the failed checks.
    pub show_failed_checks: bool,
}

impl ReadinessPolicy {
    /// Checks that the values hold together.
    pub fn validate(&self) -> Result<(), String> {
        if self.check_timeout.is_zero() {
            return Err("readiness check_timeout must be above zero".to_owned());
        }
        Ok(())
    }
}

/// Whether `name` may name an application's readiness check: lowercase ASCII letters,
/// digits, and `-`, not empty.
pub(crate) fn valid_check_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// What the readiness handler holds: the store, the application's checks, and the
/// policy.
#[derive(Clone)]
pub(crate) struct Readiness {
    pub(crate) store: Store,
    pub(crate) checks: Arc<[(&'static str, ReadyCheck)]>,
    pub(crate) policy: ReadinessPolicy,
}

impl Readiness {
    /// Runs every check at once and answers 200 `{"status": "ready"}` when all pass, or
    /// 503 `{"status": "not_ready"}`, with the failed checks' names in order, storage
    /// first, when the policy shows them.
    pub(crate) async fn answer(self) -> Response {
        let timeout = self.policy.check_timeout;
        let store = self.store.clone();
        let storage: ReadyCheck = Arc::new(move || {
            let store = store.clone();
            Box::pin(async move {
                // Dropped unused, the transaction rolls back: a round trip that changes
                // nothing.
                store
                    .begin()
                    .await
                    .map(drop)
                    .map_err(|error| error.to_string())
            })
        });
        let named = std::iter::once((STORAGE_CHECK, storage)).chain(self.checks.iter().cloned());
        let mut running = JoinSet::new();
        let mut tasks = Vec::new();
        for (index, (name, check)) in named.enumerate() {
            // The check is called inside its task, so a check that panics while making
            // its future fails like one whose future panics.
            let task = running.spawn(async move { bounded(index, name, timeout, check()).await });
            tasks.push((task.id(), (index, name)));
        }
        let mut failed = Vec::new();
        while let Some(outcome) = running.join_next().await {
            match outcome {
                Ok(Some(failure)) => failed.push(failure),
                Ok(None) => {}
                // A check that panicked has failed too.
                Err(error) => {
                    if let Some((_, (index, name))) = tasks.iter().find(|(id, _)| *id == error.id())
                    {
                        tracing::warn!(check = name, %error, "a readiness check failed");
                        failed.push((*index, *name));
                    }
                }
            }
        }
        if failed.is_empty() {
            return Json(json!({"status": "ready"})).into_response();
        }
        failed.sort_unstable();
        let body = if self.policy.show_failed_checks {
            let names: Vec<&str> = failed.iter().map(|(_, name)| *name).collect();
            json!({"status": "not_ready", "failed": names})
        } else {
            json!({"status": "not_ready"})
        };
        (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
    }
}

/// Runs `check` within `timeout`; its index and name when it failed, logged at warn
/// with its message.
async fn bounded(
    index: usize,
    name: &'static str,
    timeout: Duration,
    check: ReadyFuture,
) -> Option<(usize, &'static str)> {
    let message = match tokio::time::timeout(timeout, check).await {
        Ok(Ok(())) => return None,
        Ok(Err(message)) => message,
        Err(_) => format!("took longer than {} ms", timeout.as_millis()),
    };
    tracing::warn!(check = name, message, "a readiness check failed");
    Some((index, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timeout_must_be_above_zero() {
        let policy = ReadinessPolicy {
            check_timeout: Duration::ZERO,
            show_failed_checks: true,
        };
        assert_eq!(
            policy.validate(),
            Err("readiness check_timeout must be above zero".to_owned())
        );
        let policy = ReadinessPolicy {
            check_timeout: Duration::from_millis(750),
            ..policy
        };
        assert_eq!(policy.validate(), Ok(()));
    }

    #[test]
    fn check_names_are_lowercase_letters_digits_and_dashes() {
        for good in ["queue", "mail-relay", "cache2"] {
            assert!(valid_check_name(good), "{good}");
        }
        for bad in ["", "Queue", "mail relay", "mail_relay", "é"] {
            assert!(!valid_check_name(bad), "{bad}");
        }
    }
}
