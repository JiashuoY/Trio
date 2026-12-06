//! The guard's policy: whether request limits, module switches, and lockdown are on,
//! and the values they keep to. Each is off unless the application turns it on.

use std::time::Duration;

use serde_json::json;
use trio_audit::{AuditPolicy, widest_text};
use trio_core::MAX_MODULE_ID_CHARS;

use crate::{Protection, Settings};

/// What the guard does. Request limits, module switches, and lockdown are each an
/// option that can safely be off, so each is off unless the application gives its
/// policy. Trio holds no values of its own and has no defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardPolicy {
    /// Rate limits per client, the request timeout, and the refusal wait; off when
    /// `None`.
    pub limits: Option<LimitPolicy>,
    /// Module switches; off when `None`.
    pub switches: Option<SwitchPolicy>,
    /// Lockdown, which switches every module off at once; off when `None`.
    pub lockdown: Option<LockdownPolicy>,
}

/// The request limits: the settings a new database starts with, the bounds within which
/// administrators may change them, and how the per-client buckets behave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitPolicy {
    /// Requests each client may send a minute, in a new database.
    pub initial_requests_per_minute: u32,
    /// How long a request may run, in seconds, in a new database.
    pub initial_request_timeout_seconds: u32,
    /// How long a refused client stays refused, in seconds, in a new database; 0 for
    /// no wait.
    pub initial_refusal_wait_seconds: u32,
    /// The most requests a minute an administrator may allow; the least is 1.
    pub max_requests_per_minute: u32,
    /// The longest request timeout an administrator may set, in seconds; the shortest
    /// is 1.
    pub max_request_timeout_seconds: u32,
    /// The longest refusal wait an administrator may set, in seconds; the shortest is 0.
    pub max_refusal_wait_seconds: u32,
    /// How many seconds of a client's allowance its bucket holds, so a burst such as
    /// opening a screen passes.
    pub burst_seconds: u32,
    /// How long a client must have been idle, and out of any refusal wait, before its
    /// bucket may be forgotten. Idle clients are also looked for at most this often,
    /// unless the number of clients has doubled since the last look.
    pub bucket_idle: Duration,
    /// How many client buckets are remembered before idle ones are looked for.
    pub bucket_prune_above: usize,
    /// The most client buckets remembered. Past it the half idle longest are forgotten,
    /// so a flood from many addresses costs bounded memory. Above
    /// [`LimitPolicy::bucket_prune_above`].
    pub max_clients: usize,
    /// How long a credential counts as recently authenticated after its last success,
    /// so it passes the failed-credential throttle of its client address.
    pub recent_authentication: Duration,
    /// The most recently authenticated credentials remembered.
    pub max_recent_credentials: usize,
    /// How many leading bits of an IPv6 client address name one client, so a client
    /// holding a whole network cannot dodge its limit by changing addresses. 1 to 128;
    /// 128 counts every address on its own.
    pub ipv6_client_prefix_bits: u8,
    /// The most refused clients the report of refusals keeps, the most refused first.
    /// The refusals of forgotten clients are kept only for these.
    pub max_refused_reported: usize,
    /// How often every process reads the stored settings again, so a change made
    /// through one process applies in all of them.
    pub refresh_interval: Duration,
    /// Whether the limits leave /health/ready alone, as they leave liveness: a
    /// deployment probing often from one address is then never refused, but anyone may
    /// probe without limit, and each probe opens a storage transaction: with the
    /// embedded adapter it holds the one writer, so a flood of probes can make other
    /// writes wait past `write_wait_timeout`; with PostgreSQL it takes a pool
    /// connection.
    pub readiness_exempt: bool,
}

/// Module switches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchPolicy {
    /// The longest reason a module switch keeps, in characters.
    pub max_reason_chars: usize,
    /// How often every process reads the stored switches again, so a change made
    /// through one process applies in all of them.
    pub refresh_interval: Duration,
}

/// Lockdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockdownPolicy {
    /// The longest reason lockdown keeps, in characters.
    pub max_reason_chars: usize,
    /// How often every process reads the stored lockdown again, so a change made
    /// through one process applies in all of them.
    pub refresh_interval: Duration,
}

impl GuardPolicy {
    /// Checks that the values hold together: nothing that must be above zero is zero,
    /// and the initial settings lie within the bounds. Run when the guard is built, so a
    /// policy that does not hold together stops the start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if let Some(limits) = &self.limits {
            limits.problems(&mut problems);
        }
        let reasons = [
            (
                "switches",
                self.switches
                    .as_ref()
                    .map(|switches| (switches.max_reason_chars, switches.refresh_interval)),
            ),
            (
                "lockdown",
                self.lockdown
                    .as_ref()
                    .map(|lockdown| (lockdown.max_reason_chars, lockdown.refresh_interval)),
            ),
        ];
        for (option, values) in reasons {
            let Some((max_reason_chars, refresh_interval)) = values else {
                continue;
            };
            if max_reason_chars == 0 {
                problems.push(format!("{option}.max_reason_chars must be at least 1"));
            }
            if refresh_interval.is_zero() {
                problems.push(format!("{option}.refresh_interval must be above zero"));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the guard policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }

    /// Checks that the audit trail's caps leave room for the changes the guard records:
    /// new limits, and switch and lockdown changes with the longest reason. Run when the
    /// guard is built, so caps too small for them stop the start instead of refusing
    /// those changes later.
    pub fn audit_room(&self, audit: &AuditPolicy) -> Result<(), String> {
        if let Some(limits) = &self.limits {
            let widest = Settings {
                protection: Protection::Off,
                requests_per_minute: limits.max_requests_per_minute,
                request_timeout_seconds: limits.max_request_timeout_seconds,
                refusal_wait_seconds: limits.max_refusal_wait_seconds,
            };
            audit.room_for("guard.change_limits", None, &json!(widest))?;
        }
        // Reasons are not checked for control characters.
        let detail = |max_reason_chars: usize| {
            json!({
                "state": "off",
                "reason": widest_text(max_reason_chars, true),
            })
        };
        if let Some(switches) = &self.switches {
            audit.room_for(
                "guard.switch_module",
                Some(MAX_MODULE_ID_CHARS),
                &detail(switches.max_reason_chars),
            )?;
        }
        if let Some(lockdown) = &self.lockdown {
            audit.room_for("guard.lockdown", None, &detail(lockdown.max_reason_chars))?;
        }
        Ok(())
    }

    /// Made-up values for Trio's own tests, with limits, switches, and lockdown on. They are not a
    /// recommendation: an application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> GuardPolicy {
        GuardPolicy {
            limits: Some(LimitPolicy::for_tests()),
            switches: Some(SwitchPolicy::for_tests()),
            lockdown: Some(LockdownPolicy::for_tests()),
        }
    }
}

impl LimitPolicy {
    fn problems(&self, problems: &mut Vec<String>) {
        let mut problem = |text: &str| problems.push(format!("limits.{text}"));
        let fits = |value: u32| i32::try_from(value).is_ok();
        if self.max_requests_per_minute == 0 {
            problem("max_requests_per_minute must be at least 1");
        }
        if self.max_request_timeout_seconds == 0 {
            problem("max_request_timeout_seconds must be at least 1");
        }
        if !fits(self.max_requests_per_minute)
            || !fits(self.max_request_timeout_seconds)
            || !fits(self.max_refusal_wait_seconds)
        {
            problem("the bounds must fit a PostgreSQL integer");
        }
        if !(1..=self.max_requests_per_minute).contains(&self.initial_requests_per_minute) {
            problem("initial_requests_per_minute must be 1 to max_requests_per_minute");
        }
        if !(1..=self.max_request_timeout_seconds).contains(&self.initial_request_timeout_seconds) {
            problem("initial_request_timeout_seconds must be 1 to max_request_timeout_seconds");
        }
        if self.initial_refusal_wait_seconds > self.max_refusal_wait_seconds {
            problem("initial_refusal_wait_seconds must be 0 to max_refusal_wait_seconds");
        }
        if self.burst_seconds == 0 {
            problem("burst_seconds must be at least 1");
        }
        if self.bucket_idle.is_zero() {
            problem("bucket_idle must be above zero");
        }
        if self.bucket_prune_above == 0 {
            problem("bucket_prune_above must be at least 1");
        }
        if self.max_clients <= self.bucket_prune_above {
            problem("max_clients must be above bucket_prune_above");
        }
        if self.recent_authentication.is_zero() {
            problem("recent_authentication must be above zero");
        }
        if self.max_recent_credentials == 0 {
            problem("max_recent_credentials must be at least 1");
        }
        if !(1..=128).contains(&self.ipv6_client_prefix_bits) {
            problem("ipv6_client_prefix_bits must be 1 to 128");
        }
        if self.max_refused_reported == 0 {
            problem("max_refused_reported must be at least 1");
        }
        if self.refresh_interval.is_zero() {
            problem("refresh_interval must be above zero");
        }
    }

    /// The settings a new database starts with: protection on, at the initial values.
    pub fn initial_settings(&self) -> Settings {
        Settings {
            protection: Protection::On,
            requests_per_minute: self.initial_requests_per_minute,
            request_timeout_seconds: self.initial_request_timeout_seconds,
            refusal_wait_seconds: self.initial_refusal_wait_seconds,
        }
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> LimitPolicy {
        LimitPolicy {
            initial_requests_per_minute: 840,
            initial_request_timeout_seconds: 27,
            initial_refusal_wait_seconds: 0,
            max_requests_per_minute: 54_321,
            max_request_timeout_seconds: 1_234,
            max_refusal_wait_seconds: 2_345,
            burst_seconds: 15,
            bucket_idle: Duration::from_secs(321),
            bucket_prune_above: 333,
            max_clients: 4_444,
            recent_authentication: Duration::from_secs(456),
            max_recent_credentials: 555,
            ipv6_client_prefix_bits: 61,
            max_refused_reported: 29,
            refresh_interval: Duration::from_secs(47),
            readiness_exempt: false,
        }
    }
}

impl SwitchPolicy {
    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> SwitchPolicy {
        SwitchPolicy {
            max_reason_chars: 77,
            refresh_interval: Duration::from_secs(53),
        }
    }
}

impl LockdownPolicy {
    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> LockdownPolicy {
        LockdownPolicy {
            max_reason_chars: 71,
            refresh_interval: Duration::from_secs(59),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_trail_must_have_room_for_the_guards_changes() {
        let audit = AuditPolicy::for_tests();
        assert_eq!(GuardPolicy::for_tests().audit_room(&audit), Ok(()));
        let short_targets = AuditPolicy {
            max_target_chars: MAX_MODULE_ID_CHARS - 1,
            ..audit.clone()
        };
        let error = GuardPolicy::for_tests()
            .audit_room(&short_targets)
            .unwrap_err();
        assert!(error.contains("guard.switch_module"), "{error}");
        // Without switches, no module ID is recorded as a target.
        let limits_only = GuardPolicy {
            switches: None,
            ..GuardPolicy::for_tests()
        };
        assert_eq!(limits_only.audit_room(&short_targets), Ok(()));
        let long_reasons = GuardPolicy {
            limits: None,
            switches: Some(SwitchPolicy {
                max_reason_chars: audit.max_detail_bytes,
                ..SwitchPolicy::for_tests()
            }),
            lockdown: None,
        };
        let error = long_reasons.audit_room(&audit).unwrap_err();
        assert!(error.contains("guard.switch_module"), "{error}");
        let long_lockdown = GuardPolicy {
            limits: None,
            switches: None,
            lockdown: Some(LockdownPolicy {
                max_reason_chars: audit.max_detail_bytes,
                ..LockdownPolicy::for_tests()
            }),
        };
        let error = long_lockdown.audit_room(&audit).unwrap_err();
        assert!(error.contains("guard.lockdown"), "{error}");
        let off = GuardPolicy {
            limits: None,
            switches: None,
            lockdown: None,
        };
        let tiny = AuditPolicy {
            max_target_chars: 1,
            max_detail_bytes: trio_audit::detail_bytes(
                &json!({"code": "", "key": "", "message": ""}),
            ),
            ..audit
        };
        assert_eq!(off.audit_room(&tiny), Ok(()));
    }

    #[test]
    fn a_policy_must_hold_together() {
        let good = GuardPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        let limits = LimitPolicy::for_tests();
        // Everything off needs nothing else; the initial values may sit on the bounds.
        let off = GuardPolicy {
            limits: None,
            switches: None,
            lockdown: None,
        };
        assert_eq!(off.validate(), Ok(()));
        let edges = GuardPolicy {
            limits: Some(LimitPolicy {
                initial_requests_per_minute: limits.max_requests_per_minute,
                initial_request_timeout_seconds: limits.max_request_timeout_seconds,
                initial_refusal_wait_seconds: limits.max_refusal_wait_seconds,
                ..limits.clone()
            }),
            ..good.clone()
        };
        assert_eq!(edges.validate(), Ok(()));
        let with = |limits: LimitPolicy| GuardPolicy {
            limits: Some(limits),
            ..good.clone()
        };
        for broken in [
            GuardPolicy {
                switches: Some(SwitchPolicy {
                    max_reason_chars: 0,
                    ..SwitchPolicy::for_tests()
                }),
                ..good.clone()
            },
            GuardPolicy {
                switches: Some(SwitchPolicy {
                    refresh_interval: Duration::ZERO,
                    ..SwitchPolicy::for_tests()
                }),
                ..good.clone()
            },
            GuardPolicy {
                lockdown: Some(LockdownPolicy {
                    max_reason_chars: 0,
                    ..LockdownPolicy::for_tests()
                }),
                ..good.clone()
            },
            GuardPolicy {
                lockdown: Some(LockdownPolicy {
                    refresh_interval: Duration::ZERO,
                    ..LockdownPolicy::for_tests()
                }),
                ..good.clone()
            },
            with(LimitPolicy {
                initial_requests_per_minute: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                initial_requests_per_minute: limits.max_requests_per_minute + 1,
                ..limits.clone()
            }),
            with(LimitPolicy {
                initial_request_timeout_seconds: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                initial_request_timeout_seconds: limits.max_request_timeout_seconds + 1,
                ..limits.clone()
            }),
            with(LimitPolicy {
                initial_refusal_wait_seconds: limits.max_refusal_wait_seconds + 1,
                ..limits.clone()
            }),
            with(LimitPolicy {
                max_requests_per_minute: u32::MAX,
                ..limits.clone()
            }),
            with(LimitPolicy {
                burst_seconds: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                bucket_idle: Duration::ZERO,
                ..limits.clone()
            }),
            with(LimitPolicy {
                bucket_prune_above: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                max_clients: limits.bucket_prune_above,
                ..limits.clone()
            }),
            with(LimitPolicy {
                recent_authentication: Duration::ZERO,
                ..limits.clone()
            }),
            with(LimitPolicy {
                max_recent_credentials: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                ipv6_client_prefix_bits: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                ipv6_client_prefix_bits: 129,
                ..limits.clone()
            }),
            with(LimitPolicy {
                max_refused_reported: 0,
                ..limits.clone()
            }),
            with(LimitPolicy {
                refresh_interval: Duration::ZERO,
                ..limits.clone()
            }),
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }
}
