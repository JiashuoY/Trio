//! The sign-in policy: how long sessions and sign-in attempts last, and how Trio
//! treats the provider's signing keys.

use std::time::Duration;

use serde_json::json;
use trio_audit::{AuditPolicy, widest_text};

use crate::oidc::{MAX_NAME_CHARS, MAX_SUBJECT_CHARS};
use crate::sessions::MAX_PERSON_ID_CHARS;

/// The seconds between the earliest time PostgreSQL holds, the start of 4714 BC, and
/// 1970. Sessions and sign-in attempts are compared with `now()` minus their length, so
/// a length up to this always stays a time PostgreSQL holds.
const LONGEST_SECONDS: u64 = 210_866_803_200;

/// How long sessions and sign-in attempts last, and how the provider is used.
/// Sign-in is mandatory and sessions always end, so every value is required; Trio
/// holds no values of its own and has no defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    /// The longest a session lasts, however it is used. Whole seconds, at least one.
    pub session_lifetime: Duration,
    /// How long a session lasts without a request. Whole seconds, at least one, and no
    /// longer than [`SessionPolicy::session_lifetime`].
    pub idle_timeout: Duration,
    /// How long a sign-in attempt may take at the provider. Whole seconds, at least
    /// one.
    pub sign_in_attempt_lifetime: Duration,
    /// How long the provider's signing keys are trusted before they are read again.
    pub provider_key_lifetime: Duration,
    /// The shortest wait between two reads of the provider's keys, so unknown key IDs
    /// cannot flood the provider. Shorter than
    /// [`SessionPolicy::provider_key_lifetime`].
    pub provider_key_min_refresh: Duration,
    /// How long a request to the provider may take.
    pub provider_request_timeout: Duration,
    /// How far the clocks of Trio and the provider may disagree when a token's times
    /// are checked. May be zero.
    pub token_clock_leeway: Duration,
    /// The longest page, in characters, sign-in may be asked to return to afterwards.
    /// At least one.
    pub max_return_to_chars: usize,
    /// How precisely a service account's last use is kept: a request writes it again
    /// only once this has passed since the last write, so a busy account does not write
    /// at every request. Zero writes it at every request.
    pub service_account_use_precision: Duration,
}

impl SessionPolicy {
    /// Checks that the values hold together: lifetimes are not zero, the idle timeout
    /// fits in the session lifetime, and keys are read again sooner than they expire.
    /// Run when identity is built, so a policy that does not hold together stops the
    /// start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for (name, value) in [
            ("session_lifetime", self.session_lifetime),
            ("idle_timeout", self.idle_timeout),
            ("sign_in_attempt_lifetime", self.sign_in_attempt_lifetime),
        ] {
            if value.subsec_nanos() != 0 || value.is_zero() {
                problems.push(format!(
                    "{name} must be a whole number of seconds, at least one"
                ));
            }
            if value.as_secs() > LONGEST_SECONDS {
                problems.push(format!(
                    "{name} must be at most {LONGEST_SECONDS} seconds, so PostgreSQL can \
                     compare times with it"
                ));
            }
        }
        for (name, value) in [
            ("provider_key_lifetime", self.provider_key_lifetime),
            ("provider_key_min_refresh", self.provider_key_min_refresh),
            ("provider_request_timeout", self.provider_request_timeout),
        ] {
            if value.is_zero() {
                problems.push(format!("{name} must be above zero"));
            }
        }
        if self.service_account_use_precision.as_secs() > LONGEST_SECONDS {
            problems.push(format!(
                "service_account_use_precision must be at most {LONGEST_SECONDS} seconds, so \
                 PostgreSQL can compare times with it"
            ));
        }
        if self.max_return_to_chars == 0 {
            problems.push("max_return_to_chars must be at least 1".to_owned());
        }
        if self.idle_timeout > self.session_lifetime {
            problems.push("idle_timeout must be no longer than session_lifetime".to_owned());
        }
        if self.provider_key_min_refresh >= self.provider_key_lifetime {
            problems.push(
                "provider_key_min_refresh must be shorter than provider_key_lifetime".to_owned(),
            );
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the session policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }

    /// The session lifetime in whole seconds.
    pub(crate) fn session_seconds(&self) -> i64 {
        seconds(self.session_lifetime)
    }

    /// The idle timeout in whole seconds.
    pub(crate) fn idle_seconds(&self) -> i64 {
        seconds(self.idle_timeout)
    }

    /// The sign-in attempt lifetime in whole seconds.
    pub(crate) fn attempt_seconds(&self) -> i64 {
        seconds(self.sign_in_attempt_lifetime)
    }

    /// Checks that the audit trail's caps leave room for the events sign-in records: a
    /// person signing in and out or having their sessions revoked, and a service
    /// account registered or removed. Run when identity is built, so caps too small for
    /// them stop the start instead of failing every sign-in later.
    pub fn audit_room(audit: &AuditPolicy) -> Result<(), String> {
        let person = Some(MAX_PERSON_ID_CHARS);
        let empty = json!({});
        audit.room_for("identity.sign_in", person, &empty)?;
        audit.room_for("identity.sign_out", person, &empty)?;
        audit.room_for(
            "identity.revoke_sessions",
            person,
            &json!({"revoked_sessions": u64::MAX}),
        )?;
        // Service account names hold no control characters.
        let named = json!({"name": widest_text(MAX_NAME_CHARS, false)});
        let client = Some(MAX_SUBJECT_CHARS);
        audit.room_for("identity.put_service_account", client, &named)?;
        audit.room_for("identity.delete_service_account", client, &named)?;
        Ok(())
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> SessionPolicy {
        SessionPolicy {
            session_lifetime: Duration::from_secs(7_777),
            idle_timeout: Duration::from_secs(1_234),
            sign_in_attempt_lifetime: Duration::from_secs(222),
            provider_key_lifetime: Duration::from_secs(1_111),
            provider_key_min_refresh: Duration::from_secs(17),
            provider_request_timeout: Duration::from_secs(7),
            token_clock_leeway: Duration::from_secs(44),
            max_return_to_chars: 1_357,
            service_account_use_precision: Duration::from_secs(73),
        }
    }
}

fn seconds(duration: Duration) -> i64 {
    // Validation keeps every length at most LONGEST_SECONDS.
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_must_hold_together() {
        let good = SessionPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        // The idle timeout may equal the lifetime, and the leeway and the precision of a
        // service account's last use may be zero.
        let edges = SessionPolicy {
            idle_timeout: good.session_lifetime,
            token_clock_leeway: Duration::ZERO,
            service_account_use_precision: Duration::ZERO,
            ..good.clone()
        };
        assert_eq!(edges.validate(), Ok(()));
        for broken in [
            SessionPolicy {
                session_lifetime: Duration::ZERO,
                ..good.clone()
            },
            SessionPolicy {
                idle_timeout: Duration::from_millis(1_500),
                ..good.clone()
            },
            SessionPolicy {
                idle_timeout: good.session_lifetime + Duration::from_secs(1),
                ..good.clone()
            },
            SessionPolicy {
                sign_in_attempt_lifetime: Duration::ZERO,
                ..good.clone()
            },
            SessionPolicy {
                provider_key_min_refresh: good.provider_key_lifetime,
                ..good.clone()
            },
            SessionPolicy {
                provider_key_min_refresh: Duration::ZERO,
                ..good.clone()
            },
            SessionPolicy {
                provider_request_timeout: Duration::ZERO,
                ..good.clone()
            },
            SessionPolicy {
                session_lifetime: Duration::MAX,
                ..good.clone()
            },
            SessionPolicy {
                session_lifetime: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
            SessionPolicy {
                sign_in_attempt_lifetime: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
            SessionPolicy {
                max_return_to_chars: 0,
                ..good.clone()
            },
            SessionPolicy {
                service_account_use_precision: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
        // The longest lengths PostgreSQL can compare with are allowed.
        let longest = SessionPolicy {
            session_lifetime: Duration::from_secs(LONGEST_SECONDS),
            idle_timeout: Duration::from_secs(LONGEST_SECONDS),
            sign_in_attempt_lifetime: Duration::from_secs(LONGEST_SECONDS),
            ..good.clone()
        };
        assert_eq!(longest.validate(), Ok(()));
    }

    #[test]
    fn the_audit_trail_must_have_room_for_sign_in_events() {
        let audit = AuditPolicy::for_tests();
        assert_eq!(SessionPolicy::audit_room(&audit), Ok(()));
        let short = AuditPolicy {
            max_target_chars: MAX_PERSON_ID_CHARS - 1,
            ..audit.clone()
        };
        let error = SessionPolicy::audit_room(&short).unwrap_err();
        assert!(error.contains("identity.sign_in"), "{error}");
        let client_ids = AuditPolicy {
            max_target_chars: MAX_SUBJECT_CHARS - 1,
            ..audit.clone()
        };
        let error = SessionPolicy::audit_room(&client_ids).unwrap_err();
        assert!(error.contains("service_account"), "{error}");
        let small = AuditPolicy {
            max_detail_bytes: trio_audit::detail_bytes(
                &json!({"name": widest_text(MAX_NAME_CHARS, false)}),
            ) - 1,
            ..audit
        };
        let error = SessionPolicy::audit_room(&small).unwrap_err();
        assert!(error.contains("max_detail_bytes"), "{error}");
    }
}
