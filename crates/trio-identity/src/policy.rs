//! The sign-in policy: how long sessions last, and the way people sign in: through an
//! OpenID Connect provider, with how long attempts last and how Trio treats the
//! provider's signing keys, or with local accounts, with their passwords' bounds and
//! hashing costs.

use std::time::Duration;

use serde_json::json;
use trio_audit::{AuditPolicy, widest_text};

use crate::oidc::{MAX_EMAIL_CHARS, MAX_NAME_CHARS, MAX_SUBJECT_CHARS};
use crate::sessions::MAX_PERSON_ID_CHARS;

/// The seconds between the earliest time PostgreSQL holds, the start of 4714 BC, and
/// 1970. Sessions and sign-in attempts are compared with the current time minus their
/// length, so a length up to this always stays a time every storage adapter holds.
const LONGEST_SECONDS: u64 = 210_866_803_200;

/// How long sessions last, whichever way people sign in. Sign-in is mandatory and
/// sessions always end, so every value is required; Trio holds no values of its own and
/// has no defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    /// The longest a session lasts, however it is used. Whole seconds, at least one.
    pub session_lifetime: Duration,
    /// How long a session lasts without a request. Whole seconds, at least one, and no
    /// longer than [`SessionPolicy::session_lifetime`].
    pub idle_timeout: Duration,
    /// The longest page, in characters, sign-in may be asked to return to afterwards.
    /// At least one.
    pub max_return_to_chars: usize,
}

/// How people sign in. Sign-in is the core of every Trio application, and Trio does not
/// choose for one: the profile names its way explicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignIn {
    /// Through an OpenID Connect provider, which also says who is an administrator;
    /// programs act as service accounts with the provider's client-credentials tokens.
    OpenIdConnect(OidcPolicy),
    /// With a person ID and a password kept by the application itself, in accounts
    /// administrators create. There are no service accounts.
    LocalAccounts(LocalAccountPolicy),
}

/// A way of signing in without its policy: whose configuration Trio reads for an
/// application that signs people in with components of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInKind {
    /// Through an OpenID Connect provider.
    OpenIdConnect,
    /// With local accounts.
    LocalAccounts,
}

/// How sign-in attempts last, and how Trio treats the OpenID Connect provider and its
/// signing keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcPolicy {
    /// How long a sign-in attempt may take at the provider. Whole seconds, at least
    /// one.
    pub sign_in_attempt_lifetime: Duration,
    /// How long the provider's signing keys are trusted before they are read again.
    pub provider_key_lifetime: Duration,
    /// The shortest wait between two reads of the provider's keys, so unknown key IDs
    /// cannot flood the provider. Shorter than
    /// [`OidcPolicy::provider_key_lifetime`].
    pub provider_key_min_refresh: Duration,
    /// How long a request to the provider may take.
    pub provider_request_timeout: Duration,
    /// How far the clocks of Trio and the provider may disagree when a token's times
    /// are checked. May be zero.
    pub token_clock_leeway: Duration,
    /// How precisely a service account's last use is kept: a request writes it again
    /// only once this has passed since the last write, so a busy account does not write
    /// at every request. Zero writes it at every request.
    pub service_account_use_precision: Duration,
}

/// The passwords of local accounts, and how they are hashed. Passwords are hashed with
/// Argon2id; only the hash is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAccountPolicy {
    /// The shortest password, in characters. At least one.
    pub min_password_chars: usize,
    /// The longest password, in characters, so a sign-in cannot ask for an unbounded
    /// hash. At least [`LocalAccountPolicy::min_password_chars`].
    pub max_password_chars: usize,
    /// The memory each hash uses, in KiB; at least 8 for each lane.
    pub hash_memory_kib: u32,
    /// How many passes each hash makes over its memory. At least one.
    pub hash_iterations: u32,
    /// How many lanes each hash uses. At least one.
    pub hash_parallelism: u32,
    /// The most passwords hashed or checked at once, across sign-ins and account
    /// changes; more wait their turn. Each takes a thread and the hash's memory while it
    /// runs, so this bounds what a flood of sign-ins costs. At least one.
    pub max_concurrent_hashes: usize,
}

/// Collects a problem for each length that is zero or not whole seconds, or too long
/// for storage to compare times with.
fn check_lengths(problems: &mut Vec<String>, lengths: &[(&str, Duration)]) {
    for (name, value) in lengths {
        if value.subsec_nanos() != 0 || value.is_zero() {
            problems.push(format!(
                "{name} must be a whole number of seconds, at least one"
            ));
        }
        if value.as_secs() > LONGEST_SECONDS {
            problems.push(format!(
                "{name} must be at most {LONGEST_SECONDS} seconds, so storage can compare \
                 times with it"
            ));
        }
    }
}

fn verdict(what: &str, problems: Vec<String>) -> Result<(), String> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the {what} does not hold together: {}",
            problems.join("; ")
        ))
    }
}

impl SessionPolicy {
    /// Checks that the values hold together: lifetimes are whole seconds and not zero,
    /// and the idle timeout fits in the session lifetime. Run when identity is built, so
    /// a policy that does not hold together stops the start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        check_lengths(
            &mut problems,
            &[
                ("session_lifetime", self.session_lifetime),
                ("idle_timeout", self.idle_timeout),
            ],
        );
        if self.max_return_to_chars == 0 {
            problems.push("max_return_to_chars must be at least 1".to_owned());
        }
        if self.idle_timeout > self.session_lifetime {
            problems.push("idle_timeout must be no longer than session_lifetime".to_owned());
        }
        verdict("session policy", problems)
    }

    /// The session lifetime in whole seconds.
    pub(crate) fn session_seconds(&self) -> i64 {
        seconds(self.session_lifetime)
    }

    /// Checks that the audit trail's caps leave room for the events every way of
    /// signing in records: a person signing in and out or having their sessions
    /// revoked. Run when identity is built, so caps too small for them stop the start
    /// instead of failing every sign-in later.
    pub fn audit_room(audit: &AuditPolicy) -> Result<(), String> {
        let person = Some(MAX_PERSON_ID_CHARS);
        let empty = json!({});
        audit.room_for("identity.sign_in", person, &empty)?;
        audit.room_for("identity.sign_out", person, &empty)?;
        audit.room_for("identity.session_delegated", person, &empty)?;
        audit.room_for("identity.delegated_session_ended", person, &empty)?;
        audit.room_for(
            "identity.revoke_sessions",
            person,
            &json!({"revoked_sessions": u64::MAX}),
        )?;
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
            max_return_to_chars: 1_357,
        }
    }
}

impl SignIn {
    /// The way, without its policy.
    pub fn kind(&self) -> SignInKind {
        match self {
            SignIn::OpenIdConnect(_) => SignInKind::OpenIdConnect,
            SignIn::LocalAccounts(_) => SignInKind::LocalAccounts,
        }
    }

    /// Checks that the chosen way's values hold together.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            SignIn::OpenIdConnect(policy) => policy.validate(),
            SignIn::LocalAccounts(policy) => policy.validate(),
        }
    }

    /// Checks that the audit trail's caps leave room for the events of the chosen way
    /// of signing in, on top of [`SessionPolicy::audit_room`].
    pub fn audit_room(&self, audit: &AuditPolicy) -> Result<(), String> {
        SessionPolicy::audit_room(audit)?;
        match self {
            SignIn::OpenIdConnect(_) => {
                // Service account names hold no control characters.
                let named = json!({"name": widest_text(MAX_NAME_CHARS, false)});
                let client = Some(MAX_SUBJECT_CHARS);
                audit.room_for("identity.put_service_account", client, &named)?;
                audit.room_for("identity.delete_service_account", client, &named)?;
            }
            SignIn::LocalAccounts(_) => {
                let person = Some(MAX_PERSON_ID_CHARS);
                // Names and email addresses hold no control characters, but may hold
                // any other character.
                let created = json!({
                    "name": widest_text(MAX_NAME_CHARS, false),
                    "email": widest_text(MAX_EMAIL_CHARS, false),
                    "administrator": false,
                });
                audit.room_for("identity.create_account", person, &created)?;
                audit.room_for(
                    "identity.change_password",
                    person,
                    &json!({"revoked_sessions": u64::MAX}),
                )?;
                let switched = json!({"enabled": false, "revoked_sessions": u64::MAX});
                audit.room_for("identity.enable_account", person, &switched)?;
            }
        }
        Ok(())
    }

    /// The OpenID Connect choice with made-up values for Trio's own tests.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn oidc_for_tests() -> SignIn {
        SignIn::OpenIdConnect(OidcPolicy::for_tests())
    }

    /// The local accounts choice with made-up values for Trio's own tests.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn local_for_tests() -> SignIn {
        SignIn::LocalAccounts(LocalAccountPolicy::for_tests())
    }
}

impl OidcPolicy {
    /// Checks that the values hold together: lengths are not zero, and the provider's
    /// keys are read again sooner than they expire.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        check_lengths(
            &mut problems,
            &[("sign_in_attempt_lifetime", self.sign_in_attempt_lifetime)],
        );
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
                 storage can compare times with it"
            ));
        }
        if self.provider_key_min_refresh >= self.provider_key_lifetime {
            problems.push(
                "provider_key_min_refresh must be shorter than provider_key_lifetime".to_owned(),
            );
        }
        verdict("OpenID Connect policy", problems)
    }

    /// The sign-in attempt lifetime in whole seconds.
    pub(crate) fn attempt_seconds(&self) -> i64 {
        seconds(self.sign_in_attempt_lifetime)
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> OidcPolicy {
        OidcPolicy {
            sign_in_attempt_lifetime: Duration::from_secs(222),
            provider_key_lifetime: Duration::from_secs(1_111),
            provider_key_min_refresh: Duration::from_secs(17),
            provider_request_timeout: Duration::from_secs(7),
            token_clock_leeway: Duration::from_secs(44),
            service_account_use_precision: Duration::from_secs(73),
        }
    }
}

impl LocalAccountPolicy {
    /// Checks that the values hold together: the password lengths are in order, and
    /// Argon2id accepts the hash's costs.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.min_password_chars == 0 {
            problems.push("min_password_chars must be at least 1".to_owned());
        }
        if self.max_password_chars < self.min_password_chars {
            problems.push("max_password_chars must be at least min_password_chars".to_owned());
        }
        if self.max_concurrent_hashes == 0 {
            problems.push("max_concurrent_hashes must be at least 1".to_owned());
        }
        if let Err(error) = self.hash_params() {
            problems.push(format!(
                "hash_memory_kib, hash_iterations, and hash_parallelism are not costs \
                 Argon2id accepts: {error}"
            ));
        }
        verdict("local account policy", problems)
    }

    /// The Argon2id costs.
    pub(crate) fn hash_params(&self) -> Result<argon2::Params, argon2::Error> {
        argon2::Params::new(
            self.hash_memory_kib,
            self.hash_iterations,
            self.hash_parallelism,
            None,
        )
    }

    /// Made-up values for Trio's own tests, cheap to hash. They are not a
    /// recommendation: an application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> LocalAccountPolicy {
        LocalAccountPolicy {
            min_password_chars: 9,
            max_password_chars: 93,
            hash_memory_kib: 64,
            hash_iterations: 1,
            hash_parallelism: 1,
            max_concurrent_hashes: 3,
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
    fn a_session_policy_must_hold_together() {
        let good = SessionPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        // The idle timeout may equal the lifetime.
        let edges = SessionPolicy {
            idle_timeout: good.session_lifetime,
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
                session_lifetime: Duration::MAX,
                ..good.clone()
            },
            SessionPolicy {
                session_lifetime: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
            SessionPolicy {
                max_return_to_chars: 0,
                ..good.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
        // The longest lengths storage can compare with are allowed.
        let longest = SessionPolicy {
            session_lifetime: Duration::from_secs(LONGEST_SECONDS),
            idle_timeout: Duration::from_secs(LONGEST_SECONDS),
            ..good.clone()
        };
        assert_eq!(longest.validate(), Ok(()));
    }

    #[test]
    fn an_openid_connect_policy_must_hold_together() {
        let good = OidcPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        // The leeway and the precision of a service account's last use may be zero.
        let edges = OidcPolicy {
            token_clock_leeway: Duration::ZERO,
            service_account_use_precision: Duration::ZERO,
            sign_in_attempt_lifetime: Duration::from_secs(LONGEST_SECONDS),
            ..good.clone()
        };
        assert_eq!(edges.validate(), Ok(()));
        for broken in [
            OidcPolicy {
                sign_in_attempt_lifetime: Duration::ZERO,
                ..good.clone()
            },
            OidcPolicy {
                sign_in_attempt_lifetime: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
            OidcPolicy {
                provider_key_min_refresh: good.provider_key_lifetime,
                ..good.clone()
            },
            OidcPolicy {
                provider_key_min_refresh: Duration::ZERO,
                ..good.clone()
            },
            OidcPolicy {
                provider_request_timeout: Duration::ZERO,
                ..good.clone()
            },
            OidcPolicy {
                service_account_use_precision: Duration::from_secs(LONGEST_SECONDS + 1),
                ..good.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }

    #[test]
    fn a_local_account_policy_must_hold_together() {
        let good = LocalAccountPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        let edges = LocalAccountPolicy {
            min_password_chars: 1,
            max_password_chars: 1,
            ..good.clone()
        };
        assert_eq!(edges.validate(), Ok(()));
        for broken in [
            LocalAccountPolicy {
                min_password_chars: 0,
                ..good.clone()
            },
            LocalAccountPolicy {
                max_password_chars: good.min_password_chars - 1,
                ..good.clone()
            },
            LocalAccountPolicy {
                hash_memory_kib: 7,
                ..good.clone()
            },
            LocalAccountPolicy {
                hash_iterations: 0,
                ..good.clone()
            },
            LocalAccountPolicy {
                hash_parallelism: 0,
                ..good.clone()
            },
            LocalAccountPolicy {
                max_concurrent_hashes: 0,
                ..good.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }

    #[test]
    fn the_audit_trail_must_have_room_for_sign_in_events() {
        let audit = AuditPolicy::for_tests();
        for sign_in in [SignIn::oidc_for_tests(), SignIn::local_for_tests()] {
            assert_eq!(sign_in.audit_room(&audit), Ok(()));
            let short = AuditPolicy {
                max_target_chars: MAX_PERSON_ID_CHARS - 1,
                ..audit.clone()
            };
            let error = sign_in.audit_room(&short).unwrap_err();
            assert!(error.contains("identity.sign_in"), "{error}");
        }
        let client_ids = AuditPolicy {
            max_target_chars: MAX_SUBJECT_CHARS - 1,
            ..audit.clone()
        };
        let error = SignIn::oidc_for_tests()
            .audit_room(&client_ids)
            .unwrap_err();
        assert!(error.contains("service_account"), "{error}");
        // Local accounts name no client.
        assert_eq!(SignIn::local_for_tests().audit_room(&client_ids), Ok(()));
        let small = AuditPolicy {
            max_detail_bytes: trio_audit::detail_bytes(
                &json!({"name": widest_text(MAX_NAME_CHARS, false)}),
            ) - 1,
            ..audit
        };
        for sign_in in [SignIn::oidc_for_tests(), SignIn::local_for_tests()] {
            let error = sign_in.audit_room(&small).unwrap_err();
            assert!(error.contains("max_detail_bytes"), "{error}");
        }
    }
}
