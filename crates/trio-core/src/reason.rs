//! Why Trio refuses a request: every refusal of Trio's own code is a [`Reason`], with a
//! status, a stable code, a message key, and the parameters its message may show.
//!
//! The English texts are in Trio's own pack, `crates/trio-core/packs/en.json`, one per
//! key. A profile can show its own texts for each reason: `Reason` is exhaustive, so a
//! profile's `match` names every reason, and a new reason breaks that build on purpose.

use axum::http::StatusCode;

macro_rules! reasons {
    ($(
        $(#[doc = $doc:literal])*
        $variant:ident => ($status:ident, $code:literal, $key:literal, [$($parameter:literal),*]),
    )*) => {
        /// Why Trio refuses a request.
        ///
        /// Codes are not unique: two reasons may share a code, as
        /// [`Reason::QueryBeforeTooSmall`] and [`Reason::QueryLimitOutOfRange`] share
        /// `invalid_query`. Keys are unique: each is `trio.` and the variant's name in
        /// snake case.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Reason {
            $(
                $(#[doc = $doc])*
                $variant,
            )*
        }

        impl Reason {
            /// Every reason, in declaration order.
            pub const ALL: &'static [Reason] = &[$(Reason::$variant),*];

            /// The HTTP status of a refusal for this reason.
            #[must_use]
            pub fn status(self) -> StatusCode {
                match self {
                    $(Reason::$variant => StatusCode::$status,)*
                }
            }

            /// The stable snake_case machine code. Several reasons may share one.
            #[must_use]
            pub fn code(self) -> &'static str {
                match self {
                    $(Reason::$variant => $code,)*
                }
            }

            /// The message key, `trio.` and the variant's name in snake case.
            #[must_use]
            pub fn key(self) -> &'static str {
                match self {
                    $(Reason::$variant => $key,)*
                }
            }

            /// The parameters a refusal for this reason may carry, and its message may
            /// show.
            #[must_use]
            pub fn parameters(self) -> &'static [&'static str] {
                match self {
                    $(Reason::$variant => &[$($parameter),*],)*
                }
            }
        }
    };
}

reasons! {
    /// The request names nobody who has signed in.
    Unauthenticated => (UNAUTHORIZED, "unauthenticated", "trio.unauthenticated", []),
    /// Only administrators may do this.
    AdministratorsOnly => (FORBIDDEN, "administrators_only", "trio.administrators_only", []),
    /// Nothing is served at the path.
    NothingServed => (NOT_FOUND, "not_found", "trio.nothing_served", []),
    /// No module has the ID.
    ModuleNotFound => (NOT_FOUND, "module_not_found", "trio.module_not_found", ["module_id"]),
    /// A failure the caller cannot act on.
    Internal => (INTERNAL_SERVER_ERROR, "internal_error", "trio.internal", []),
    /// Storage failed; the failure is logged.
    StorageUnavailable => (INTERNAL_SERVER_ERROR, "storage_error", "trio.storage_unavailable", []),
    /// The body is not sent as JSON.
    UnsupportedMediaType => (UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type", "trio.unsupported_media_type", []),
    /// The body is larger than the service accepts.
    BodyTooLarge => (PAYLOAD_TOO_LARGE, "body_too_large", "trio.body_too_large", []),
    /// The body cannot be read as the expected input.
    InvalidBody => (BAD_REQUEST, "invalid_body", "trio.invalid_body", ["detail"]),
    /// The query string cannot be read as the expected input.
    InvalidQuery => (BAD_REQUEST, "invalid_query", "trio.invalid_query", ["detail"]),
    /// The form cannot be read as the expected input.
    InvalidForm => (BAD_REQUEST, "invalid_form", "trio.invalid_form", ["detail"]),
    /// The client sent too many requests and must wait.
    TooManyRequests => (TOO_MANY_REQUESTS, "too_many_requests", "trio.too_many_requests", ["retry_after_seconds"]),
    /// The request ran past the timeout and was stopped.
    RequestTimedOut => (REQUEST_TIMEOUT, "request_timed_out", "trio.request_timed_out", ["timeout_seconds"]),
    /// Lockdown is in force.
    Lockdown => (FORBIDDEN, "lockdown", "trio.lockdown", ["reason"]),
    /// The module is switched off.
    ModuleSwitchedOff => (FORBIDDEN, "module_switched_off", "trio.module_switched_off", ["module_id", "module_name", "reason"]),
    /// The module is planned and serves nothing to switch.
    ModulePlanned => (CONFLICT, "module_planned", "trio.module_planned", ["module_id", "module_name"]),
    /// A switch or lockdown needs a reason.
    ReasonRequired => (BAD_REQUEST, "reason_required", "trio.reason_required", []),
    /// A switch or lockdown reason is too long.
    ReasonTooLong => (BAD_REQUEST, "reason_too_long", "trio.reason_too_long", ["max"]),
    /// Requests per minute lie outside the policy's bounds.
    RequestsPerMinuteOutOfRange => (BAD_REQUEST, "requests_per_minute_out_of_range", "trio.requests_per_minute_out_of_range", ["max"]),
    /// The request timeout lies outside the policy's bounds.
    RequestTimeoutOutOfRange => (BAD_REQUEST, "request_timeout_out_of_range", "trio.request_timeout_out_of_range", ["max"]),
    /// The refusal wait lies outside the policy's bounds.
    RefusalWaitOutOfRange => (BAD_REQUEST, "refusal_wait_out_of_range", "trio.refusal_wait_out_of_range", ["max"]),
    /// An audit query's `before` is not a position.
    QueryBeforeTooSmall => (BAD_REQUEST, "invalid_query", "trio.query_before_too_small", []),
    /// An audit query's `limit` lies outside the policy's bounds.
    QueryLimitOutOfRange => (BAD_REQUEST, "invalid_query", "trio.query_limit_out_of_range", ["max"]),
    /// A sign-in's `return_to` is not a path of the application outside `/auth/`.
    InvalidReturnTo => (BAD_REQUEST, "invalid_return_to", "trio.invalid_return_to", ["max"]),
    /// The identity provider cannot be reached.
    SignInUnavailable => (SERVICE_UNAVAILABLE, "sign_in_unavailable", "trio.sign_in_unavailable", []),
    /// A sign-in did not finish.
    SignInFailed => (BAD_REQUEST, "sign_in_failed", "trio.sign_in_failed", []),
    /// A sign-in attempt has expired or belongs to another browser.
    SignInExpired => (BAD_REQUEST, "sign_in_expired", "trio.sign_in_expired", []),
    /// A sign-in was cancelled.
    SignInCancelled => (FORBIDDEN, "sign_in_cancelled", "trio.sign_in_cancelled", []),
    /// Another account already signs in with the person ID.
    AccountConflict => (CONFLICT, "account_conflict", "trio.account_conflict", []),
    /// A request that changes data comes from another origin.
    CrossOriginRequest => (FORBIDDEN, "cross_origin_request", "trio.cross_origin_request", []),
    /// The access token is not valid.
    AccessTokenInvalid => (UNAUTHORIZED, "access_token_invalid", "trio.access_token_invalid", []),
    /// The client is not registered as a service account.
    ServiceAccountUnknown => (FORBIDDEN, "service_account_unknown", "trio.service_account_unknown", []),
    /// A password's length lies outside the policy's bounds.
    PasswordLength => (BAD_REQUEST, "password_length", "trio.password_length", ["min", "max"]),
    /// No local account has the person ID.
    AccountNotFound => (NOT_FOUND, "account_not_found", "trio.account_not_found", ["person_id"]),
    /// A person ID is not valid.
    PersonIdInvalid => (BAD_REQUEST, "person_id_invalid", "trio.person_id_invalid", []),
    /// An account's name is not valid.
    AccountNameInvalid => (BAD_REQUEST, "account_name_invalid", "trio.account_name_invalid", []),
    /// An email address is not valid.
    EmailInvalid => (BAD_REQUEST, "email_invalid", "trio.email_invalid", []),
    /// A local account with the person ID exists already.
    AccountExists => (CONFLICT, "account_exists", "trio.account_exists", ["person_id"]),
    /// The person ID or the password is not right.
    SignInRefused => (UNAUTHORIZED, "sign_in_refused", "trio.sign_in_refused", []),
    /// Nobody with the person ID has signed in.
    PersonNotFound => (NOT_FOUND, "person_not_found", "trio.person_not_found", ["person_id"]),
    /// A client ID is not valid.
    ClientIdInvalid => (BAD_REQUEST, "client_id_invalid", "trio.client_id_invalid", []),
    /// Trio's own client cannot be a service account.
    ClientIdReserved => (BAD_REQUEST, "client_id_reserved", "trio.client_id_reserved", []),
    /// A service account's name is not valid.
    ServiceAccountNameInvalid => (BAD_REQUEST, "service_account_name_invalid", "trio.service_account_name_invalid", []),
    /// No service account has the client ID.
    ServiceAccountNotFound => (NOT_FOUND, "service_account_not_found", "trio.service_account_not_found", ["client_id"]),
    /// Only the people the application allows may use the development tools.
    DevToolsRefused => (FORBIDDEN, "forbidden", "trio.dev_tools_refused", []),
    /// The development tools answer only requests from this computer.
    DevToolsLoopbackOnly => (FORBIDDEN, "forbidden", "trio.dev_tools_loopback_only", []),
    /// A development tool runs as a signed-in person, and the request carries no session
    /// of one.
    DevToolsNeedSession => (FORBIDDEN, "forbidden", "trio.dev_tools_need_session", []),
    /// No development tool has the ID.
    DevToolUnknown => (BAD_REQUEST, "invalid_body", "trio.dev_tool_unknown", ["tool"]),
    /// A development tool is running already.
    DevToolRunning => (CONFLICT, "conflict", "trio.dev_tool_running", []),
    /// No development tool is running.
    DevToolNotRunning => (CONFLICT, "conflict", "trio.dev_tool_not_running", []),
    /// The development tool's program could not start; the failure is logged.
    DevToolNotStarted => (CONFLICT, "conflict", "trio.dev_tool_not_started", []),
}

impl Reason {
    /// The reason with this message key, if one has it.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|reason| reason.key() == key)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    /// Names every variant with no wildcard arm, so a new variant fails to compile here
    /// until it is listed in [`Reason::ALL`] too.
    fn position(reason: Reason) -> usize {
        match reason {
            Reason::Unauthenticated => 0,
            Reason::AdministratorsOnly => 1,
            Reason::NothingServed => 2,
            Reason::ModuleNotFound => 3,
            Reason::Internal => 4,
            Reason::StorageUnavailable => 5,
            Reason::UnsupportedMediaType => 6,
            Reason::BodyTooLarge => 7,
            Reason::InvalidBody => 8,
            Reason::InvalidQuery => 9,
            Reason::InvalidForm => 10,
            Reason::TooManyRequests => 11,
            Reason::RequestTimedOut => 12,
            Reason::Lockdown => 13,
            Reason::ModuleSwitchedOff => 14,
            Reason::ModulePlanned => 15,
            Reason::ReasonRequired => 16,
            Reason::ReasonTooLong => 17,
            Reason::RequestsPerMinuteOutOfRange => 18,
            Reason::RequestTimeoutOutOfRange => 19,
            Reason::RefusalWaitOutOfRange => 20,
            Reason::QueryBeforeTooSmall => 21,
            Reason::QueryLimitOutOfRange => 22,
            Reason::InvalidReturnTo => 23,
            Reason::SignInUnavailable => 24,
            Reason::SignInFailed => 25,
            Reason::SignInExpired => 26,
            Reason::SignInCancelled => 27,
            Reason::AccountConflict => 28,
            Reason::CrossOriginRequest => 29,
            Reason::AccessTokenInvalid => 30,
            Reason::ServiceAccountUnknown => 31,
            Reason::PasswordLength => 32,
            Reason::AccountNotFound => 33,
            Reason::PersonIdInvalid => 34,
            Reason::AccountNameInvalid => 35,
            Reason::EmailInvalid => 36,
            Reason::AccountExists => 37,
            Reason::SignInRefused => 38,
            Reason::PersonNotFound => 39,
            Reason::ClientIdInvalid => 40,
            Reason::ClientIdReserved => 41,
            Reason::ServiceAccountNameInvalid => 42,
            Reason::ServiceAccountNotFound => 43,
            Reason::DevToolsRefused => 44,
            Reason::DevToolsLoopbackOnly => 45,
            Reason::DevToolsNeedSession => 46,
            Reason::DevToolUnknown => 47,
            Reason::DevToolRunning => 48,
            Reason::DevToolNotRunning => 49,
            Reason::DevToolNotStarted => 50,
        }
    }

    #[test]
    fn all_is_complete() {
        assert_eq!(Reason::ALL.len(), 51);
        for (index, reason) in Reason::ALL.iter().enumerate() {
            assert_eq!(position(*reason), index, "{reason:?}");
        }
    }

    fn snake_case(name: &str) -> String {
        let mut snake = String::new();
        for (index, character) in name.chars().enumerate() {
            if character.is_ascii_uppercase() {
                if index > 0 {
                    snake.push('_');
                }
                snake.push(character.to_ascii_lowercase());
            } else {
                snake.push(character);
            }
        }
        snake
    }

    #[test]
    fn keys_are_the_snake_case_names_and_unique() {
        let mut keys = BTreeSet::new();
        for reason in Reason::ALL {
            assert_eq!(
                reason.key(),
                format!("trio.{}", snake_case(&format!("{reason:?}")))
            );
            assert!(keys.insert(reason.key()), "{reason:?}");
        }
    }

    #[test]
    fn a_repeated_code_keeps_its_status() {
        let mut statuses = BTreeMap::new();
        for reason in Reason::ALL {
            let status = *statuses.entry(reason.code()).or_insert(reason.status());
            assert_eq!(status, reason.status(), "{reason:?}");
        }
    }

    #[test]
    fn from_key_round_trips() {
        for reason in Reason::ALL {
            assert_eq!(Reason::from_key(reason.key()), Some(*reason));
        }
        assert_eq!(Reason::from_key("trio.nope"), None);
        assert_eq!(Reason::from_key("unauthenticated"), None);
    }

    #[test]
    fn parameters_are_unique() {
        for reason in Reason::ALL {
            let names: BTreeSet<_> = reason.parameters().iter().collect();
            assert_eq!(names.len(), reason.parameters().len(), "{reason:?}");
        }
    }

    #[test]
    fn the_reference_table_lists_every_reason() {
        let reference = include_str!("../../../docs/reference.md");
        let table = reference
            .split("### Refusal reasons")
            .nth(1)
            .expect("the reference has a Refusal reasons section");
        let rows: Vec<String> = table
            .lines()
            .skip_while(|line| !line.starts_with("|---"))
            .skip(1)
            .take_while(|line| line.starts_with('|'))
            .map(str::to_owned)
            .collect();
        let expected: Vec<String> = Reason::ALL
            .iter()
            .map(|reason| {
                let parameters = if reason.parameters().is_empty() {
                    "-".to_owned()
                } else {
                    reason
                        .parameters()
                        .iter()
                        .map(|name| format!("`{name}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                format!(
                    "| `{}` | {} | `{}` | {} |",
                    reason.code(),
                    reason.status().as_u16(),
                    reason.key(),
                    parameters
                )
            })
            .collect();
        assert_eq!(rows, expected);
    }
}
