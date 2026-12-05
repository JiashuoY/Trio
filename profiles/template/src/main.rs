//! Trio's template profile.
//!
//! An application is Trio plus a profile like this one, linked at compile time. Trio
//! holds no policy values and no defaults: every value below is blank, and each blank
//! stops the build with a message saying what to choose. Copy this directory, replace
//! every `compile_error!` with your own value, and build.
//!
//! Protections that can safely be off (request limits, module switches and lockdown)
//! are off unless you turn them on with your values. Protections that cannot be off
//! (sign-in, sessions that end, the audit trail's size caps, the largest request body,
//! and, with PostgreSQL, how long a request waits for a database connection) are always
//! on, and their values are required. Where the records are kept is required too.
//!
//! `validate` checks when the application starts that the values hold together, such
//! as the idle timeout fitting in the session lifetime, or the audit trail's caps
//! leaving room for the events Trio records itself; a value that does not stops the
//! start with a message naming it.

use std::{process::ExitCode, time::Duration};

use trio::{
    AssembleFuture, Assembly, AuditPolicy, GuardPolicy, HardenedCore, LimitPolicy, Listen,
    Profile, ServicePolicy, SessionPolicy, Storage, SwitchPolicy,
};
use trio_core::App;

// The application.

/// The application's name, shown in the banner, the help, and the log.
const NAME: &str = compile_error!("choose the application's name");

/// The prefix of the application's environment variables: an uppercase ASCII letter,
/// then uppercase ASCII letters, digits, and underscores. With the prefix `ACME`, the
/// address to listen on is read from `ACME_BIND_ADDR`.
const ENV_PREFIX: &str = compile_error!("choose the prefix of the environment variables");

// Storage. Where the records are kept: choose one adapter, and turn on the matching
// feature of `trio` in Cargo.toml.
//
// - `Storage::Embedded(trio::EmbeddedPolicy { .. })` (feature "embedded") keeps every
//   record in one file, named by `<prefix>_DATABASE_FILE`, with no database server.
//   Modules keep their records in tables of their own through `trio_embedded::Embedded`.
//   One write runs at a time. The policy's value is required:
//   - `write_wait_timeout`: how long a write may wait for the write before it to end
//     before it fails, so one slow write cannot hold up every request that writes.
//     Above zero.
// - `Storage::Postgres(trio::PoolPolicy { .. })` (feature "postgres") keeps them in the
//   PostgreSQL database named by `<prefix>_DATABASE_URL`, through a pool of at most
//   `<prefix>_DATABASE_MAX_CONNECTIONS` connections. Modules bring their SQL with
//   `App::storage` and run it through `trio_postgres::Postgres`. The pool policy's
//   values are required:
//   - `acquire_timeout`: how long a request may wait for a database connection,
//     opening one included, before it fails. Above zero.
//   - `connection_idle_timeout`: how long a connection may stay unused before it is
//     closed: `Some(duration)`, above zero, or `None` to keep unused connections open.
//   - `connection_max_lifetime`: how long a connection is used before it is replaced:
//     `Some(duration)`, above zero, or `None` to keep it while it works.

const STORAGE: Storage = compile_error!("choose where the application keeps its records");

// Sessions and sign-in. Always on: nobody is served without signing in, and every
// session ends.

const SESSION_POLICY: SessionPolicy = SessionPolicy {
    // The longest a session lasts, however it is used. Whole seconds, at least one.
    session_lifetime: compile_error!("choose how long a session lasts"),
    // How long a session lasts without a request. Whole seconds, at least one, and no
    // longer than the session lifetime.
    idle_timeout: compile_error!("choose how long a session lasts without a request"),
    // How long a person may take to sign in at the provider. Whole seconds, at least
    // one.
    sign_in_attempt_lifetime: compile_error!("choose how long a sign-in attempt may take"),
    // How long the provider's signing keys are trusted before they are read again.
    // Above zero.
    provider_key_lifetime: compile_error!("choose how long the provider's keys are trusted"),
    // The shortest wait between two reads of the provider's keys, so tokens naming
    // unknown keys cannot flood the provider. Above zero and shorter than the key
    // lifetime.
    provider_key_min_refresh: compile_error!("choose the shortest wait between key reads"),
    // How long a request to the provider may take. Above zero.
    provider_request_timeout: compile_error!("choose how long a provider request may take"),
    // How far the clocks of the application and the provider may disagree when a
    // token's times are checked. Zero allows no difference.
    token_clock_leeway: compile_error!("choose how far the provider's clock may differ"),
    // The longest page, in characters, sign-in may be asked to return to afterwards. At
    // least one.
    max_return_to_chars: compile_error!("choose the longest page sign-in returns to"),
    // How precisely a service account's last use is kept: a request writes it again
    // only once this has passed since the last write. Zero writes it at every request.
    service_account_use_precision: compile_error!("choose how often a last use is written"),
};

// The audit trail. Always on: every value is a size cap and is required.

const AUDIT_POLICY: AuditPolicy = AuditPolicy {
    // The most events one read of the audit trail returns, and what a read that asks
    // for no number returns at most. At least one.
    events_per_read: compile_error!("choose the most audit events one read returns"),
    // The longest target an event keeps, in characters. A change with a longer target
    // is refused; a refusal's target is cut to fit. Long enough for the targets Trio
    // records itself, such as a service account's client ID.
    max_target_chars: compile_error!("choose the longest audit event target, in characters"),
    // The largest detail an event keeps, in bytes of JSON. A change with a larger
    // detail is refused; a refusal's message is cut to fit. Large enough for the
    // details Trio records itself, such as the longest switch reason below.
    max_detail_bytes: compile_error!("choose the largest audit event detail, in bytes"),
    // The largest body of a 403 answer the audit trail reads for its code and message,
    // in bytes. A larger body passes through unread. At least one.
    max_refusal_body_bytes: compile_error!("choose the largest refusal body the audit reads"),
};

// Request limits. Off unless turned on: replace `Some(LimitPolicy { .. })` with `None`
// to leave them off, with no rate limits, no request timeout, and no refusal wait.

const REQUEST_LIMITS: Option<LimitPolicy> = Some(LimitPolicy {
    // The settings a new database starts with. Administrators change them live,
    // within the bounds below.
    //
    // Requests each client may send a minute. 1 to the most below.
    initial_requests_per_minute: compile_error!("choose the requests a minute to start with"),
    // How long a request may run, in seconds. 1 to the longest below.
    initial_request_timeout_seconds: compile_error!("choose the request timeout to start with"),
    // How long a refused client stays refused, in seconds; 0 for no wait. 0 to the
    // longest below.
    initial_refusal_wait_seconds: compile_error!("choose the refusal wait to start with"),

    // The bounds administrators may change the settings within.
    //
    // The most requests a minute an administrator may allow. At least one.
    max_requests_per_minute: compile_error!("choose the most requests a minute allowed"),
    // The longest request timeout an administrator may set, in seconds. At least one.
    max_request_timeout_seconds: compile_error!("choose the longest request timeout allowed"),
    // The longest refusal wait an administrator may set, in seconds. May be zero.
    max_refusal_wait_seconds: compile_error!("choose the longest refusal wait allowed"),

    // How the per-client buckets behave.
    //
    // How many seconds of a client's allowance its bucket holds, so a burst passes.
    // At least one.
    burst_seconds: compile_error!("choose how many seconds of allowance a burst may use"),
    // How long a client must have been idle before its bucket may be forgotten; idle
    // clients are also looked for at most this often. Above zero.
    bucket_idle: compile_error!("choose how long an idle client's bucket is kept"),
    // How many client buckets are remembered before idle ones are looked for. At least
    // one.
    bucket_prune_above: compile_error!("choose how many clients are kept before pruning"),
    // The most client buckets remembered, so a flood from many addresses costs bounded
    // memory. Above the pruning threshold.
    max_clients: compile_error!("choose the most clients remembered"),
    // How long a credential counts as recently authenticated, so it passes the
    // throttle on failed credentials from its client address. Above zero.
    recent_authentication: compile_error!("choose how long a credential counts as recent"),
    // The most recently authenticated credentials remembered. At least one.
    max_recent_credentials: compile_error!("choose the most recent credentials remembered"),
    // How many leading bits of an IPv6 client address name one client, so a client
    // holding a whole network cannot dodge its limit by changing addresses. 1 to 128;
    // 128 counts every address on its own.
    ipv6_client_prefix_bits: compile_error!("choose how many IPv6 address bits name a client"),
    // The most refused clients the administrators' report of refusals keeps. At least
    // one.
    max_refused_reported: compile_error!("choose the most refused clients reported"),
    // How often every process reads the stored limits again, so a change made through
    // one process applies in all of them. Above zero.
    refresh_interval: compile_error!("choose how often the stored limits are reread"),
});

// Module switches and lockdown. Off unless turned on: replace `Some(SwitchPolicy { .. })`
// with `None` to leave them off, so no administrator can switch a module off.

const SWITCHES: Option<SwitchPolicy> = Some(SwitchPolicy {
    // The longest reason a module switch or lockdown keeps, in characters. At least
    // one.
    max_reason_chars: compile_error!("choose the longest switch reason, in characters"),
    // How often every process reads the stored switches and lockdown again, so a
    // change made through one process applies in all of them. Above zero.
    refresh_interval: compile_error!("choose how often the stored switches are reread"),
});

// Requests and where the service listens. Always on: every request body is bounded, and
// the addresses the service may listen on are chosen.

const SERVICE_POLICY: ServicePolicy = ServicePolicy {
    // The largest request body a handler reads, in bytes; a larger one answers 413. At
    // least one.
    max_request_body_bytes: compile_error!("choose the largest request body, in bytes"),
    // Which addresses the service may listen on: `Listen::Loopback` refuses any bind
    // address but a loopback one, such as 127.0.0.1, before the service listens or
    // opens the storage; `Listen::AnyAddress` listens wherever the bind address
    // variable says.
    listen: compile_error!("choose which addresses the service may listen on"),
};

/// The application: its modules, and the values above.
struct Application;

impl Profile for Application {
    fn name(&self) -> &str {
        NAME
    }

    fn env_prefix(&self) -> &str {
        ENV_PREFIX
    }

    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a> {
        // Add the application's modules here with `App::module` and `App::storage`, and
        // a fallback for the paths no module claims with `App::fallback_service`. This
        // runs once the service listens: `assembly` holds the storage, the sign-in
        // configuration, and the address listened on, for modules that need them
        // before the first request. An `Err` stops the start with its message.
        let _ = assembly;
        Box::pin(async { Ok(App::new()) })
    }

    fn storage(&self) -> Storage {
        STORAGE
    }

    fn hardened_core(&self) -> HardenedCore {
        // Trio builds sign-in, the audit trail, and the guard from the values above.
        //
        // An application that brings its own sign-in, audit, and guard components
        // returns `HardenedCore::Components` instead and adds them in `assemble` with
        // `App::component`; Trio then adds none of its own, and the policies above go
        // unused. One of its components must still authenticate every request: Trio
        // refuses to start without one.
        HardenedCore::Engines {
            audit: AUDIT_POLICY,
            sessions: SESSION_POLICY,
            guard: GuardPolicy {
                limits: REQUEST_LIMITS,
                switches: SWITCHES,
            },
        }
    }

    fn service_policy(&self) -> ServicePolicy {
        SERVICE_POLICY
    }
}

fn main() -> ExitCode {
    trio::main(Application)
}
