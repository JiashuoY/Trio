//! Trio's template profile.
//!
//! An application is Trio plus a profile like this one, linked at compile time. Trio
//! holds no policy values and no defaults: every value below is blank, and each blank
//! stops the build with a message saying what to choose. Copy this directory, replace
//! every `compile_error!` here and in `src/configuration.rs` with your own value, and
//! build. `src/configuration.rs` declares the environment prefix and the application's
//! own settings, which `build.rs` compiles too.
//!
//! Trio's core cannot be off: sign-in, which you choose explicitly, sessions that end,
//! the largest request body, and, with PostgreSQL, how long a request waits for a
//! database connection. Their values are required, and so is where the records are
//! kept. Around the core, four hardening options can safely be off: the audit trail,
//! request limits, module switches, and lockdown. Each is off unless you turn it on
//! with your values; the template offers each with its values blank, and `None` leaves
//! it off.
//!
//! Five more choices have no default either: whether the service answers readiness, and
//! how; which development tools developers may run against it, and their gates; who
//! reads the build report, which says what the program was built with; the
//! messages, namely the language people are shown errors in, the packs holding the
//! texts, their limits, and the key each of Trio's refusal reasons is shown under; and
//! the application's own policy values, which Trio hashes into the policy digest with
//! every value above.
//!
//! `validate` checks when the application starts that the values hold together, such
//! as the idle timeout fitting in the session lifetime, or the audit trail's caps
//! leaving room for the events Trio records itself; a value that does not stops the
//! start with a message naming it.

mod configuration;

use std::{process::ExitCode, time::Duration};

use trio::{
    AssembleFuture, Assembly, AuditPolicy, BuildReportAccess, BuildStamp, Components,
    Configuration, DevToolsPolicy, ForwardedFor, LimitPolicy, Listen, LockdownPolicy, Messages, Profile,
    ReadinessPolicy, ServicePolicy, SessionPolicy, SignIn, Storage, SwitchPolicy,
    TrioComponents,
    trio_i18n::{Owner, PackPolicy, PackSet, PackSource},
};
use trio_core::{App, Reason};

// The application.

/// The application's name, shown in the banner, the help, and the log. The storage is
/// claimed under it at the first start, and refused to any other name afterwards, so a
/// renamed application needs new storage. Not empty, and no control characters.
const NAME: &str = compile_error!("choose the application's name");

/// What the build script stamped into the program: the declarations of
/// `src/configuration.rs`, the seal when the configuration is sealed, Trio's revision,
/// and the Cargo features.
static STAMP: trio_settings::BuildStamp = trio_settings::build_stamp!();

// Storage. Where the records are kept: choose one adapter, and turn on the matching
// feature of `trio` in Cargo.toml.
//
// - `Storage::Embedded(trio::EmbeddedPolicy { .. })` (feature "embedded") keeps every
//   record in one file, named by `<prefix>_DATABASE_FILE`, with no database server.
//   Modules declare their tables with `App::embedded_tables` and keep their records in
//   them through `trio_embedded::Embedded`. One write runs at a time. The policy's value
//   is required:
//   - `write_wait_timeout`: how long a write may wait for the write before it to end
//     before it fails, so one slow write cannot hold up every request that writes.
//     Above zero.
// - `Storage::Postgres(trio::PoolPolicy { .. })` (feature "postgres") keeps them in the
//   PostgreSQL database named by `<prefix>_DATABASE_URL`, through a pool of at most
//   `<prefix>_DATABASE_MAX_CONNECTIONS` connections. Modules bring their SQL with
//   `App::postgres_sql` and run it through `trio_postgres::Postgres`. The pool policy's
//   values are required:
//   - `acquire_timeout`: how long a request may wait for a database connection,
//     opening one included, before it fails. Above zero.
//   - `connection_idle_timeout`: how long a connection may stay unused before it is
//     closed: `Some(duration)`, above zero, or `None` to keep unused connections open.
//   - `connection_max_lifetime`: how long a connection is used before it is replaced:
//     `Some(duration)`, above zero, or `None` to keep it while it works.
//   - `refused_roles`: `trio::RefusedRoles { superuser, bypass_row_level_security }`:
//     whether to refuse to connect as a superuser, and as a role with BYPASSRLS.
//     Row-level security, if the modules' SQL uses it, holds for neither, and a
//     superuser can switch triggers off. `true` refuses; `false` leaves that protection
//     off.

const STORAGE: Storage = compile_error!("choose where the application keeps its records");

// Sign-in. The core of every application: nobody is served without signing in, and
// Trio does not choose how for you. Choose one way:
//
// - `SignIn::OpenIdConnect(trio::OidcPolicy { .. })`: people sign in through an OpenID
//   Connect provider, named by `<prefix>_OIDC_ISSUER`, `<prefix>_OIDC_CLIENT_ID`,
//   `<prefix>_OIDC_CLIENT_SECRET`, and `<prefix>_PUBLIC_URL`; members of the provider
//   group `<prefix>_ADMIN_GROUP` are administrators. Programs act as service accounts.
//   The policy's values are required:
//   - `sign_in_attempt_lifetime`: how long a person may take to sign in at the
//     provider. Whole seconds, at least one.
//   - `provider_key_lifetime`: how long the provider's signing keys are trusted
//     before they are read again. Above zero.
//   - `provider_key_min_refresh`: the shortest wait between two reads of the
//     provider's keys, so tokens naming unknown keys cannot flood the provider. Above
//     zero and shorter than the key lifetime.
//   - `provider_request_timeout`: how long a request to the provider may take. Above
//     zero.
//   - `token_clock_leeway`: how far the clocks of the application and the provider
//     may disagree when a token's times are checked. Zero allows no difference.
//   - `service_account_use_precision`: how precisely a service account's last use is
//     kept: a request writes it again only once this has passed since the last write.
//     Zero writes it at every request.
// - `SignIn::LocalAccounts(trio::LocalAccountPolicy { .. })`: people sign in with a
//   person ID and a password the application keeps, hashed with Argon2id, at the address
//   `<prefix>_PUBLIC_URL`. `<program> add-administrator <person-id> <name>` creates the
//   first administrator, with the password read from stdin; administrators create the
//   other accounts. There are no service accounts. The policy's values are required:
//   - `min_password_chars`: the shortest password, in characters. At least one.
//   - `max_password_chars`: the longest password, in characters, so a sign-in cannot
//     ask for an unbounded hash. At least the shortest.
//   - `hash_memory_kib`, `hash_iterations`, `hash_parallelism`: the memory in KiB,
//     the passes, and the lanes of each Argon2id hash. Higher costs slow down guessing
//     a stolen hash and every sign-in alike.
//   - `max_concurrent_hashes`: the most passwords hashed or checked at once; more wait
//     their turn. Each takes a thread and the hash's memory while it runs, so this
//     bounds what a flood of sign-ins costs. At least one.

const SIGN_IN: SignIn = compile_error!("choose how people sign in");

// Sessions. Always on: every session ends.

const SESSION_POLICY: SessionPolicy = SessionPolicy {
    // The longest a session lasts, however it is used. Whole seconds, at least one.
    session_lifetime: compile_error!("choose how long a session lasts"),
    // How long a session lasts without a request. Whole seconds, at least one, and no
    // longer than the session lifetime.
    idle_timeout: compile_error!("choose how long a session lasts without a request"),
    // The longest page, in characters, sign-in may be asked to return to afterwards. At
    // least one.
    max_return_to_chars: compile_error!("choose the longest page sign-in returns to"),
};

// The audit trail. Off unless turned on: replace `Some(AuditPolicy { .. })` with `None`
// to leave it off, so changes and refused requests are recorded nowhere.

const AUDIT: Option<AuditPolicy> = Some(AuditPolicy {
    // The most events one read of the audit trail returns, and what a read that asks
    // for no number returns at most. At least one.
    events_per_read: compile_error!("choose the most audit events one read returns"),
    // The longest target an event keeps, in characters. A change with a longer target
    // is refused; a refusal's target is cut to fit. Long enough for the targets Trio
    // records itself, such as a person ID, a service account's client ID, or NAME, which
    // the event of each start names.
    max_target_chars: compile_error!("choose the longest audit event target, in characters"),
    // The largest detail an event keeps, in bytes of JSON. A change with a larger
    // detail is refused; a refusal's message is cut to fit. Large enough for the
    // details Trio records itself, such as the longest switch reason below, and at
    // least trio::START_DETAIL_BYTES, the policy digests of each start's event.
    max_detail_bytes: compile_error!("choose the largest audit event detail, in bytes"),
    // The largest body of a 403 answer the audit trail reads for a refusal's code, key
    // and message, in bytes. A larger body passes through unread. At least one.
    max_refusal_body_bytes: compile_error!("choose the largest refusal body the audit reads"),
});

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
    // Whether the limits leave readiness, `GET /health/ready`, alone, as they leave
    // liveness: `true` never refuses a deployment that probes often from one address,
    // but then anyone may probe without limit, and each probe opens a storage
    // transaction: with the embedded adapter it holds the one writer, so a flood of
    // probes can make other writes wait past `write_wait_timeout`, and with PostgreSQL
    // it takes a pool connection; `false` counts probes like any other request.
    readiness_exempt: compile_error!("choose whether the request limits leave readiness alone"),
});

// Module switches. Off unless turned on: replace `Some(SwitchPolicy { .. })` with `None`
// to leave them off, so no administrator can switch a module off.

const SWITCHES: Option<SwitchPolicy> = Some(SwitchPolicy {
    // The longest reason a module switch keeps, in characters. At least one.
    max_reason_chars: compile_error!("choose the longest switch reason, in characters"),
    // How often every process reads the stored switches again, so a change made through
    // one process applies in all of them. Above zero.
    refresh_interval: compile_error!("choose how often the stored switches are reread"),
});

// Lockdown. Off unless turned on: replace `Some(LockdownPolicy { .. })` with `None` to
// leave it off, so no administrator can switch every module off at once.

const LOCKDOWN: Option<LockdownPolicy> = Some(LockdownPolicy {
    // The longest reason lockdown keeps, in characters. At least one.
    max_reason_chars: compile_error!("choose the longest lockdown reason, in characters"),
    // How often every process reads the stored lockdown again, so a change made through
    // one process applies in all of them. Above zero.
    refresh_interval: compile_error!("choose how often the stored lockdown is reread"),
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
    // Whether reverse proxies may say which address a request came from:
    // `ForwardedFor::TrustedProxies` believes the `X-Forwarded-For` header of the
    // proxies `<prefix>_TRUSTED_PROXIES` names, and none without it;
    // `ForwardedFor::Refused` believes none, leaves the variable out of the help, and
    // refuses to start while it is set.
    forwarded_for: compile_error!("choose whether reverse proxies are believed"),
};

// Readiness: whether the service can do its work now, as a load balancer or an
// orchestrator asks before sending it requests. When served, `GET /health/ready` answers
// anyone, signed in or not, and reads no credential. It runs Trio's storage check, named
// `storage`, and every check the application adds with `App::readiness_check`, all at
// once: 200 `{"status": "ready"}` when all pass, 503 `{"status": "not_ready"}` when any
// fails or runs past the timeout. Each failure is logged with its message, which the
// answer never shows. Replace `Some(ReadinessPolicy { .. })` with `None` to serve
// nothing there.

const READINESS: Option<ReadinessPolicy> = Some(ReadinessPolicy {
    // How long one check may take before it counts as failed. Above zero.
    check_timeout: compile_error!("choose how long one readiness check may take"),
    // Whether a not-ready answer names the failed checks, as `"failed": [..]`: `true`
    // tells whoever asks which check failed; `false` keeps it to the log.
    show_failed_checks: compile_error!("choose whether a not-ready answer names the failed checks"),
});

// Development tools. Off unless turned on: `None` offers none. Programs a developer runs
// against the running service, such as checks that call its API: one runs at a time,
// its latest output lines are kept in memory and read from a position on, and it can be
// stopped. With reset on, they also drop the modules' storage and prepare it again;
// Trio's own records are never reset. `assemble` mounts them under one of the
// modules' prefixes with `trio::development_tools(self, assembly, after_reset)` and
// `DevTools::routes`; Trio serves nothing for them on its own. Replace
// `Some(DevToolsPolicy { .. })` with `None` to offer none.

const DEVELOPMENT_TOOLS: Option<DevToolsPolicy> = Some(DevToolsPolicy {
    // The programs, each a `trio::DevTool { id, command, address_argument,
    // session_variable }`: an ID of lowercase letters, digits, and hyphens; the program
    // and its arguments; the argument the service's address follows, or `None`; and the
    // variable that holds a session delegated from the person who starts the run, or
    // `None`. At least one.
    tools: compile_error!("choose the programs developers may run, or None above"),
    // Who may use them: `trio::DevToolsAccess::Administrators`, with Trio's components,
    // or `trio::DevToolsAccess::Check(function)`, a function of the request's parts.
    access: compile_error!("choose who may use the development tools"),
    // Which client addresses may use them: `trio::Callers::Loopback` admits only
    // requests from a loopback address, which protects nothing behind a reverse proxy
    // on the same host, where every request comes from one; `trio::Callers::Anywhere`
    // admits every address.
    callers: compile_error!("choose which client addresses may use them"),
    // Whether a release build refuses them: `trio::InRelease::Refused` makes
    // `trio::development_tools` fail in a build with a release seal; `trio::InRelease::Allowed`
    // serves them there too.
    in_release: compile_error!("choose whether a release build refuses them"),
    // Whether they may reset the modules' storage: `trio::DevReset::Schemas` serves
    // `POST /reset`; `trio::DevReset::Off` serves nothing there.
    reset: compile_error!("choose whether they may reset the modules' storage"),
    // Which environment variables a run gets: `trio::ToolEnvironment::Inherit` passes
    // the service's whole environment, its secrets included, to the program;
    // `trio::ToolEnvironment::Only(&[..])` passes only the variables named.
    environment: compile_error!("choose which environment variables a run gets"),
    // How many of a run's latest output lines are kept. At least one.
    max_output_lines: compile_error!("choose how many output lines a run keeps"),
    // How long a run that ended waits for the rest of its output. Above zero.
    output_drain: compile_error!("choose how long a finished run waits for its last output"),
});

// The build report: what the program was built with, namely the profile, Trio's version
// and revision, the Cargo features, the storage and sign-in adapters, the options, the
// seal, the modules, and the digests of the declarations and of the policy. Choose who
// reads it:
//
// - `BuildReportAccess::Off`: nobody.
// - `BuildReportAccess::Administrators`: Trio serves it at `GET /api/v1/trio/build` to
//   administrators, and answers members 403. Only with Trio's components.
// - `BuildReportAccess::Application`: every request carries it as
//   `axum::Extension<std::sync::Arc<trio::BuildReport>>`, for an endpoint of the
//   application's own to serve to whom it chooses.

const BUILD_REPORT: BuildReportAccess = compile_error!("choose who reads the build report: BuildReportAccess::Off, Administrators, or Application");

// Messages. Every error Trio refuses a request with carries a reason, and the service
// answers it with the text of a key of your own, from your packs; an error a module
// answers with `ApiError::keyed` is shown with its key's text too. Packs are JSON files,
// one per language: `{"language", "name", "direction", "strings": {key: text}}`. Each text
// may show `{name}` placeholders. `locales/en.json` holds one key per reason, named
// `template.` and the reason, with a short text each; rename the keys into a namespace
// of your own, write your own texts, and add a pack per further language with the same
// keys. No key may start with `trio.`, which Trio keeps for its own texts.

// The language every key has a text in, which errors are shown in, such as "en". The
// packs below must include one for it.
const BASE_LANGUAGE: &str = compile_error!("choose the base language of the message packs");

// The application's core packs, one per language. Modules declare their own packs.
static PACKS: &[PackSet] = &[PackSet {
    owner: Owner::Core,
    packs: &[PackSource {
        language: "en",
        json: include_str!("../locales/en.json"),
    }],
}];

// The limits every pack is checked against when the service starts:
// `PackPolicy { max_pack_bytes, max_text_chars, max_name_chars, max_language_chars,
// refuse_bidi_controls }`: the largest pack file in bytes, the longest text and the
// longest language name in characters, the longest language tag, each at least one, and
// whether texts and names may not hold bidirectional embedding, override, or isolate
// controls (`true` refuses them; `false` leaves that protection off).
const PACK_POLICY: PackPolicy = compile_error!("choose the pack caps and whether bidi controls are refused");

// The key each of Trio's refusal reasons is shown under. Its text may show the reason's
// parameters, as `Reason::parameters` lists them, and no other. Write a `match` naming
// every reason, without a wildcard arm, so a reason a later Trio adds stops the build
// until you map it.
fn refusal_key(reason: Reason) -> &'static str {
    compile_error!("map every Trio refusal reason to a key in your packs")
}

// The application's own policy: the values its own components and modules keep to beyond
// the policies above, written as text, such as one `name = value` line each. The digest
// leaves out the release check in src/configuration.rs, a function, so write what it
// requires here if the digest should cover it. Trio hashes this text into the policy
// digest, which changes whenever any policy value does, and never shows it. An empty
// text when the application keeps to none of its own.

const OWN_POLICY: &str = compile_error!("write the application's own policy values for the policy digest, or none with an empty text");

/// The application: its modules, and the values above.
struct Application;

impl Profile for Application {
    fn name(&self) -> &str {
        NAME
    }

    fn configuration(&self) -> &Configuration {
        &configuration::CONFIGURATION
    }

    fn build_stamp(&self) -> Option<&'static BuildStamp> {
        Some(&STAMP)
    }

    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a> {
        // Add the application's modules here with `App::module`, each naming the modules
        // it requires in `Module::requires`, their storage with `App::postgres_sql` or
        // `App::embedded_tables`, a fallback for the paths no module claims with
        // `App::fallback_service`, and its own readiness checks with
        // `App::readiness_check`. This runs once the service listens: `assembly` holds
        // the storage, the sign-in configuration, the address listened on, and the
        // values of the settings `src/configuration.rs` declares. Storage is prepared
        // after this returns, each module's after the modules it requires; read records
        // before the first request in a component's `start`. An `Err` stops the start
        // with its message.
        let _ = assembly;
        Box::pin(async { Ok(App::new()) })
    }

    fn storage(&self) -> Storage {
        STORAGE
    }

    fn components(&self) -> Components {
        // Trio builds sign-in, and each hardening option turned on, from the values
        // above.
        //
        // An application that brings its own components, sign-in included, returns
        // `Components::Application { sign_in }` instead and adds them in `assemble`
        // with `App::component`; Trio then adds none of its own, and the policies above
        // go unused. With `sign_in: Some(trio::SignInKind::OpenIdConnect)` (or
        // `LocalAccounts`), Trio still reads and checks that way's variables before it
        // listens and hands them to `assemble` in `Assembly::sign_in`; with `None` it
        // reads none. One of its components must still authenticate every request:
        // Trio refuses to start without one.
        Components::Trio(TrioComponents {
            sign_in: SIGN_IN,
            sessions: SESSION_POLICY,
            audit: AUDIT,
            limits: REQUEST_LIMITS,
            switches: SWITCHES,
            lockdown: LOCKDOWN,
        })
    }

    fn service_policy(&self) -> ServicePolicy {
        SERVICE_POLICY
    }

    fn readiness(&self) -> Option<ReadinessPolicy> {
        READINESS
    }

    fn development_tools(&self) -> Option<DevToolsPolicy> {
        DEVELOPMENT_TOOLS
    }

    fn build_report(&self) -> BuildReportAccess {
        BUILD_REPORT
    }

    fn own_policy(&self) -> String {
        OWN_POLICY.to_owned()
    }

    fn messages(&self) -> Messages {
        Messages {
            base_language: BASE_LANGUAGE,
            packs: PACKS,
            policy: PACK_POLICY,
            refusal_key,
        }
    }
}

fn main() -> ExitCode {
    trio::main(Application)
}
