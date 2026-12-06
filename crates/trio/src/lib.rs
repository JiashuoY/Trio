//! Trio is a business management software written in Rust. This crate runs an
//! application's modules in one service, behind Trio's core and the hardening options
//! the application turns on.
//!
//! The core puts every application behind mandatory sign-in, through an OpenID Connect
//! provider or with local accounts, as the application chooses. Around it, four
//! hardening options can each be turned on: an append-only audit trail, request limits
//! per client, module switches that let administrators switch a module off, and
//! lockdown, which switches the whole application off at once. Liveness answers anybody;
//! readiness, which checks the storage and the application's own checks, answers anybody
//! too when the profile chooses it with [`Profile::readiness`].
//!
//! Trio holds mechanism only. An application is Trio plus a [`Profile`], linked at
//! compile time, that names the application and gives every policy value: how people
//! sign in, how long sessions last, and which hardening options are on with which
//! values. Trio has no values of its own and no defaults: an option the profile does
//! not turn on is off. Trio has no binary: a profile's `main` is one line, [`main`].
//!
//! The profile also chooses at compile time where the records are kept, with
//! [`Profile::storage`] and the matching feature of this crate: `embedded` keeps them in
//! one file with no database server, through `trio-embedded`, and `postgres` keeps them
//! in a PostgreSQL server, through `trio-postgres`.
//!
//! The profile assembles its application on the started service, with the storage,
//! the sign-in configuration, and the address it listens on at hand, before any
//! storage is prepared. Each module declares its storage for each adapter it supports:
//! its SQL with [`App::postgres_sql`], its tables with [`App::embedded_tables`]. Trio
//! then prepares the storage, each module's after the modules it requires, and starts
//! the components; a module that reads its records before the first request does so in
//! a component's [`Component::start`](trio_core::Component::start), which runs once
//! every schema is prepared. The components around the modules come either from Trio,
//! built from the profile's policies, or from the application itself; either way a
//! component must authenticate every request.
//!
//! A module's handlers take their storage adapter as an extractor to reach the
//! module's records, the [`Actor`] to know who is acting, and the [`Audit`] to record
//! what they change; a change and its audit record share one transaction. With the
//! `embedded` feature:
//!
//! ```no_run
//! # #[cfg(feature = "embedded")]
//! # mod example {
//! use std::process::ExitCode;
//!
//! use axum::{Router, http::StatusCode, routing::post};
//! use trio::{
//!     AssembleFuture, Assembly, BuildReportAccess, BuildStamp, Components, Configuration,
//!     DevToolsPolicy, Messages, Profile, ReadinessPolicy, ServicePolicy, Storage,
//!     trio_i18n::{Owner, PackSet, PackSource},
//! };
//! use trio_audit::Audit;
//! use trio_core::{Actor, ApiError, App, ClientAddress, Module, Status};
//! use trio_embedded::Embedded;
//!
//! const GREETINGS: Module = Module {
//!     id: "greetings",
//!     name: "Greetings",
//!     summary: "Keeps the greetings it was sent.",
//!     status: Status::Active,
//!     requirements: &[],
//!     requires: &[],
//!     api_prefix: Some("/api/v1/greetings"),
//! };
//!
//! async fn send(
//!     embedded: Embedded,
//!     audit: Audit,
//!     actor: Actor,
//!     ClientAddress(address): ClientAddress,
//! ) -> Result<StatusCode, ApiError> {
//!     let mut transaction = embedded.write().await.map_err(ApiError::storage)?;
//!     transaction
//!         .put("greetings.greetings", &actor.id, &"hello")
//!         .map_err(ApiError::storage)?;
//!     let change = trio_audit::Change {
//!         action: "greetings.send",
//!         target: None,
//!         detail: serde_json::json!({}),
//!     };
//!     audit
//!         .record(&mut transaction, &actor, address, change)
//!         .await
//!         .map_err(ApiError::storage)?;
//!     transaction.commit().await.map_err(ApiError::storage)?;
//!     Ok(StatusCode::CREATED)
//! }
//!
//! // The variables the application reads beside Trio's own: none, with unknown variables
//! // and sealing left off.
//! static CONFIGURATION: Configuration = Configuration {
//!     env_prefix: "GREETER",
//!     settings: &[],
//!     unknown_variables: None,
//!     sealing: None,
//! };
//!
//! // The application's core pack, one language with one text.
//! static PACKS: &[PackSet] = &[PackSet {
//!     owner: Owner::Core,
//!     packs: &[PackSource {
//!         language: "en",
//!         json: concat!(
//!             r#"{"language": "en", "name": "English", "direction": "ltr", "#,
//!             r#""strings": {"greeter.refused": "The greeter cannot do that."}}"#,
//!         ),
//!     }],
//! }];
//!
//! struct Greeter;
//!
//! impl Profile for Greeter {
//!     fn name(&self) -> &str {
//!         "Greeter"
//!     }
//!
//!     fn configuration(&self) -> &Configuration {
//!         &CONFIGURATION
//!     }
//!
//!     // Built without the build step, the program carries no stamp.
//!     fn build_stamp(&self) -> Option<&'static BuildStamp> {
//!         None
//!     }
//!
//!     fn assemble<'a>(&'a self, _assembly: &'a Assembly) -> AssembleFuture<'a> {
//!         Box::pin(async {
//!             Ok(App::new()
//!                 .module(GREETINGS, Router::new().route("/", post(send)))
//!                 .embedded_tables("greetings", &["greetings"]))
//!         })
//!     }
//!
//!     fn storage(&self) -> Storage {
//!         todo!("choose Storage::Embedded with how long a write may wait for the one before it")
//!     }
//!
//!     // Every policy value is the application's own choice; Trio offers none.
//!     fn components(&self) -> Components {
//!         todo!("choose how people sign in, the sessions, and the hardening options")
//!     }
//!
//!     fn service_policy(&self) -> ServicePolicy {
//!         todo!("choose the largest request body, where to listen, and the proxies")
//!     }
//!
//!     // Nothing answers readiness.
//!     fn readiness(&self) -> Option<ReadinessPolicy> {
//!         None
//!     }
//!
//!     // No development tools.
//!     fn development_tools(&self) -> Option<DevToolsPolicy> {
//!         None
//!     }
//!
//!     // Nobody reads the build report.
//!     fn build_report(&self) -> BuildReportAccess {
//!         BuildReportAccess::Off
//!     }
//!
//!     // The application keeps to no policy of its own beyond what it hands Trio.
//!     fn own_policy(&self) -> String {
//!         String::new()
//!     }
//!
//!     // Every refusal is shown with the application's one text; a real application
//!     // maps each reason to a text of its own.
//!     fn messages(&self) -> Messages {
//!         Messages {
//!             base_language: "en",
//!             packs: PACKS,
//!             policy: todo!("choose the pack caps and whether bidi controls are refused"),
//!             refusal_key: |_reason| "greeter.refused",
//!         }
//!     }
//! }
//!
//! fn main() -> ExitCode {
//!     trio::main(Greeter)
//! }
//! # }
//! ```
//!
//! `serve` reads its configuration from environment variables named after the
//! profile's prefix and refuses to start without the sign-in configuration or the
//! storage: Trio serves nobody who has not signed in, in development too. The profile's
//! [`Configuration`] declares the variables the application reads beside Trio's own,
//! and may refuse unknown ones and seal configuration into the program at build time;
//! a setting resolves as sealed, then from the environment, then absent. With local
//! accounts, `add-administrator` creates the first administrator, who creates the other
//! accounts through the identity API.
//!
//! The profile's [`Messages`] choose the texts people are shown: every refusal of
//! Trio's own is answered with the text of the profile's key for its reason, and an
//! application error built with [`ApiError::keyed`](trio_core::ApiError::keyed) with the
//! text of its key, from the profile's core packs merged with the packs each module
//! present declares with [`App::messages`](trio_core::App::messages).
//!
//! The [`BuildReport`] names what the program was built with, for whom
//! [`Profile::build_report`] chooses, and [`policy_digest`] is one digest of everything
//! the profile decides.
//!
//! The storage belongs to the profile that first started on it. Once every check has
//! passed, and before anything else is written, [`build`] and `add-administrator` claim
//! the storage for the profile: the first start records the profile's name, a later
//! start under another name is refused, and every start appends the policy digest to the
//! storage's start history and logs it. With Trio's audit trail on, every start of the
//! service is also an audit event, `trio.start`, by [`SERVICE_ACTOR_ID`]. This is part
//! of the core, in both component modes, and not an option.

// Built without a storage adapter, as for its own documentation, the crate has no
// `Storage` to choose, so whatever follows that choice cannot be reached.
#![cfg_attr(
    not(any(feature = "embedded", feature = "postgres")),
    allow(unreachable_code, unused_imports, unused_mut, unused_variables)
)]

use std::{
    future::Future,
    io::{self, BufRead, IsTerminal},
    net::SocketAddr,
    pin::Pin,
    process::ExitCode,
    str::FromStr,
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::header::CONTENT_LENGTH,
    middleware::{self, Next},
    response::Response,
};
use serde_json::json;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use trio_audit::{Audit, AuditStore, Change};
use trio_core::{
    Actor, ActorKind, ApiError, App, OwnerStore, Ownership, Role, StartError, Store, TrustedProxies,
};
use trio_guard::{Guard, GuardStore};
use trio_identity::{Identity, IdentityStore};
use trio_settings::{check_variables, seal_problems, variables as own};

mod messages;
mod report;
#[cfg(feature = "testing")]
pub mod testing;
mod variables;

pub use messages::Messages;
pub use report::{
    BUILD_REPORT_PATH, BuildReport, BuildReportAccess, ReportedModule, ReportedOption,
    ReportedSeal, ReportedSetting, ReportedTrio, policy_digest, policy_text,
};
pub use variables::Variables;

#[cfg(feature = "embedded")]
pub use trio_embedded::EmbeddedPolicy;
#[cfg(feature = "postgres")]
pub use trio_postgres::{PoolPolicy, RefusedRoles};

pub use trio_audit::AuditPolicy;
pub use trio_core::{Localizer, ReadinessPolicy};
pub use trio_devtools::{
    self, AfterReset, Callers, DevReset, DevTool, DevTools, DevToolsAccess, DevToolsPolicy,
    InRelease, ToolEnvironment,
};
pub use trio_guard::{GuardPolicy, LimitPolicy, LockdownPolicy, SwitchPolicy};
pub use trio_i18n;
pub use trio_identity::{
    ADMIN_GROUP_VARIABLE, AccountInput, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE,
    ISSUER_VARIABLE, LocalAccountConfig, LocalAccountPolicy, OidcConfig, OidcPolicy,
    PUBLIC_URL_VARIABLE, SessionPolicy, SignIn, SignInConfig, SignInKind, variable_name,
};
pub use trio_settings;
pub use trio_settings::{
    BuildStamp, Configuration, Kind, Presence, Seal, SealMode, SealPolicy, Sealing, Setting,
    SettingValues, UnknownVariablePolicy,
};

/// The future [`Profile::assemble`] returns: the application, or why it could not be
/// assembled.
pub type AssembleFuture<'a> = Pin<Box<dyn Future<Output = Result<App, String>> + Send + 'a>>;

/// What a profile has at hand when it assembles its application: the service has
/// started listening, opened the storage, and read the sign-in configuration and the
/// application's settings.
#[derive(Clone, Debug)]
pub struct Assembly {
    store: Store,
    sign_in: Option<SignInConfig>,
    address: SocketAddr,
    settings: SettingValues,
}

impl Assembly {
    /// What [`serve`] hands a profile; for tests and embedding applications that
    /// assemble a profile's application themselves.
    pub fn new(
        store: Store,
        sign_in: Option<SignInConfig>,
        address: SocketAddr,
        settings: SettingValues,
    ) -> Assembly {
        Assembly {
            store,
            sign_in,
            address,
            settings,
        }
    }

    /// The storage, before any schema is applied. A module reaches its adapter's
    /// native access with [`Store::adapter`]. A module given a clone can
    /// [`Store::reset`] what [`App::start`] prepared for the modules, for development
    /// and tests.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// How people sign in: with Trio's components, or with the application's own when
    /// its profile asks Trio to read the configuration; `None` otherwise.
    pub fn sign_in(&self) -> Option<&SignInConfig> {
        self.sign_in.as_ref()
    }

    /// The address the service listens on, as bound: with a port of 0 in the bind
    /// address, the port the system chose.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The values of the application's own settings, as the profile's
    /// [`Configuration`] declares them: sealed, from the environment, or absent.
    pub fn settings(&self) -> &SettingValues {
        &self.settings
    }
}

/// Where the components around the application's modules come from.
// A profile returns it once per check or start, so its size costs nothing, and boxing
// the policies would keep a profile from naming them as constants.
#[expect(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Components {
    /// Trio builds its components from these policies and adds them to the
    /// application, which brings no components of its own.
    Trio(TrioComponents),
    /// The application brings its own components with [`App::component`], and Trio
    /// adds none. One of them must authenticate requests: [`App::start`] refuses to
    /// start without a component at
    /// [`Stage::Authentication`](trio_core::Stage::Authentication).
    Application {
        /// The way whose sign-in configuration Trio reads for the application's own
        /// components: before the service listens, Trio reads and checks it, refusing
        /// to start without it, lists its variables in the help, and hands it to
        /// [`Profile::assemble`] in [`Assembly::sign_in`]. `None` reads none, for
        /// components that read their own.
        sign_in: Option<SignInKind>,
    },
}

impl Components {
    /// The way whose sign-in configuration Trio reads, if any.
    fn sign_in_kind(&self) -> Option<SignInKind> {
        match self {
            Components::Trio(components) => Some(components.sign_in.kind()),
            Components::Application { sign_in } => *sign_in,
        }
    }
}

/// Trio's components: sign-in, the core every application has, and each hardening
/// option the profile turns on. An option is off when its policy is `None`.
#[derive(Clone, Debug)]
pub struct TrioComponents {
    /// How people sign in. Required: the profile chooses explicitly.
    pub sign_in: SignIn,
    /// How long sessions last.
    pub sessions: SessionPolicy,
    /// The audit trail and its size caps; off when `None`, and changes and refusals
    /// are then recorded nowhere.
    pub audit: Option<AuditPolicy>,
    /// Request limits per client; off when `None`. With them on, refused passwords
    /// are throttled too.
    pub limits: Option<LimitPolicy>,
    /// Module switches; off when `None`.
    pub switches: Option<SwitchPolicy>,
    /// Lockdown; off when `None`.
    pub lockdown: Option<LockdownPolicy>,
}

impl TrioComponents {
    /// The guard's share of the options.
    fn guard(&self) -> GuardPolicy {
        GuardPolicy {
            limits: self.limits.clone(),
            switches: self.switches.clone(),
            lockdown: self.lockdown.clone(),
        }
    }

    /// Checks that each policy holds together, and that the audit trail's caps, with it
    /// on, leave room for the events sign-in and the guard record.
    fn validate(&self) -> Vec<Result<(), String>> {
        let guard = self.guard();
        let mut checks = vec![
            self.sessions.validate(),
            self.sign_in.validate(),
            guard.validate(),
        ];
        if let Some(audit) = &self.audit {
            checks.extend([
                audit.validate(),
                self.sign_in.audit_room(audit),
                guard.audit_room(audit),
            ]);
        }
        checks
    }
}

/// Where the records are kept: the storage adapter a profile chooses. Each adapter is
/// a feature of this crate, so a profile builds only the one it chooses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Storage {
    /// One file the application opens itself, with no database server, named by the
    /// file variable. Modules declare their tables with
    /// [`App::embedded_tables`](trio_core::App::embedded_tables) and keep their records
    /// in them through `trio_embedded::Embedded`; a module that brings only SQL is
    /// refused at start. Writes take turns as the policy says.
    #[cfg(feature = "embedded")]
    Embedded(EmbeddedPolicy),
    /// A PostgreSQL server, named by the URL variable, through a pool of connections
    /// kept as the policy says, which refuses to open when it connects as a role the
    /// policy refuses. Modules bring their SQL with
    /// [`App::postgres_sql`](trio_core::App::postgres_sql) and run their SQL through
    /// `trio_postgres::Postgres`; a module that brings only tables is refused at start.
    #[cfg(feature = "postgres")]
    Postgres(PoolPolicy),
}

impl Storage {
    /// Checks that the adapter's values hold together.
    pub fn validate(&self) -> Result<(), String> {
        match *self {
            #[cfg(feature = "embedded")]
            Storage::Embedded(ref embedded) => embedded.validate(),
            #[cfg(feature = "postgres")]
            Storage::Postgres(ref pool) => pool.validate(),
        }
    }
}

/// An application built on Trio: its name, the configuration it reads, its modules,
/// where it keeps its records, how people sign in, every policy value Trio's core and
/// hardening options keep to, who reads the build report, and the policy it keeps to
/// itself.
///
/// The methods have no default bodies: Trio holds no policy values, so an application
/// states each of its own.
pub trait Profile {
    /// The application's name, shown in the banner, the help, and the log, and the name
    /// its storage is claimed under: the first start records it as the storage's owner,
    /// and a later start under another name, a renamed application included, is refused
    /// that storage. It may not be empty or hold control characters, and with Trio's
    /// audit trail on it must fit the trail's `max_target_chars`, since each start's
    /// event names it.
    fn name(&self) -> &str;

    /// The variables the application reads beside Trio's own, their prefix, and whether
    /// unknown ones are refused and the build sealed. The profile's build script compiles
    /// the same declarations.
    fn configuration(&self) -> &Configuration;

    /// What the build step stamped into the program; `None` for a program built without
    /// it, which may not seal its configuration.
    fn build_stamp(&self) -> Option<&'static BuildStamp>;

    /// The application's modules, their storage, and its fallback and components if it
    /// brings any, served behind the components the profile chose. It runs once the
    /// service listens, has opened the storage, and has read the sign-in configuration,
    /// inside the service's runtime, before any storage is prepared. A module that reads
    /// its records before the first request does so in a component's
    /// [`Component::start`](trio_core::Component::start), which runs once every schema
    /// is prepared. An error stops the start with its message.
    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a>;

    /// Where the records are kept.
    fn storage(&self) -> Storage;

    /// Where the components around the modules come from: Trio's, with how people
    /// sign in and the hardening options turned on, or the application's own.
    fn components(&self) -> Components;

    /// The largest request body, which addresses the service may listen on, and
    /// whether reverse proxies are believed.
    fn service_policy(&self) -> ServicePolicy;

    /// Whether the service answers readiness at /health/ready, and how: `None` serves
    /// nothing there. Readiness answers anybody, signed in or not, and runs Trio's
    /// storage check and every check the application adds with
    /// [`App::readiness_check`](trio_core::App::readiness_check).
    fn readiness(&self) -> Option<ReadinessPolicy>;

    /// The development tools a developer may run against this service, and their gates;
    /// `None` offers none. The application mounts them with [`development_tools`].
    fn development_tools(&self) -> Option<DevToolsPolicy>;

    /// Who reads the build report.
    fn build_report(&self) -> BuildReportAccess;

    /// The application's messages: its base language, its core packs, the limits they
    /// keep to, and the key of its own each of Trio's refusal reasons is shown under.
    /// The service answers every error that carries a reason, and every application
    /// error whose key the packs hold, with the profile's text; see [`build`].
    fn messages(&self) -> Messages;

    /// The application's own policy values as text, for the policy digest: whatever its
    /// own components and modules keep to beyond the policies it hands Trio. The digest
    /// leaves out the release check, a function, so an application that wants its release
    /// rule covered writes it here too. Trio hashes it and never shows it. An application
    /// with none returns an empty text.
    fn own_policy(&self) -> String;
}

/// How the service takes requests. None of it can be off, so every value is required;
/// Trio holds no values of its own and has no defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePolicy {
    /// The largest request body a handler reads, in bytes; a larger one answers 413.
    /// At least one.
    pub max_request_body_bytes: usize,
    /// Which addresses the service may listen on.
    pub listen: Listen,
    /// Whether reverse proxies may say which address a request came from.
    pub forwarded_for: ForwardedFor,
}

/// Whether reverse proxies may say which address a request came from, in the
/// `X-Forwarded-For` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardedFor {
    /// The trusted proxies variable names the reverse proxies whose header is believed;
    /// without it, none is, and the client address is the TCP peer.
    TrustedProxies,
    /// No reverse proxy is believed: the client address is always the TCP peer. The
    /// trusted proxies variable is not listed in the help, and `serve` refuses to start
    /// while it is set.
    Refused,
}

/// Which addresses the service may listen on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listen {
    /// Only a loopback address, such as `127.0.0.1` or `::1`: the service is reached
    /// through a reverse proxy on the same host. `serve` refuses any other bind
    /// address before it listens or opens the storage.
    Loopback,
    /// Any address the bind address variable names.
    AnyAddress,
}

impl Listen {
    /// Checks that the service may listen on `bind`, read from the variable `variable`.
    pub fn check(self, bind: SocketAddr, variable: &str) -> Result<(), String> {
        match self {
            Listen::Loopback if !bind.ip().to_canonical().is_loopback() => Err(format!(
                "{variable} is {bind}, but the application listens on a loopback address \
                 only; set it to one such as 127.0.0.1:8000"
            )),
            _ => Ok(()),
        }
    }
}

impl ServicePolicy {
    /// Checks that the values hold together. Run before the service starts, so a
    /// policy that does not hold together stops the start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.max_request_body_bytes == 0 {
            problems.push("max_request_body_bytes must be at least 1".to_owned());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the service policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }
}

/// The variable holding the PostgreSQL connection URL, after the profile's prefix and
/// `_`. Required with [`Storage::Postgres`].
pub const DATABASE_URL_VARIABLE: &str = own::DATABASE_URL.name;
/// The variable holding the most database connections the application opens, at least
/// 1, after the profile's prefix and `_`. Required with [`Storage::Postgres`].
pub const DATABASE_MAX_CONNECTIONS_VARIABLE: &str = own::DATABASE_MAX_CONNECTIONS.name;
/// The variable holding the path of the file the records are kept in, after the
/// profile's prefix and `_`; the file is created when it does not exist. Required with
/// [`Storage::Embedded`].
pub const DATABASE_FILE_VARIABLE: &str = own::DATABASE_FILE.name;
/// The variable holding the socket address the application listens on, after the
/// profile's prefix and `_`. Required.
pub const BIND_ADDR_VARIABLE: &str = own::BIND_ADDR.name;
/// The variable holding a tracing filter for the log on stderr, such as `info`, after
/// the profile's prefix and `_`. Required.
pub const LOG_VARIABLE: &str = own::LOG.name;
/// The variable naming the reverse proxies whose `X-Forwarded-For` header is believed,
/// after the profile's prefix and `_`: a comma-separated list of addresses and CIDR
/// networks. Without it, none: the client address is the TCP peer.
pub const TRUSTED_PROXIES_VARIABLE: &str = own::TRUSTED_PROXIES.name;

/// Trio's own variables the profile's choices read, in the order the help lists them:
/// the sign-in way's, the storage adapter's, the address to listen on, the trusted
/// proxies when the profile believes reverse proxies, and the log filter.
fn trio_variables<P: Profile + ?Sized>(profile: &P) -> Vec<Setting> {
    let mut read = Vec::new();
    match profile.components().sign_in_kind() {
        Some(SignInKind::OpenIdConnect) => read.extend([
            own::OIDC_ISSUER,
            own::OIDC_CLIENT_ID,
            own::OIDC_CLIENT_SECRET,
            own::ADMIN_GROUP,
            own::PUBLIC_URL,
        ]),
        Some(SignInKind::LocalAccounts) => read.push(own::PUBLIC_URL),
        None => {}
    }
    match profile.storage() {
        #[cfg(feature = "embedded")]
        Storage::Embedded(_) => read.push(own::DATABASE_FILE),
        #[cfg(feature = "postgres")]
        Storage::Postgres(_) => {
            read.extend([own::DATABASE_URL, own::DATABASE_MAX_CONNECTIONS]);
        }
    }
    read.push(own::BIND_ADDR);
    // A variable the application refuses is not read, nor offered in the help.
    if profile.service_policy().forwarded_for == ForwardedFor::TrustedProxies {
        read.push(own::TRUSTED_PROXIES);
    }
    read.push(own::LOG);
    read
}

/// The names, after the prefix, of Trio's own variables the profile's choices read.
fn trio_names<P: Profile + ?Sized>(profile: &P) -> Vec<&'static str> {
    trio_variables(profile)
        .iter()
        .map(|setting| setting.name)
        .collect()
}

/// The seal the program carries, when the profile seals its configuration.
fn seal_of<P: Profile + ?Sized>(profile: &P) -> Option<Seal> {
    profile.configuration().sealing?;
    profile.build_stamp()?.seal
}

/// What is wrong with the build stamp and its seal.
fn stamp_problems<P: Profile + ?Sized>(profile: &P) -> Vec<String> {
    let configuration = profile.configuration();
    let stamp = profile.build_stamp();
    let mut problems = Vec::new();
    match (configuration.sealing, stamp) {
        (Some(_), None) => problems.push(
            "the profile seals its configuration, but the program carries no build stamp; its \
             build script must call trio_settings::build::stamp, and Profile::build_stamp must \
             return trio_settings::build_stamp!()"
                .to_owned(),
        ),
        (Some(_), Some(BuildStamp { seal: None, .. })) => problems.push(
            "the profile seals its configuration, but the build stamp holds no seal".to_owned(),
        ),
        (None, Some(BuildStamp { seal: Some(_), .. })) => problems.push(
            "the build stamp holds a seal, but the profile does not seal its configuration"
                .to_owned(),
        ),
        _ => {}
    }
    let Some(stamp) = stamp else {
        return problems;
    };
    if stamp.declarations_digest != configuration.digest() {
        problems.push(
            "the build stamp was made from other declarations than the profile's; the build \
             script and the profile must compile the same configuration file"
                .to_owned(),
        );
    }
    if let Some(seal) = stamp.seal {
        if seal.digest != Seal::digest_of(seal.mode, seal.settings) {
            problems.push(
                "the build stamp's seal digest does not match the settings it holds".to_owned(),
            );
        }
        if configuration.sealing.is_some() {
            problems.extend(seal_problems(
                configuration,
                &seal,
                Some(&trio_names(profile)),
            ));
        }
    }
    problems
}

/// Checks `seal` against the profile as it starts would: every value names a variable
/// the application reads, Trio's included as far as the profile's choices read them; no
/// secret is sealed; and a release seal holds every setting a release must seal and
/// passes the profile's release check. The build step checks a seal file before the
/// profile's choices are known, so an application's tests run this on their release
/// seal file to close that gap.
pub fn check_seal<P: Profile + ?Sized>(profile: &P, seal: &Seal) -> Result<(), String> {
    let problems = seal_problems(profile.configuration(), seal, Some(&trio_names(profile)));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Checks that a profile holds together: its name is not empty and holds no control
/// characters, since the storage keeps it as its owner, its declarations hold
/// together, the build stamp was made from them and carries a seal exactly when the
/// profile seals its configuration, the seal holds only variables the application reads
/// and, for a release, passes the profile's release check, each of its policies holds
/// together, with Trio's components and the audit trail on, the trail's caps leave room
/// for the events sign-in, the guard, and each start record, Trio serves the build
/// report itself only with its own components, and the messages hold together: the
/// core packs merge as [`Catalog::merge`](trio_i18n::Catalog::merge) checks them, only
/// core packs are listed, the base language has a pack, and each reason maps to a key
/// outside the `trio` namespace whose text shows none but the reason's parameters. A
/// key the core packs lack is accepted here only when no core key shares its
/// namespace, since it may be a module's: [`build`] merges the packs of the modules
/// present and checks every reason against the merged catalog. [`build`] runs it before
/// anything starts.
pub fn validate<P: Profile + ?Sized>(profile: &P) -> Result<(), String> {
    let mut problems = Vec::new();
    if profile.name().trim().is_empty() {
        problems.push("the profile's name cannot be empty".to_owned());
    }
    // The name is kept in the storage and named by the start event.
    if profile.name().chars().any(char::is_control) {
        problems.push("the profile's name cannot hold control characters".to_owned());
    }
    problems.extend(profile.configuration().problems());
    problems.extend(stamp_problems(profile));
    if let Err(messages) = profile.messages().localizer(None) {
        problems.extend(messages);
    }
    let mut checks = vec![
        profile.service_policy().validate(),
        profile.storage().validate(),
    ];
    if let Some(readiness) = profile.readiness() {
        checks.push(readiness.validate());
    }
    let development_tools = profile.development_tools();
    if let Some(development_tools) = &development_tools {
        checks.push(development_tools.validate());
    }
    match profile.components() {
        Components::Trio(components) => {
            checks.extend(components.validate());
            if let Some(audit) = &components.audit {
                problems.extend(start_event_problems(audit, profile.name()));
            }
        }
        Components::Application { .. } => {
            if development_tools
                .as_ref()
                .is_some_and(|policy| matches!(policy.access, DevToolsAccess::Administrators))
            {
                checks.push(Err(
                    "DevToolsAccess::Administrators needs Trio's components; choose \
                     DevToolsAccess::Check"
                        .to_owned(),
                ));
            }
            if profile.build_report() == BuildReportAccess::Administrators {
                checks.push(Err(
                    "the build report is served to administrators only with Trio's \
                     components; choose BuildReportAccess::Application and serve it from a \
                     module"
                        .to_owned(),
                ));
            }
        }
    }
    for checked in checks {
        if let Err(problem) = checked {
            problems.push(problem);
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// The development tools the profile offers, wired to the service `assembly` describes,
/// for the application to mount under one of its modules' prefixes with
/// [`DevTools::routes`]; `None` when the profile offers none. `after_reset` runs after
/// each reset of the modules' storage, and needs [`DevReset::Schemas`]. Whether the
/// build is a release comes from the program's seal, never from the caller, so a
/// profile whose policy says [`InRelease::Refused`] gets an error in a release build.
pub fn development_tools<P: Profile + ?Sized>(
    profile: &P,
    assembly: &Assembly,
    after_reset: Option<AfterReset>,
) -> Result<Option<DevTools>, String> {
    profile
        .development_tools()
        .map(|policy| development_tools_with(profile, policy, assembly, after_reset))
        .transpose()
}

/// [`development_tools`] with `policy` in place of the profile's, such as a test's own
/// tools; the release still comes from the profile's seal.
pub fn development_tools_with<P: Profile + ?Sized>(
    profile: &P,
    policy: DevToolsPolicy,
    assembly: &Assembly,
    after_reset: Option<AfterReset>,
) -> Result<DevTools, String> {
    let release = seal_of(profile).is_some_and(|seal| seal.mode == SealMode::Release);
    DevTools::new(
        policy,
        trio_devtools::Wiring {
            store: assembly.store().clone(),
            address: assembly.address(),
            release,
            after_reset,
        },
    )
}

/// The largest detail of the start event, in bytes as
/// [`trio_audit::detail_bytes`] counts them: both policy digests present, each `sha256:`
/// and 64 hex digits, with a space after each colon and comma. The audit trail's
/// `max_detail_bytes` must leave room for it.
pub const START_DETAIL_BYTES: usize = 193;

/// Who the audit trail names for what Trio's service records itself, such as each
/// start. It is not a valid person ID, so no account can be mistaken for it.
pub const SERVICE_ACTOR_ID: &str = "trio:service";

/// The action of the audit event each start records.
const START_ACTION: &str = "trio.start";

/// Why the audit trail's caps leave no room for the start event, which names the
/// profile and carries the policy digests.
fn start_event_problems(audit: &AuditPolicy, profile: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let name_chars = profile.chars().count();
    if audit.max_target_chars < name_chars {
        problems.push(format!(
            "the audit trail's max_target_chars ({}) leaves no room for the profile's name, \
             {name_chars} characters, which the start event names",
            audit.max_target_chars
        ));
    }
    if audit.max_detail_bytes < START_DETAIL_BYTES {
        problems.push(format!(
            "the audit trail's max_detail_bytes ({}) leaves no room for the start event's \
             detail, {START_DETAIL_BYTES} bytes",
            audit.max_detail_bytes
        ));
    }
    problems
}

/// Where the core keeps the owner record and the start history: the adapter of the
/// store, seen through [`OwnerStore`].
fn owner_store(store: &Store) -> Result<Arc<dyn OwnerStore>, String> {
    #[cfg(feature = "embedded")]
    if let Some(embedded) = store.adapter::<trio_embedded::Embedded>() {
        return Ok(Arc::new(embedded.clone()));
    }
    #[cfg(feature = "postgres")]
    if let Some(postgres) = store.adapter::<trio_postgres::Postgres>() {
        return Ok(Arc::new(postgres.clone()));
    }
    Err(format!(
        "Trio cannot keep the owner record in {} storage; choose an adapter Trio offers",
        store.name()
    ))
}

/// Claims `store` for the profile, or checks that it belongs to it, and appends
/// `digest` to the start history; see [`OwnerStore::claim`]. Logs the claim, and warns
/// when the policy changed since the last start.
async fn claim<P: Profile + ?Sized>(
    profile: &P,
    store: &Store,
    digest: &str,
) -> Result<Ownership, StartError> {
    let owner = owner_store(store).map_err(|message| StartError::Component {
        component: "storage",
        message,
    })?;
    let ownership = owner
        .claim(profile.name(), digest)
        .await
        .map_err(StartError::Storage)?;
    tracing::info!(
        profile = profile.name(),
        policy_digest = digest,
        "the storage belongs to this profile"
    );
    if let Some(previous) = ownership.previous_policy_digest.as_deref()
        && previous != digest
    {
        tracing::warn!(
            previous,
            current = digest,
            "the policy changed since the last start"
        );
    }
    Ok(ownership)
}

/// Records the start in the audit trail, in a transaction of its own, as made by
/// [`SERVICE_ACTOR_ID`]: action `trio.start`, the profile's name as the target, and the
/// policy digest with the one of the start before as the detail.
async fn record_start(
    audit: &Audit,
    store: &Store,
    profile: &str,
    digest: &str,
    ownership: &Ownership,
) -> Result<(), StartError> {
    let service = Actor {
        id: SERVICE_ACTOR_ID.to_owned(),
        kind: ActorKind::Person,
        name: "Trio service".to_owned(),
        role: Role::Administrator,
        groups: Vec::new(),
    };
    let change = Change {
        action: START_ACTION,
        target: Some(profile),
        detail: json!({
            "policy_digest": digest,
            "previous_policy_digest": ownership.previous_policy_digest,
        }),
    };
    let mut transaction = store.begin().await.map_err(StartError::Storage)?;
    audit
        .record(&mut *transaction, &service, None, change)
        .await
        .map_err(StartError::Storage)?;
    transaction.commit().await.map_err(StartError::Storage)
}

/// Trio's components, built from the profile's policies on `store`.
struct Built {
    identity: Identity,
    audit: Audit,
    guard: Option<Guard>,
}

impl Built {
    fn new(
        components: TrioComponents,
        store: &Store,
        sign_in: SignInConfig,
    ) -> Result<Built, StartError> {
        let refused = |component: &'static str| {
            move |message: String| StartError::Component { component, message }
        };
        let records = EngineStores::of(store).map_err(refused("storage"))?;
        let guard_policy = components.guard();
        let audit = match components.audit {
            Some(policy) => {
                Audit::new(store.clone(), records.audit, policy).map_err(refused("audit"))?
            }
            None => Audit::off(),
        };
        let identity = Identity::new(
            store.clone(),
            records.identity,
            audit.clone(),
            components.sessions,
            components.sign_in,
            sign_in,
        )
        .map_err(refused("identity"))?;
        // Without limits, switches, and lockdown, the guard has nothing to do.
        let nothing_to_guard = guard_policy.limits.is_none()
            && guard_policy.switches.is_none()
            && guard_policy.lockdown.is_none();
        let guard = if nothing_to_guard {
            None
        } else {
            Some(
                Guard::new(store.clone(), records.guard, audit.clone(), guard_policy)
                    .map_err(refused("guard"))?,
            )
        };
        Ok(Built {
            identity,
            audit,
            guard,
        })
    }

    /// `app` with the components added.
    fn around(self, app: App) -> App {
        let app = app.component(self.identity).component(self.audit);
        match self.guard {
            Some(guard) => app.component(guard),
            None => app,
        }
    }
}

/// Composes the components the profile chose around `app`, and starts it on `store`.
/// Every request carries the store, so the modules' handlers take it as an extractor.
///
/// Everything is checked first, and a start refused for any of these reasons touches
/// nothing in the storage: the profile, with [`validate`]; the components, which Trio
/// composes without writing anything; and the application, with [`App::check`], so a
/// missing or cyclic requirement, an application without a component that
/// authenticates requests, or a schema `store`'s adapter cannot keep, such as a module
/// without SQL on PostgreSQL, claims nothing; so does an adapter that keeps no owner
/// record. Then the storage is claimed for the profile: at the first start it records
/// the profile's name, a later start under another name is refused with
/// [`StorageError::Refused`](trio_core::StorageError::Refused) before anything is
/// applied, and every start appends the [`policy_digest`] to the start history and logs
/// it, warning when the policy changed since the last start. This happens in both
/// component modes. Only then are the schemas applied and the components started, with
/// [`App::start`]; a start that fails there, on a schema whose declaration changed or a
/// component that cannot start, has claimed the storage and keeps its entry in the start
/// history.
///
/// With [`Components::Trio`], Trio adds identity, signing people in as `sign_in`
/// configures, the audit trail, or a stand-in that records nothing with the trail off,
/// and the guard when limits, switches, or lockdown are on, built from the profile's
/// policies. Every request also carries the [`Audit`]. With the audit trail on, each
/// start is recorded once the application has started, as `trio.start` by
/// [`SERVICE_ACTOR_ID`], with the profile's name as the target and the policy digest
/// and the previous start's, or `null`, as the detail. An `app` that brings components
/// of its own is refused. Trio's components keep their records through `store`'s
/// adapter; with an adapter that keeps SQL schemas, `trio_core`, which holds the owner
/// record and the start history, comes first with the claim, then `trio_identity`,
/// `trio_audit`, `trio_guard`, and the modules' schemas in dependency order.
/// `store` remembers the modules' schemas, so that [`Store::reset`] on it, or on a
/// clone, prepares them again.
/// Requests meet the layers from the outermost inward: guard limits, identity
/// authentication, guard admission, guard switches and lockdown, and audit refusals.
///
/// With [`Components::Application`], Trio adds none of its engines, leaves `sign_in` to
/// the application, which had it in [`Assembly::sign_in`], and creates none of its
/// engines' schemas, only the owner record and the start history; `app`'s components are
/// started as they are, and one of them must authenticate requests. Trio adds only the
/// build report extension, when the profile chooses it.
///
/// In both modes, when [`Profile::readiness`] chooses it, the service answers readiness
/// at [`READINESS_PATH`](trio_core::READINESS_PATH), with
/// [`App::serve_readiness`](trio_core::App::serve_readiness).
///
/// The [`BuildReport`] is made from the profile and `app`'s modules before anything
/// starts. With [`BuildReportAccess::Administrators`], Trio adds a component after its
/// own that serves it at [`BUILD_REPORT_PATH`], behind sign-in like every route, and
/// answers anyone but an administrator 403. With [`BuildReportAccess::Application`],
/// every request carries it as an `Extension<Arc<BuildReport>>`, for the application's
/// own endpoint.
///
/// Once the application is checked, the profile's core packs are merged with the packs
/// the modules present declared with [`App::messages`] into one catalog, as
/// [`Catalog::merge`](trio_i18n::Catalog::merge) checks them, and every reason must map
/// to a key of that catalog whose text shows none but the reason's parameters; a
/// problem stops the start before anything is written. The service keeps that catalog
/// for its life.
/// Outside every component's layers, every request carries an `Arc<`[`Localizer`]`>`,
/// so a handler can render the profile's texts, and every answer that carries its
/// [`ApiError`] in its extensions, as every error Trio and [`ApiError`]'s
/// `IntoResponse` write does, is written again in the profile's words: a refusal with a
/// reason under the key the profile maps it to, and an application's error under its own
/// key when the profile's packs hold it, each rendered with the error's parameters in
/// the base language. The status, the code, the parameters, and every header but
/// `Content-Length` are kept. An error whose key the packs do not hold, such as one
/// whose message the application set itself, and any answer without an [`ApiError`],
/// such as axum's own 405 or JSON an application writes by hand, pass untouched.
///
/// A handler reads at most the profile's largest request body.
pub async fn build<P: Profile + ?Sized>(
    profile: &P,
    app: App,
    store: Store,
    sign_in: Option<SignInConfig>,
) -> Result<Router, StartError> {
    let refused = |component: &'static str| {
        move |message: String| StartError::Component { component, message }
    };
    validate(profile).map_err(refused("profile"))?;
    let access = profile.build_report();
    let report =
        (access != BuildReportAccess::Off).then(|| Arc::new(BuildReport::of(profile, &app)));
    let (app, audit) = match profile.components() {
        Components::Trio(components) => {
            if app.has_components() {
                return Err(refused("profile")(
                    "the application brings components of its own, but the profile has Trio \
                     build them; choose Components::Application to keep the application's"
                        .to_owned(),
                ));
            }
            let sign_in = sign_in.ok_or_else(|| {
                refused("identity")("the sign-in configuration is missing".to_owned())
            })?;
            let built = Built::new(components, &store, sign_in)?;
            let audit = built.audit.clone();
            let app = built.around(app);
            let app = match (access, &report) {
                (BuildReportAccess::Administrators, Some(report)) => {
                    app.component(report::BuildReportComponent(Arc::clone(report)))
                }
                _ => app,
            };
            (app, Some(audit))
        }
        Components::Application { .. } => (app, None),
    };
    let app = match profile.readiness() {
        Some(policy) => app.serve_readiness(policy),
        None => app,
    };
    app.check(&store)?;
    // The merged catalog is the one the service keeps for its life.
    let localizer = profile
        .messages()
        .localizer(Some(&app.message_sets()))
        .map_err(|problems| refused("profile")(problems.join("; ")))?;
    let localizer = Arc::new(localizer);
    let digest = policy_digest(profile);
    let ownership = claim(profile, &store, &digest).await?;
    let mut router = app.start(&store).await?;
    if let Some(audit) = audit.filter(|audit| audit.policy().is_some()) {
        record_start(&audit, &store, profile.name(), &digest, &ownership).await?;
    }
    if let (BuildReportAccess::Application, Some(report)) = (access, report) {
        router = router.layer(Extension(report));
    }
    Ok(router
        .layer(middleware::from_fn_with_state(localizer, localize))
        .layer(DefaultBodyLimit::max(
            profile.service_policy().max_request_body_bytes,
        )))
}

/// The outermost layer but the body limit: every request carries the profile's
/// [`Localizer`], and every answer that carries its [`ApiError`] is written again in the
/// profile's words, with every header but `Content-Length` kept. Answers without one
/// pass untouched.
async fn localize(
    State(localizer): State<Arc<Localizer>>,
    mut request: Request,
    next: Next,
) -> Response {
    request.extensions_mut().insert(Arc::clone(&localizer));
    let response = next.run(request).await;
    let Some(error) = response.extensions().get::<ApiError>() else {
        return response;
    };
    let shown = localizer.localize(error);
    let (mut parts, _original) = response.into_parts();
    parts.headers.remove(CONTENT_LENGTH);
    let body = Body::from(shown.envelope().to_string());
    parts.extensions.insert(shown);
    Response::from_parts(parts, body)
}

/// Where Trio's components keep their records: the adapter of the store, seen through
/// each component's storage trait.
struct EngineStores {
    audit: Arc<dyn AuditStore>,
    identity: Arc<dyn IdentityStore>,
    guard: Arc<dyn GuardStore>,
}

impl EngineStores {
    fn of(store: &Store) -> Result<EngineStores, String> {
        #[cfg(feature = "embedded")]
        if let Some(embedded) = store.adapter::<trio_embedded::Embedded>() {
            return Ok(EngineStores {
                audit: Arc::new(embedded.clone()),
                identity: Arc::new(embedded.clone()),
                guard: Arc::new(embedded.clone()),
            });
        }
        #[cfg(feature = "postgres")]
        if let Some(postgres) = store.adapter::<trio_postgres::Postgres>() {
            return Ok(EngineStores {
                audit: Arc::new(postgres.clone()),
                identity: Arc::new(postgres.clone()),
                guard: Arc::new(postgres.clone()),
            });
        }
        Err(format!(
            "Trio's components cannot keep their records in {} storage; choose an adapter \
             Trio offers",
            store.name()
        ))
    }
}

/// Where the storage the profile chose is, read from the environment. Its `Debug`
/// output leaves out the database user and password.
#[derive(Clone)]
pub enum StorageConfig {
    /// The file the embedded adapter keeps the records in.
    #[cfg(feature = "embedded")]
    Embedded {
        /// The file's path.
        file: std::path::PathBuf,
    },
    /// The PostgreSQL database.
    #[cfg(feature = "postgres")]
    Postgres {
        /// Where the database is.
        options: Box<trio_postgres::sqlx::postgres::PgConnectOptions>,
        /// The most connections to open.
        max_connections: u32,
    },
}

impl std::fmt::Debug for StorageConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            #[cfg(feature = "embedded")]
            StorageConfig::Embedded { ref file } => formatter
                .debug_struct("Embedded")
                .field("file", file)
                .finish(),
            #[cfg(feature = "postgres")]
            StorageConfig::Postgres {
                ref options,
                max_connections,
            } => formatter
                .debug_struct("Postgres")
                .field("host", &options.get_host())
                .field("port", &options.get_port())
                .field("database", &options.get_database())
                .field("max_connections", &max_connections)
                .finish(),
        }
    }
}

impl StorageConfig {
    /// Reads where the storage `storage` chose is, from the variables named after
    /// `prefix`, through `read`, which returns a variable's value by its full name, or
    /// `None` when it is not set.
    pub fn from_variables(
        prefix: &str,
        storage: &Storage,
        read: &dyn Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<StorageConfig> {
        let name = |variable: &str| variable_name(prefix, variable);
        let read = |variable: &str| -> io::Result<Option<String>> {
            let name = name(variable);
            match read(&name)? {
                Some(value) if value.trim().is_empty() => {
                    Err(invalid(format!("{name} cannot be empty")))
                }
                other => Ok(other.map(|value| value.trim().to_owned())),
            }
        };
        let storage = match *storage {
            #[cfg(feature = "embedded")]
            Storage::Embedded(_) => {
                let file = read(DATABASE_FILE_VARIABLE)?.ok_or_else(|| {
                    invalid(format!(
                        "set {} to the file the application keeps its records in",
                        name(DATABASE_FILE_VARIABLE)
                    ))
                })?;
                StorageConfig::Embedded {
                    file: std::path::PathBuf::from(file),
                }
            }
            #[cfg(feature = "postgres")]
            Storage::Postgres(_) => {
                let url = read(DATABASE_URL_VARIABLE)?.ok_or_else(|| {
                    invalid(format!(
                        "set {} to the PostgreSQL database the application keeps its records \
                         in",
                        name(DATABASE_URL_VARIABLE)
                    ))
                })?;
                // The parser's message could repeat the URL and its password, so it is
                // not shown.
                let options = trio_postgres::sqlx::postgres::PgConnectOptions::from_str(&url)
                    .map_err(|_| {
                        invalid(format!(
                            "{} is not a PostgreSQL URL such as \
                             postgres://user:password@host:5432/database",
                            name(DATABASE_URL_VARIABLE)
                        ))
                    })?;
                let max_connections = read(DATABASE_MAX_CONNECTIONS_VARIABLE)?
                    .ok_or_else(|| {
                        invalid(format!(
                            "set {} to the most database connections the application opens",
                            name(DATABASE_MAX_CONNECTIONS_VARIABLE)
                        ))
                    })?
                    .parse::<u32>()
                    .ok()
                    .filter(|count| *count >= 1)
                    .ok_or_else(|| {
                        invalid(format!(
                            "{} must be a whole number of at least 1",
                            name(DATABASE_MAX_CONNECTIONS_VARIABLE)
                        ))
                    })?;
                StorageConfig::Postgres {
                    options: Box::new(options),
                    max_connections,
                }
            }
        };
        Ok(storage)
    }
}

impl StorageConfig {
    /// Opens the storage the configuration names, as the profile's choice says.
    pub async fn open(self, storage: &Storage) -> io::Result<Store> {
        match (self, storage) {
            #[cfg(feature = "embedded")]
            (StorageConfig::Embedded { file }, Storage::Embedded(policy)) => {
                let embedded = trio_embedded::Embedded::open(&file, policy).map_err(|error| {
                    io::Error::other(format!("cannot open {}: {error}", file.display()))
                })?;
                Ok(embedded.store())
            }
            #[cfg(feature = "postgres")]
            (
                StorageConfig::Postgres {
                    options,
                    max_connections,
                },
                Storage::Postgres(pool),
            ) => {
                let postgres = trio_postgres::Postgres::connect(*options, max_connections, pool)
                    .await
                    .map_err(|error| {
                        let error = match error {
                            // A refusal says itself what to do.
                            trio_core::StorageError::Refused(message) => {
                                return io::Error::other(message);
                            }
                            trio_core::StorageError::Failed(error) => error.to_string(),
                            other => other.to_string(),
                        };
                        io::Error::other(format!("could not connect to PostgreSQL: {error}"))
                    })?;
                Ok(postgres.store())
            }
            #[allow(unreachable_patterns)]
            _ => Err(invalid(
                "the storage configuration does not match the profile's storage".to_owned(),
            )),
        }
    }
}

/// How the service is run, read from the seal and the environment variables named after
/// the profile's prefix. Its `Debug` output hides the secrets.
#[derive(Clone, Debug)]
pub struct Config {
    /// The socket address to listen on.
    pub bind: SocketAddr,
    /// Where the records are kept.
    pub storage: StorageConfig,
    /// How people sign in, with Trio's components; `None` when the application brings
    /// its own.
    pub sign_in: Option<SignInConfig>,
    /// The reverse proxies whose `X-Forwarded-For` header is believed.
    pub trusted_proxies: TrustedProxies,
    /// The log filter.
    pub log: String,
    /// The values of the application's own settings.
    pub settings: SettingValues,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Refuses, before anything is read, a variable the seal holds and, with unknown
/// variables refused, one the application does not read.
fn check_names<P: Profile + ?Sized>(profile: &P, variables: &Variables) -> io::Result<()> {
    check_variables(
        profile.configuration(),
        seal_of(profile).as_ref(),
        &trio_names(profile),
        &mut variables.names(),
    )
    .map_err(invalid)
}

/// Reads a variable by its full name: the seal's value when the seal holds it, else the
/// environment's.
fn sealed_first<'a>(
    seal: Option<&'a Seal>,
    variables: &'a Variables,
) -> impl Fn(&str) -> io::Result<Option<String>> + 'a {
    move |name| match seal.and_then(|seal| seal.value(name)) {
        Some(sealed) => Ok(Some(sealed.to_owned())),
        None => variables.get(name),
    }
}

impl Config {
    /// Reads the configuration the profile needs from the seal the program carries and
    /// `variables`, in this order: a variable the seal holds, or with unknown variables
    /// refused one the application does not read, is refused first; then the sign-in
    /// configuration, since nobody is served without signing in and nothing else matters
    /// without it; then the storage, the address, the trusted proxies, and the log filter;
    /// then the application's own settings. A variable the seal holds is taken from the
    /// seal.
    pub fn from_variables<P: Profile + ?Sized>(
        profile: &P,
        variables: &Variables,
    ) -> io::Result<Config> {
        check_names(profile, variables)?;
        let configuration = profile.configuration();
        let prefix = configuration.env_prefix;
        let seal = seal_of(profile);
        let read = sealed_first(seal.as_ref(), variables);
        let read: &dyn Fn(&str) -> io::Result<Option<String>> = &read;
        let name = |variable: &str| variable_name(prefix, variable);
        let sign_in = match profile.components().sign_in_kind() {
            Some(kind) => Some(SignInConfig::from_variables(prefix, kind, read)?),
            None => None,
        };
        let storage = StorageConfig::from_variables(prefix, &profile.storage(), read)?;
        let read = |variable: &str| -> io::Result<Option<String>> {
            let name = name(variable);
            match read(&name)? {
                Some(value) if value.trim().is_empty() => {
                    Err(invalid(format!("{name} cannot be empty")))
                }
                other => Ok(other.map(|value| value.trim().to_owned())),
            }
        };
        let bind = read(BIND_ADDR_VARIABLE)?.ok_or_else(|| {
            invalid(format!(
                "set {} to the socket address the application listens on",
                name(BIND_ADDR_VARIABLE)
            ))
        })?;
        let bind = SocketAddr::from_str(&bind).map_err(|error| {
            invalid(format!(
                "{} is not a socket address such as 127.0.0.1:8000: {error}",
                name(BIND_ADDR_VARIABLE)
            ))
        })?;
        let trusted_proxies = match (
            profile.service_policy().forwarded_for,
            read(TRUSTED_PROXIES_VARIABLE)?,
        ) {
            (_, None) => TrustedProxies::default(),
            (ForwardedFor::TrustedProxies, Some(value)) => TrustedProxies::from_str(&value)
                .map_err(|error| invalid(format!("{}: {error}", name(TRUSTED_PROXIES_VARIABLE))))?,
            (ForwardedFor::Refused, Some(_)) => {
                return Err(invalid(format!(
                    "{} is set, but the application believes no reverse proxy about where a \
                     request came from; unset it",
                    name(TRUSTED_PROXIES_VARIABLE)
                )));
            }
        };
        let log = read(LOG_VARIABLE)?.ok_or_else(|| {
            invalid(format!(
                "set {} to the log filter, such as info or warn",
                name(LOG_VARIABLE)
            ))
        })?;
        EnvFilter::try_new(&log).map_err(|error| {
            invalid(format!(
                "{} is not a valid filter: {error}",
                name(LOG_VARIABLE)
            ))
        })?;
        let settings = SettingValues::resolve(configuration, seal.as_ref(), &|name| {
            variables.get(name).map_err(|error| error.to_string())
        })
        .map_err(invalid)?;
        Ok(Config {
            bind,
            storage,
            sign_in,
            trusted_proxies,
            log,
            settings,
        })
    }
}

/// The help the command prints.
pub fn usage<P: Profile + ?Sized>(profile: &P) -> String {
    let configuration = profile.configuration();
    let prefix = configuration.env_prefix;
    let components = profile.components();
    let seal = seal_of(profile);
    // Trio's variables the profile's choices read, then the application's own.
    let mut rows = Vec::new();
    for setting in trio_variables(profile) {
        let presence = match setting.presence {
            Presence::Required => "required",
            Presence::Optional => "none when unset",
        };
        rows.push((setting, presence));
    }
    for setting in configuration.settings {
        let presence = match setting.presence {
            Presence::Required => "required",
            Presence::Optional => "optional",
        };
        rows.push((*setting, presence));
    }
    let rows: Vec<(String, String)> = rows
        .into_iter()
        .map(|(setting, presence)| {
            let name = variable_name(prefix, setting.name);
            let description = if seal.is_some_and(|seal| seal.value(&name).is_some()) {
                "Sealed into this build".to_owned()
            } else {
                format!("{} ({presence})", setting.description)
            };
            (name, description)
        })
        .collect();
    let mut commands = vec![("serve", "Serve the application")];
    // Trio keeps local accounts only with its own components.
    if let Components::Trio(TrioComponents {
        sign_in: SignIn::LocalAccounts(_),
        ..
    }) = components
    {
        commands.push((
            "add-administrator <person-id> <name>",
            "Create an administrator's local account, with the password read from stdin",
        ));
    }
    commands.extend([
        ("help", "Show this help"),
        ("--version", "Show the version"),
    ]);
    let mut text = format!(
        "{} on Trio\n\nUsage: <program> <command>\n\nCommands:\n",
        profile.name()
    );
    let width = commands
        .iter()
        .map(|(command, _)| command.len())
        .max()
        .unwrap_or(0);
    for (command, description) in commands {
        text.push_str(&format!("  {command:width$}  {description}\n"));
    }
    text.push_str(if seal.is_some() {
        "\nConfiguration comes from the seal and the environment:\n"
    } else {
        "\nConfiguration comes from the environment:\n"
    });
    let width = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    for (name, description) in rows {
        text.push_str(&format!("  {name:width$}  {description}\n"));
    }
    if let Some(policy) = configuration.unknown_variables {
        text.push_str(&format!(
            "\nAny other variable starting with {prefix}_ is refused"
        ));
        let ignored: Vec<String> = policy
            .ignored_prefixes
            .iter()
            .map(|ignored| variable_name(prefix, ignored))
            .collect();
        if let Some((last, others)) = ignored.split_last() {
            text.push_str(", except those starting with ");
            if !others.is_empty() {
                text.push_str(&others.join(", "));
                text.push_str(" or ");
            }
            text.push_str(last);
        }
        text.push_str(".\n");
    }
    if let Some(seal) = seal {
        text.push_str(&format!(
            "\nSealed for {} as {}; the environment cannot change a sealed variable.\n",
            seal.mode, seal.digest
        ));
    }
    text
}

/// Runs the command a profile's `main` hands over to, with the process arguments and
/// environment. It is the one place Trio reads the process environment.
pub fn main<P: Profile>(profile: P) -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run(&profile, &arguments, &Variables::from_environment())
}

/// The line `--version` prints: the application, Trio's version, the revision of Trio
/// the program was built from when the build step found one, and the seal.
pub fn version<P: Profile + ?Sized>(profile: &P) -> String {
    let mut line = format!("{} on Trio {}", profile.name(), env!("CARGO_PKG_VERSION"));
    if let Some(revision) = profile.build_stamp().and_then(|stamp| stamp.trio_revision) {
        line.push_str(&format!(" at {}", revision.get(..12).unwrap_or(revision)));
    }
    if let Some(seal) = seal_of(profile) {
        line.push_str(&format!(", sealed for {} as {}", seal.mode, seal.digest));
    }
    line
}

/// Runs the command with `arguments`, without the program name, configured through
/// `variables`: `serve`, `add-administrator`, `help`, or `--version`.
pub fn run<P: Profile + ?Sized>(
    profile: &P,
    arguments: &[String],
    variables: &Variables,
) -> ExitCode {
    let done = |result: io::Result<()>| match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", profile.name());
            ExitCode::FAILURE
        }
    };
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => done(serve(profile, variables)),
        ["add-administrator", person_id, name] => {
            // Everything is checked before the password is asked for.
            let result = AdministratorSetup::read(profile, variables).and_then(|setup| {
                let mut password = String::new();
                io::stdin().lock().read_line(&mut password)?;
                let password = password.trim_end_matches(['\r', '\n']).to_owned();
                create_administrator(profile, setup, person_id, name, password)
            });
            done(result)
        }
        ["help" | "--help" | "-h"] => {
            print!("{}", usage(profile));
            ExitCode::SUCCESS
        }
        ["--version"] => {
            println!("{}", version(profile));
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{}", usage(profile));
            ExitCode::from(2)
        }
    }
}

/// Checks the profile and reads its configuration from `variables`, refusing before
/// anything starts.
fn checked_config<P: Profile + ?Sized>(profile: &P, variables: &Variables) -> io::Result<Config> {
    validate(profile).map_err(invalid)?;
    Config::from_variables(profile, variables)
}

/// What `add-administrator` needs, checked before the password is asked for: Trio's
/// components with local accounts, and the sign-in and storage configuration. The
/// address to listen on, the log filter, and the application's settings are not read,
/// since nothing is served.
struct AdministratorSetup {
    components: TrioComponents,
    sign_in: SignInConfig,
    storage: StorageConfig,
}

impl AdministratorSetup {
    fn read<P: Profile + ?Sized>(
        profile: &P,
        variables: &Variables,
    ) -> io::Result<AdministratorSetup> {
        let components = match profile.components() {
            Components::Trio(components) => components,
            Components::Application { .. } => {
                return Err(invalid(
                    "the application brings its own components, so Trio keeps no accounts for \
                     it"
                    .to_owned(),
                ));
            }
        };
        if let SignIn::OpenIdConnect(_) = components.sign_in {
            return Err(invalid(
                "people sign in through OpenID Connect, so the provider's administrators group \
                 names the administrators"
                    .to_owned(),
            ));
        }
        validate(profile).map_err(invalid)?;
        check_names(profile, variables)?;
        let prefix = profile.configuration().env_prefix;
        let seal = seal_of(profile);
        let read = sealed_first(seal.as_ref(), variables);
        let sign_in = SignInConfig::from_variables(prefix, components.sign_in.kind(), &read)?;
        let storage = StorageConfig::from_variables(prefix, &profile.storage(), &read)?;
        Ok(AdministratorSetup {
            components,
            sign_in,
            storage,
        })
    }
}

/// Who the audit trail names for accounts created from the command line. It is not a
/// valid person ID, so no account can be mistaken for it.
pub const COMMAND_LINE_ACTOR_ID: &str = "trio:command-line";

/// Creates an administrator's local account with `password`, configured through
/// `variables`, as the command line: how the first administrator of an application with local
/// accounts comes to be. Checks the profile and reads the sign-in and storage
/// configuration first, then claims the storage for the profile with the same policy
/// digest as `serve`, refusing storage that belongs to another profile, prepares Trio's
/// own records, as `serve` would, and records the account in the audit trail when it is
/// on, as made by [`COMMAND_LINE_ACTOR_ID`]; it records no start event. With the
/// embedded adapter, only one process may have the file open, so the service must be
/// stopped first.
pub fn add_administrator<P: Profile + ?Sized>(
    profile: &P,
    person_id: &str,
    name: &str,
    password: String,
    variables: &Variables,
) -> io::Result<()> {
    let setup = AdministratorSetup::read(profile, variables)?;
    create_administrator(profile, setup, person_id, name, password)
}

fn create_administrator<P: Profile + ?Sized>(
    profile: &P,
    setup: AdministratorSetup,
    person_id: &str,
    name: &str,
    password: String,
) -> io::Result<()> {
    let AdministratorSetup {
        components,
        sign_in,
        storage: storage_config,
    } = setup;
    let storage = profile.storage();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let store = storage_config.open(&storage).await?;
            let built = Built::new(components, &store, sign_in).map_err(io::Error::other)?;
            let identity = built.identity.clone();
            let app = built.around(App::new());
            // Checked and claimed as serve would, before anything is prepared.
            app.check(&store).map_err(io::Error::other)?;
            claim(profile, &store, &policy_digest(profile))
                .await
                .map_err(io::Error::other)?;
            // Starting Trio's components alone prepares their records, as serve would.
            let _unserved = app.start(&store).await.map_err(io::Error::other)?;
            let command_line = Actor {
                id: COMMAND_LINE_ACTOR_ID.to_owned(),
                kind: ActorKind::Person,
                name: "Trio command line".to_owned(),
                role: Role::Administrator,
                groups: Vec::new(),
            };
            let input = AccountInput {
                person_id: person_id.to_owned(),
                name: name.to_owned(),
                email: None,
                password,
                administrator: true,
            };
            identity
                .create_account(&command_line, None, input)
                .await
                .map_err(|error| invalid(error.message.clone()))?;
            println!("{person_id} can now sign in as an administrator");
            Ok(())
        })
}

/// Serves the profile's application until Ctrl-C, configured through the seal the
/// program carries and `variables`.
pub fn serve<P: Profile + ?Sized>(profile: &P, variables: &Variables) -> io::Result<()> {
    // Refuse before starting anything: a profile that does not hold together, or a
    // configuration without sign-in or the storage, serves nobody.
    let config = checked_config(profile, variables)?;
    profile
        .service_policy()
        .listen
        .check(
            config.bind,
            &variable_name(profile.configuration().env_prefix, BIND_ADDR_VARIABLE),
        )
        .map_err(invalid)?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run_service(profile, config))
}

async fn run_service<P: Profile + ?Sized>(profile: &P, config: Config) -> io::Result<()> {
    let filter = EnvFilter::try_new(&config.log).map_err(|error| invalid(error.to_string()))?;
    // A subscriber an embedding application set earlier keeps the log. Colours are for
    // a terminal only, so a log written to a file or a journal stays plain text.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .try_init();

    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot listen on {}: {error}", config.bind),
            )
        })?;
    let bound = listener.local_addr()?;
    let store = config.storage.open(&profile.storage()).await?;
    let assembly = Assembly::new(store, config.sign_in, bound, config.settings);
    let app = profile
        .assemble(&assembly)
        .await
        .map_err(|message| {
            io::Error::other(format!("the application was not assembled: {message}"))
        })?
        .trusted_proxies(config.trusted_proxies);
    let Assembly { store, sign_in, .. } = assembly;
    let router = build(profile, app, store, sign_in)
        .await
        .map_err(io::Error::other)?
        .layer(TraceLayer::new_for_http());

    let name = profile.name();
    println!("{name} listening at http://{bound}");
    tracing::info!(application = name, address = %bound, "listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot wait for Ctrl-C; stopping");
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_event_fits_its_largest_detail() {
        let digest = trio_settings::sha256_text("");
        let largest = json!({"policy_digest": digest, "previous_policy_digest": digest});
        assert_eq!(trio_audit::detail_bytes(&largest), START_DETAIL_BYTES);
        // Written compactly, without the spaces the audit trail counts, it is smaller.
        assert_eq!(serde_json::to_string(&largest).unwrap().len(), 190);
        // So is the first start's, without a previous digest.
        let first = json!({"policy_digest": digest, "previous_policy_digest": null});
        assert!(trio_audit::detail_bytes(&first) < START_DETAIL_BYTES);
    }

    #[test]
    fn the_audit_trail_must_have_room_for_the_start_event() {
        let fits = AuditPolicy {
            max_target_chars: 4,
            max_detail_bytes: START_DETAIL_BYTES,
            ..AuditPolicy::for_tests()
        };
        assert!(start_event_problems(&fits, "Acme").is_empty());
        let tight = AuditPolicy {
            max_target_chars: 3,
            max_detail_bytes: START_DETAIL_BYTES - 1,
            ..AuditPolicy::for_tests()
        };
        assert_eq!(
            start_event_problems(&tight, "Acme"),
            [
                "the audit trail's max_target_chars (3) leaves no room for the profile's name, \
                 4 characters, which the start event names",
                "the audit trail's max_detail_bytes (192) leaves no room for the start event's \
                 detail, 193 bytes",
            ]
        );
        // Characters are counted, not bytes.
        assert!(start_event_problems(&fits, "Äcmé").is_empty());
    }
}
