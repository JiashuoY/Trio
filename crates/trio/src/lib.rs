//! Trio as one bootable service: an application's modules behind Trio's core and the
//! hardening options the application turns on.
//!
//! The core puts every application behind mandatory sign-in, through an OpenID Connect
//! provider or with local accounts, as the application chooses. Around it, four
//! hardening options can each be turned on: an append-only audit trail, request limits
//! per client, module switches that let administrators switch a module off, and
//! lockdown, which switches the whole application off at once.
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
//! use trio::{AssembleFuture, Assembly, Components, Profile, ServicePolicy, Storage};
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
//! struct Greeter;
//!
//! impl Profile for Greeter {
//!     fn name(&self) -> &str {
//!         "Greeter"
//!     }
//!
//!     fn env_prefix(&self) -> &str {
//!         "GREETER"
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
//! storage: Trio serves nobody who has not signed in, in development too. With local
//! accounts, `add-administrator` creates the first administrator, who creates the other
//! accounts through the identity API.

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

use axum::{Router, extract::DefaultBodyLimit};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use trio_audit::{Audit, AuditStore};
use trio_core::{Actor, ActorKind, App, Role, StartError, Store, TrustedProxies};
use trio_guard::{Guard, GuardStore};
use trio_identity::{Identity, IdentityStore};

#[cfg(feature = "embedded")]
pub use trio_embedded::EmbeddedPolicy;
#[cfg(feature = "postgres")]
pub use trio_postgres::{PoolPolicy, RefusedRoles};

pub use trio_audit::AuditPolicy;
pub use trio_guard::{GuardPolicy, LimitPolicy, LockdownPolicy, SwitchPolicy};
pub use trio_identity::{
    ADMIN_GROUP_VARIABLE, AccountInput, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE,
    ISSUER_VARIABLE, LocalAccountConfig, LocalAccountPolicy, OidcConfig, OidcPolicy,
    PUBLIC_URL_VARIABLE, SessionPolicy, SignIn, SignInConfig, SignInKind, variable_name,
};

/// The future [`Profile::assemble`] returns: the application, or why it could not be
/// assembled.
pub type AssembleFuture<'a> = Pin<Box<dyn Future<Output = Result<App, String>> + Send + 'a>>;

/// What a profile has at hand when it assembles its application: the service has
/// started listening, opened the storage, and read the sign-in configuration.
#[derive(Clone, Debug)]
pub struct Assembly {
    store: Store,
    sign_in: Option<SignInConfig>,
    address: SocketAddr,
}

impl Assembly {
    /// What [`serve`] hands a profile; for tests and embedding applications that
    /// assemble a profile's application themselves.
    pub fn new(store: Store, sign_in: Option<SignInConfig>, address: SocketAddr) -> Assembly {
        Assembly {
            store,
            sign_in,
            address,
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

/// An application built on Trio: its name, where its configuration comes from, its
/// modules, where it keeps its records, how people sign in, and every policy value
/// Trio's core and hardening options keep to.
///
/// The methods have no default bodies: Trio holds no policy values, so an application
/// states each of its own.
pub trait Profile {
    /// The application's name, shown in the banner, the help, and the log.
    fn name(&self) -> &str;

    /// The prefix of the application's environment variables, such as `ACME` for
    /// `ACME_DATABASE_URL`: an uppercase ASCII letter, then uppercase ASCII letters,
    /// digits, and underscores.
    fn env_prefix(&self) -> &str;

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
pub const DATABASE_URL_VARIABLE: &str = "DATABASE_URL";
/// The variable holding the most database connections the application opens, at least
/// 1, after the profile's prefix and `_`. Required with [`Storage::Postgres`].
pub const DATABASE_MAX_CONNECTIONS_VARIABLE: &str = "DATABASE_MAX_CONNECTIONS";
/// The variable holding the path of the file the records are kept in, after the
/// profile's prefix and `_`; the file is created when it does not exist. Required with
/// [`Storage::Embedded`].
pub const DATABASE_FILE_VARIABLE: &str = "DATABASE_FILE";
/// The variable holding the socket address the application listens on, after the
/// profile's prefix and `_`. Required.
pub const BIND_ADDR_VARIABLE: &str = "BIND_ADDR";
/// The variable holding a tracing filter for the log on stderr, such as `info`, after
/// the profile's prefix and `_`. Required.
pub const LOG_VARIABLE: &str = "LOG";
/// The variable naming the reverse proxies whose `X-Forwarded-For` header is believed,
/// after the profile's prefix and `_`: a comma-separated list of addresses and CIDR
/// networks. Without it, none: the client address is the TCP peer.
pub const TRUSTED_PROXIES_VARIABLE: &str = "TRUSTED_PROXIES";

/// Checks that a profile holds together: its name and prefix are usable, each of its
/// policies holds together, and, with Trio's components and the audit trail on, the
/// trail's caps leave room for the events sign-in and the guard record. [`build`] runs it
/// before anything starts.
pub fn validate<P: Profile + ?Sized>(profile: &P) -> Result<(), String> {
    let mut problems = Vec::new();
    if profile.name().trim().is_empty() {
        problems.push("the profile's name cannot be empty".to_owned());
    }
    let prefix = profile.env_prefix();
    let mut characters = prefix.chars();
    let usable = characters
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        && characters.all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        });
    if !usable {
        problems.push(format!(
            "the profile's environment prefix {prefix:?} must be an uppercase ASCII letter, \
             then uppercase ASCII letters, digits, and underscores"
        ));
    }
    let mut checks = vec![
        profile.service_policy().validate(),
        profile.storage().validate(),
    ];
    if let Components::Trio(components) = profile.components() {
        checks.extend(components.validate());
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
/// The profile is checked first; a profile that does not hold together stops the
/// start before anything touches the storage.
///
/// With [`Components::Trio`], Trio adds identity, signing people in as `sign_in`
/// configures, the audit trail, or a stand-in that records nothing with the trail off,
/// and the guard when limits, switches, or lockdown are on, built from the profile's
/// policies. Every request also carries the [`Audit`]. An `app` that brings components
/// of its own is refused. Trio's components keep their records through `store`'s
/// adapter; with an adapter that keeps SQL schemas, they are applied in the order
/// `trio_identity`, `trio_audit`, `trio_guard`, then the modules' schemas in dependency
/// order; a missing or cyclic requirement is refused before anything is applied.
/// `store` remembers the modules' schemas, so that [`Store::reset`] on it, or on a
/// clone, prepares them again.
/// Requests meet the layers from the outermost inward: guard limits, identity
/// authentication, guard admission, guard switches and lockdown, and audit refusals.
///
/// With [`Components::Application`], Trio adds no component, leaves `sign_in` to the
/// application, which had it in [`Assembly::sign_in`], and creates none of its own
/// schemas; `app`'s components are started as they are, and one
/// of them must authenticate requests.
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
    let app = match profile.components() {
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
            Built::new(components, &store, sign_in)?.around(app)
        }
        Components::Application { .. } => app,
    };
    let router = app.start(&store).await?;
    Ok(router.layer(DefaultBodyLimit::max(
        profile.service_policy().max_request_body_bytes,
    )))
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

/// Where the storage the profile chose is, read from the environment.
#[derive(Clone, Debug)]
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

/// How the service is run, read from the environment variables named after the
/// profile's prefix.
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
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Config {
    /// Reads the configuration the profile needs through `read`, which returns a
    /// variable's value by its full name, or `None` when it is not set. The sign-in
    /// configuration is read first: nobody is served without signing in, so nothing else
    /// matters without it.
    pub fn from_variables<P: Profile + ?Sized>(
        profile: &P,
        read: &dyn Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<Config> {
        let prefix = profile.env_prefix();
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
        Ok(Config {
            bind,
            storage,
            sign_in,
            trusted_proxies,
            log,
        })
    }
}

/// Reads a variable of the process environment: `None` when it is not set, and an
/// error when it is not Unicode.
pub fn environment(name: &str) -> io::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(invalid(format!("{name} is not valid: {error}"))),
    }
}

/// The help the command prints.
pub fn usage<P: Profile + ?Sized>(profile: &P) -> String {
    let prefix = profile.env_prefix();
    let name = |variable: &str| variable_name(prefix, variable);
    let components = profile.components();
    let mut rows = Vec::new();
    match components.sign_in_kind() {
        Some(SignInKind::OpenIdConnect) => rows.extend([
            (name(ISSUER_VARIABLE), "OpenID Connect issuer (required)"),
            (
                name(CLIENT_ID_VARIABLE),
                "Client ID at the provider (required)",
            ),
            (
                name(CLIENT_SECRET_VARIABLE),
                "Client secret at the provider (required)",
            ),
            (
                name(ADMIN_GROUP_VARIABLE),
                "Provider group of administrators (required)",
            ),
            (
                name(PUBLIC_URL_VARIABLE),
                "Address people open the application at (required)",
            ),
        ]),
        Some(SignInKind::LocalAccounts) => rows.push((
            name(PUBLIC_URL_VARIABLE),
            "Address people open the application at (required)",
        )),
        None => {}
    }
    match profile.storage() {
        #[cfg(feature = "embedded")]
        Storage::Embedded(_) => rows.push((
            name(DATABASE_FILE_VARIABLE),
            "File the records are kept in (required)",
        )),
        #[cfg(feature = "postgres")]
        Storage::Postgres(_) => rows.extend([
            (name(DATABASE_URL_VARIABLE), "PostgreSQL URL (required)"),
            (
                name(DATABASE_MAX_CONNECTIONS_VARIABLE),
                "Database pool size, at least 1 (required)",
            ),
        ]),
    }
    rows.push((
        name(BIND_ADDR_VARIABLE),
        "Socket address to listen on (required)",
    ));
    // A variable the application refuses is not offered.
    if profile.service_policy().forwarded_for == ForwardedFor::TrustedProxies {
        rows.push((
            name(TRUSTED_PROXIES_VARIABLE),
            "Reverse proxies whose X-Forwarded-For is believed (none when unset)",
        ));
    }
    rows.push((name(LOG_VARIABLE), "Log filter for stderr (required)"));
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
    text.push_str("\nConfiguration comes from the environment:\n");
    let width = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    for (name, description) in rows {
        text.push_str(&format!("  {name:width$}  {description}\n"));
    }
    text
}

/// Runs the command a profile's `main` hands over to, with the process arguments and
/// environment.
pub fn main<P: Profile>(profile: P) -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run(&profile, &arguments, &environment)
}

/// Runs the command with `arguments`, without the program name, reading variables
/// through `read`: `serve`, `add-administrator`, `help`, or `--version`.
pub fn run<P: Profile + ?Sized>(
    profile: &P,
    arguments: &[String],
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> ExitCode {
    let done = |result: io::Result<()>| match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", profile.name());
            ExitCode::FAILURE
        }
    };
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => done(serve(profile, read)),
        ["add-administrator", person_id, name] => {
            // Everything is checked before the password is asked for.
            let result = AdministratorSetup::read(profile, read).and_then(|setup| {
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
            println!("{} on Trio {}", profile.name(), env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{}", usage(profile));
            ExitCode::from(2)
        }
    }
}

/// Checks the profile and reads its configuration through `read`, refusing before
/// anything starts.
fn checked_config<P: Profile + ?Sized>(
    profile: &P,
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> io::Result<Config> {
    validate(profile).map_err(invalid)?;
    Config::from_variables(profile, read)
}

/// What `add-administrator` needs, checked before the password is asked for: Trio's
/// components with local accounts, and the sign-in and storage configuration. The
/// address to listen on and the log filter are not read, since nothing is served.
struct AdministratorSetup {
    components: TrioComponents,
    sign_in: SignInConfig,
    storage: StorageConfig,
}

impl AdministratorSetup {
    fn read<P: Profile + ?Sized>(
        profile: &P,
        read: &dyn Fn(&str) -> io::Result<Option<String>>,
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
        let prefix = profile.env_prefix();
        let sign_in = SignInConfig::from_variables(prefix, components.sign_in.kind(), read)?;
        let storage = StorageConfig::from_variables(prefix, &profile.storage(), read)?;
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
/// `read`, as the command line: how the first administrator of an application with local
/// accounts comes to be. Checks the profile and reads the sign-in and storage
/// configuration first, then prepares Trio's own records, as `serve` would, and records
/// the account in the audit trail when it is on, as made by
/// [`COMMAND_LINE_ACTOR_ID`]. With the embedded adapter, only one process may have the
/// file open, so the service must be stopped first.
pub fn add_administrator<P: Profile + ?Sized>(
    profile: &P,
    person_id: &str,
    name: &str,
    password: String,
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> io::Result<()> {
    let setup = AdministratorSetup::read(profile, read)?;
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
            // Starting Trio's components alone prepares their records, as serve would.
            let _unserved = built
                .around(App::new())
                .start(&store)
                .await
                .map_err(io::Error::other)?;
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

/// Serves the profile's application until Ctrl-C, configured through `read`.
pub fn serve<P: Profile + ?Sized>(
    profile: &P,
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> io::Result<()> {
    // Refuse before starting anything: a profile that does not hold together, or a
    // configuration without sign-in or the storage, serves nobody.
    let config = checked_config(profile, read)?;
    profile
        .service_policy()
        .listen
        .check(
            config.bind,
            &variable_name(profile.env_prefix(), BIND_ADDR_VARIABLE),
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
    let assembly = Assembly::new(store, config.sign_in, bound);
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
