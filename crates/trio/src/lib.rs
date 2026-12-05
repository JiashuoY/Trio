//! Trio as one bootable service: an application's modules behind the hardened core.
//!
//! The hardened core puts every application behind mandatory OpenID Connect sign-in,
//! keeps an append-only audit trail, and can limit requests per client and let
//! administrators switch modules off or lock the whole application down.
//!
//! Trio holds mechanism only. An application is Trio plus a [`Profile`], linked at
//! compile time, that names the application and gives every policy value: how long
//! sessions last, the audit trail's size caps, and whether request limits and module
//! switches are on and with which values. Trio has no values of its own and no
//! defaults, and has no binary: a profile's `main` is one line, [`main`].
//!
//! The profile also chooses at compile time where the records are kept, with
//! [`Profile::storage`] and the matching feature of this crate: `embedded` keeps them in
//! one file with no database server, through `trio-embedded`, and `postgres` keeps them
//! in a PostgreSQL server, through `trio-postgres`.
//!
//! The profile assembles its application on the started service, with the storage,
//! the sign-in configuration, and the address it listens on at hand, so its modules
//! can load what they need before the first request. The hardened core comes either
//! from Trio's engines, built from the profile's policies, or from components the
//! application brings itself; either way a component must authenticate every request.
//!
//! A module's handlers take their storage adapter as an extractor to reach the
//! module's records, the [`Actor`](trio_core::Actor) to know who is acting, and the
//! [`Audit`] to record what they change; a change and its audit record share one
//! transaction. With the `embedded` feature:
//!
//! ```no_run
//! # #[cfg(feature = "embedded")]
//! # mod example {
//! use std::process::ExitCode;
//!
//! use axum::{Router, http::StatusCode, routing::post};
//! use trio::{AssembleFuture, Assembly, HardenedCore, Profile, ServicePolicy, Storage};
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
//!             Ok(App::new().module(GREETINGS, Router::new().route("/", post(send))))
//!         })
//!     }
//!
//!     fn storage(&self) -> Storage {
//!         todo!("choose Storage::Embedded with how long a write may wait for the one before it")
//!     }
//!
//!     // Every policy value is the application's own choice; Trio offers none.
//!     fn hardened_core(&self) -> HardenedCore {
//!         todo!("choose the audit trail's caps, the sessions, and the request limits")
//!     }
//!
//!     fn service_policy(&self) -> ServicePolicy {
//!         todo!("choose the largest request body and where to listen")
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
//! profile's prefix and refuses to start without an OpenID Connect issuer or the
//! storage: Trio serves nobody who has not signed in, in development too.

// Built without a storage adapter, as for its own documentation, the crate has no
// `Storage` to choose, so whatever follows that choice cannot be reached.
#![cfg_attr(
    not(any(feature = "embedded", feature = "postgres")),
    allow(unreachable_code, unused_imports, unused_mut, unused_variables)
)]

use std::{
    future::Future, io, net::SocketAddr, pin::Pin, process::ExitCode, str::FromStr, sync::Arc,
};

use axum::{Router, extract::DefaultBodyLimit};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use trio_audit::{Audit, AuditStore};
use trio_core::{App, StartError, Store, TrustedProxies};
use trio_guard::{Guard, GuardStore};
use trio_identity::{Identity, IdentityStore};

#[cfg(feature = "embedded")]
pub use trio_embedded::EmbeddedPolicy;
#[cfg(feature = "postgres")]
pub use trio_postgres::PoolPolicy;

pub use trio_audit::AuditPolicy;
pub use trio_guard::{GuardPolicy, LimitPolicy, SwitchPolicy};
pub use trio_identity::{
    ADMIN_GROUP_VARIABLE, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE, ISSUER_VARIABLE, OidcConfig,
    PUBLIC_URL_VARIABLE, SessionPolicy, variable_name,
};

/// The future [`Profile::assemble`] returns: the application, or why it could not be
/// assembled.
pub type AssembleFuture<'a> = Pin<Box<dyn Future<Output = Result<App, String>> + Send + 'a>>;

/// What a profile has at hand when it assembles its application: the service has
/// started listening, opened the storage, and read the sign-in configuration.
#[derive(Clone, Debug)]
pub struct Assembly {
    store: Store,
    oidc: OidcConfig,
    address: SocketAddr,
}

impl Assembly {
    /// What [`serve`] hands a profile; for tests and embedding applications that
    /// assemble a profile's application themselves.
    pub fn new(store: Store, oidc: OidcConfig, address: SocketAddr) -> Assembly {
        Assembly {
            store,
            oidc,
            address,
        }
    }

    /// The storage, before any schema is applied. A module reaches its adapter's
    /// native access with [`Store::adapter`].
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// How people sign in.
    pub fn oidc(&self) -> &OidcConfig {
        &self.oidc
    }

    /// The address the service listens on, as bound: with a port of 0 in the bind
    /// address, the port the system chose.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// Where the hardened core comes from.
// A profile returns it once per check or start, so its size costs nothing, and boxing
// the policies would keep a profile from naming them as constants.
#[expect(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum HardenedCore {
    /// Trio builds its identity, audit, and guard engines from these policies and adds
    /// them to the application, which brings no components of its own.
    Engines {
        /// The audit trail's size caps.
        audit: AuditPolicy,
        /// How long sessions and sign-in attempts last, and how the provider is used.
        sessions: SessionPolicy,
        /// Whether request limits and module switches are on, and their values.
        guard: GuardPolicy,
    },
    /// The application brings its own hardened-core components with
    /// [`App::component`], and Trio adds none. One of them must authenticate requests:
    /// [`App::start`] refuses to start without a component at
    /// [`Stage::Authentication`](trio_core::Stage::Authentication).
    Components,
}

/// Where the records are kept: the storage adapter a profile chooses. Each adapter is
/// a feature of this crate, so a profile builds only the one it chooses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Storage {
    /// One file the application opens itself, with no database server, named by the
    /// file variable. Modules keep their records in tables of their own through
    /// `trio_embedded::Embedded`; a module that brings SQL is refused at start. Writes
    /// take turns as the policy says.
    #[cfg(feature = "embedded")]
    Embedded(EmbeddedPolicy),
    /// A PostgreSQL server, named by the URL variable, through a pool of connections
    /// kept as the policy says. Modules bring SQL schemas with
    /// [`App::storage`](trio_core::App::storage) and run their SQL through
    /// `trio_postgres::Postgres`.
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
/// modules, where it keeps its records, and every policy value the hardened core keeps
/// to.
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

    /// The application's modules, and its fallback and components if it brings any,
    /// served behind the hardened core. It runs once the service listens, has opened
    /// the storage, and has read the sign-in configuration, inside the service's
    /// runtime, before any schema is applied. An error stops the start with its
    /// message.
    fn assemble<'a>(&'a self, assembly: &'a Assembly) -> AssembleFuture<'a>;

    /// Where the records are kept.
    fn storage(&self) -> Storage;

    /// Where the hardened core comes from: Trio's engines with the profile's policies,
    /// or the application's own components.
    fn hardened_core(&self) -> HardenedCore;

    /// The largest request body, and which addresses the service may listen on.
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
/// policies holds together, and, with Trio's engines, the audit trail's caps leave room
/// for the events sign-in and the guard record. [`hardened`] runs it before anything
/// starts.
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
    if let HardenedCore::Engines {
        audit,
        sessions,
        guard,
    } = profile.hardened_core()
    {
        checks.extend([
            audit.validate(),
            sessions.validate(),
            guard.validate(),
            SessionPolicy::audit_room(&audit),
            guard.audit_room(&audit),
        ]);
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

/// Composes the hardened core around `app`, as the profile's [`HardenedCore`] says,
/// and starts it on `store`. Every request carries the store, so the modules' handlers
/// take it as an extractor.
///
/// The profile is checked first; a profile that does not hold together stops the
/// start before anything touches the storage.
///
/// With [`HardenedCore::Engines`], Trio adds identity, audit, and guard, built from the
/// profile's policies, and every request also carries the audit trail. An `app` that
/// brings components of its own is refused. The engines keep their records through
/// `store`'s adapter; with an adapter that keeps SQL schemas, they are applied in the
/// order `trio_identity`, `trio_audit`, `trio_guard`, then the modules' schemas in
/// catalog order. Requests meet the layers from the outermost inward: guard limits, identity
/// authentication, guard admission, guard switches, and audit refusals.
///
/// With [`HardenedCore::Components`], Trio adds no component and creates none of its
/// own schemas; `app`'s components are started as they are, and one of them must
/// authenticate requests.
///
/// A handler reads at most the profile's largest request body.
pub async fn hardened<P: Profile + ?Sized>(
    profile: &P,
    app: App,
    store: Store,
    oidc: OidcConfig,
) -> Result<Router, StartError> {
    let refused = |component: &'static str| {
        move |message: String| StartError::Component { component, message }
    };
    validate(profile).map_err(refused("profile"))?;
    let app = match profile.hardened_core() {
        HardenedCore::Engines {
            audit,
            sessions,
            guard,
        } => {
            if app.has_components() {
                return Err(refused("profile")(
                    "the application brings hardened-core components of its own, but the \
                     profile has Trio build its engines; choose HardenedCore::Components to \
                     keep the application's"
                        .to_owned(),
                ));
            }
            let records = EngineStores::of(&store).map_err(refused("storage"))?;
            let audit =
                Audit::new(store.clone(), records.audit, audit).map_err(refused("audit"))?;
            let identity = Identity::new(
                store.clone(),
                records.identity,
                oidc,
                audit.clone(),
                sessions,
            )
            .map_err(refused("identity"))?;
            let guard = Guard::new(store.clone(), records.guard, audit.clone(), guard)
                .map_err(refused("guard"))?;
            app.component(identity).component(audit).component(guard)
        }
        HardenedCore::Components => app,
    };
    let router = app.start(&store).await?;
    Ok(router.layer(DefaultBodyLimit::max(
        profile.service_policy().max_request_body_bytes,
    )))
}

/// Where Trio's engines keep their records: the adapter of the store, seen through
/// each engine's storage trait.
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
            "Trio's engines cannot keep their records in {} storage; choose an adapter \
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
    /// The reverse proxies whose `X-Forwarded-For` header is believed.
    pub trusted_proxies: TrustedProxies,
    /// The log filter.
    pub log: String,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Config {
    /// Reads the configuration for the profile's `storage` through `read`, which
    /// returns a variable's value by its full name, or `None` when it is not set. The
    /// OpenID Connect issuer is checked first: nobody is served without signing in, so
    /// nothing else matters without it.
    pub fn from_variables(
        prefix: &str,
        storage: &Storage,
        read: &dyn Fn(&str) -> io::Result<Option<String>>,
    ) -> io::Result<Config> {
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
        if read(ISSUER_VARIABLE).ok().flatten().is_none() {
            return Err(invalid(format!(
                "set {} to the OpenID Connect issuer people sign in through; Trio serves \
                 nobody who has not signed in, in development too",
                name(ISSUER_VARIABLE)
            )));
        }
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
        let trusted_proxies = match read(TRUSTED_PROXIES_VARIABLE)? {
            None => TrustedProxies::default(),
            Some(value) => TrustedProxies::from_str(&value)
                .map_err(|error| invalid(format!("{}: {error}", name(TRUSTED_PROXIES_VARIABLE))))?,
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
    let mut rows = vec![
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
    ];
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
    rows.extend([
        (
            name(BIND_ADDR_VARIABLE),
            "Socket address to listen on (required)",
        ),
        (
            name(TRUSTED_PROXIES_VARIABLE),
            "Reverse proxies whose X-Forwarded-For is believed (none when unset)",
        ),
        (name(LOG_VARIABLE), "Log filter for stderr (required)"),
    ]);
    let width = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    let mut text = format!(
        "{} on Trio\n\nUsage: <program> <command>\n\nCommands:\n  serve       Serve the application behind the hardened core\n  help        Show this help\n  --version   Show the version\n\nConfiguration comes from the environment:\n",
        profile.name()
    );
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
/// through `read`: `serve`, `help`, or `--version`.
pub fn run<P: Profile + ?Sized>(
    profile: &P,
    arguments: &[String],
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> ExitCode {
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => match serve(profile, read) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}: {error}", profile.name());
                ExitCode::FAILURE
            }
        },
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

/// Serves the profile's application behind the hardened core until Ctrl-C, configured
/// through `read`.
pub fn serve<P: Profile + ?Sized>(
    profile: &P,
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> io::Result<()> {
    // Refuse before starting anything: a profile that does not hold together, or a
    // configuration without an issuer or the storage, serves nobody.
    validate(profile).map_err(invalid)?;
    let config = Config::from_variables(profile.env_prefix(), &profile.storage(), read)?;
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
        .block_on(run_service(profile, config, read))
}

async fn run_service<P: Profile + ?Sized>(
    profile: &P,
    config: Config,
    read: &dyn Fn(&str) -> io::Result<Option<String>>,
) -> io::Result<()> {
    let filter = EnvFilter::try_new(&config.log).map_err(|error| invalid(error.to_string()))?;
    // A subscriber an embedding application set earlier keeps the log.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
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
    let oidc = OidcConfig::from_variables(profile.env_prefix(), read)?;
    let store = config.storage.open(&profile.storage()).await?;
    let assembly = Assembly::new(store, oidc, bound);
    let app = profile
        .assemble(&assembly)
        .await
        .map_err(|message| {
            io::Error::other(format!("the application was not assembled: {message}"))
        })?
        .trusted_proxies(config.trusted_proxies);
    let Assembly { store, oidc, .. } = assembly;
    let router = hardened(profile, app, store, oidc)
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
