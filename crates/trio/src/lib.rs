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
//! A module's handlers take the [`Store`] as an extractor to reach the schema the
//! module brings, the [`Actor`](trio_core::Actor) to know who is acting, and the
//! [`Audit`] to record what they change; a change and its audit record share one
//! transaction:
//!
//! ```no_run
//! use std::process::ExitCode;
//!
//! use axum::{Router, http::StatusCode, routing::post};
//! use trio::{AuditPolicy, GuardPolicy, Profile, ServicePolicy, SessionPolicy};
//! use trio_audit::Audit;
//! use trio_core::{Actor, ApiError, App, ClientAddress, Module, Status, Store};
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
//!     store: Store,
//!     audit: Audit,
//!     actor: Actor,
//!     ClientAddress(address): ClientAddress,
//! ) -> Result<StatusCode, ApiError> {
//!     let storage = |error: trio_core::sqlx::Error| ApiError::storage(&error);
//!     let mut transaction = store.pool().begin().await.map_err(storage)?;
//!     trio_core::sqlx::query("INSERT INTO greetings.greetings (text) VALUES ('hello')")
//!         .execute(&mut *transaction)
//!         .await
//!         .map_err(storage)?;
//!     let change = trio_audit::Change {
//!         action: "greetings.send",
//!         target: None,
//!         detail: serde_json::json!({}),
//!     };
//!     audit
//!         .record(&mut transaction, &actor, address, change)
//!         .await
//!         .map_err(storage)?;
//!     transaction.commit().await.map_err(storage)?;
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
//!     fn app(&self) -> App {
//!         App::new()
//!             .module(GREETINGS, Router::new().route("/", post(send)))
//!             .storage("greetings", "CREATE TABLE greetings (text text NOT NULL);")
//!     }
//!
//!     // Every policy value is the application's own choice; Trio offers none.
//!     fn audit_policy(&self) -> AuditPolicy {
//!         todo!("choose the audit trail's size caps")
//!     }
//!
//!     fn session_policy(&self) -> SessionPolicy {
//!         todo!("choose how long sessions and sign-in attempts last")
//!     }
//!
//!     fn guard_policy(&self) -> GuardPolicy {
//!         todo!("choose whether request limits and module switches are on")
//!     }
//!
//!     fn service_policy(&self) -> ServicePolicy {
//!         todo!("choose the largest request body and how database connections are kept")
//!     }
//! }
//!
//! fn main() -> ExitCode {
//!     trio::main(Greeter)
//! }
//! ```
//!
//! `serve` reads its configuration from environment variables named after the
//! profile's prefix and refuses to start without an OpenID Connect issuer or a
//! database: Trio serves nobody who has not signed in, in development too.

use std::{io, net::SocketAddr, process::ExitCode, str::FromStr};

use axum::{Router, extract::DefaultBodyLimit};
use sqlx::postgres::PgConnectOptions;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use trio_audit::Audit;
use trio_core::{App, StartError, Store, TrustedProxies};

pub use trio_core::PoolPolicy;
use trio_guard::Guard;
use trio_identity::Identity;

pub use trio_audit::AuditPolicy;
pub use trio_guard::{GuardPolicy, LimitPolicy, SwitchPolicy};
pub use trio_identity::{
    ADMIN_GROUP_VARIABLE, CLIENT_ID_VARIABLE, CLIENT_SECRET_VARIABLE, ISSUER_VARIABLE, OidcConfig,
    PUBLIC_URL_VARIABLE, SessionPolicy, variable_name,
};

/// An application built on Trio: its name, where its configuration comes from, its
/// modules, and every policy value the hardened core keeps to.
///
/// The policy methods have no default bodies: Trio holds no policy values, so an
/// application states each of its own.
pub trait Profile {
    /// The application's name, shown in the banner, the help, and the log.
    fn name(&self) -> &str;

    /// The prefix of the application's environment variables, such as `ACME` for
    /// `ACME_DATABASE_URL`: an uppercase ASCII letter, then uppercase ASCII letters,
    /// digits, and underscores.
    fn env_prefix(&self) -> &str;

    /// The application's modules, served behind the hardened core.
    fn app(&self) -> App;

    /// The audit trail's size caps.
    fn audit_policy(&self) -> AuditPolicy;

    /// How long sessions and sign-in attempts last, and how the provider is used.
    fn session_policy(&self) -> SessionPolicy;

    /// Whether request limits and module switches are on, and their values.
    fn guard_policy(&self) -> GuardPolicy;

    /// The largest request body, and how database connections are kept.
    fn service_policy(&self) -> ServicePolicy;
}

/// How the service takes requests and keeps its database connections. Both cannot be
/// off, so every value is required; Trio holds no values of its own and has no
/// defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePolicy {
    /// The largest request body a handler reads, in bytes; a larger one answers 413.
    /// At least one.
    pub max_request_body_bytes: usize,
    /// How the database connections are kept.
    pub database: PoolPolicy,
}

impl ServicePolicy {
    /// Checks that the values hold together. Run before the service starts, so a
    /// policy that does not hold together stops the start.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.max_request_body_bytes == 0 {
            problems.push("max_request_body_bytes must be at least 1".to_owned());
        }
        if let Err(problem) = self.database.validate() {
            problems.push(format!("database: {problem}"));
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
/// `_`. Required.
pub const DATABASE_URL_VARIABLE: &str = "DATABASE_URL";
/// The variable holding the most database connections the application opens, at least
/// 1, after the profile's prefix and `_`. Required.
pub const DATABASE_MAX_CONNECTIONS_VARIABLE: &str = "DATABASE_MAX_CONNECTIONS";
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
/// policies holds together, and the audit trail's caps leave room for the events sign-in
/// and the guard record. [`hardened`] runs it before anything starts.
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
    let audit = profile.audit_policy();
    let guard = profile.guard_policy();
    for checked in [
        audit.validate(),
        profile.session_policy().validate(),
        guard.validate(),
        profile.service_policy().validate(),
        SessionPolicy::audit_room(&audit),
        guard.audit_room(&audit),
    ] {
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

/// Composes the hardened core around `app`, keeping to the profile's policies, and
/// starts it on `store`. Every request carries the store and the audit trail, so the
/// modules' handlers take them as extractors.
///
/// The profile is checked first; a profile that does not hold together stops the
/// start before anything touches the database. Schemas are applied in the order
/// `trio_identity`, `trio_audit`, `trio_guard`, then the modules' schemas in catalog
/// order. Requests meet the layers from the outermost inward: guard limits, identity
/// authentication, guard admission, guard switches, and audit refusals. A handler reads
/// at most the profile's largest request body.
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
    let audit = Audit::new(store.clone(), profile.audit_policy()).map_err(refused("audit"))?;
    let identity = Identity::new(store.clone(), oidc, audit.clone(), profile.session_policy())
        .map_err(refused("identity"))?;
    let guard = Guard::new(store.clone(), audit.clone(), profile.guard_policy())
        .map_err(refused("guard"))?;
    let router = app
        .component(identity)
        .component(audit)
        .component(guard)
        .start(&store)
        .await?;
    Ok(router.layer(DefaultBodyLimit::max(
        profile.service_policy().max_request_body_bytes,
    )))
}

/// How the service is run, read from the environment variables named after the
/// profile's prefix.
#[derive(Clone, Debug)]
pub struct Config {
    /// The socket address to listen on.
    pub bind: SocketAddr,
    /// The PostgreSQL database.
    pub database: PgConnectOptions,
    /// The most database connections to open.
    pub database_max_connections: u32,
    /// The reverse proxies whose `X-Forwarded-For` header is believed.
    pub trusted_proxies: TrustedProxies,
    /// The log filter.
    pub log: String,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Config {
    /// Reads the configuration through `read`, which returns a variable's value by its
    /// full name, or `None` when it is not set. The OpenID Connect issuer is checked
    /// first: nobody is served without signing in, so nothing else matters without it.
    pub fn from_variables(
        prefix: &str,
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
        let url = read(DATABASE_URL_VARIABLE)?.ok_or_else(|| {
            invalid(format!(
                "set {} to the PostgreSQL database the application keeps its records in",
                name(DATABASE_URL_VARIABLE)
            ))
        })?;
        // The parser's message could repeat the URL and its password, so it is not shown.
        let database = PgConnectOptions::from_str(&url).map_err(|_| {
            invalid(format!(
                "{} is not a PostgreSQL URL such as \
                 postgres://user:password@host:5432/database",
                name(DATABASE_URL_VARIABLE)
            ))
        })?;
        let database_max_connections = read(DATABASE_MAX_CONNECTIONS_VARIABLE)?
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
            database,
            database_max_connections,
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
    let rows = [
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
        (name(DATABASE_URL_VARIABLE), "PostgreSQL URL (required)"),
        (
            name(DATABASE_MAX_CONNECTIONS_VARIABLE),
            "Database pool size, at least 1 (required)",
        ),
        (
            name(BIND_ADDR_VARIABLE),
            "Socket address to listen on (required)",
        ),
        (
            name(TRUSTED_PROXIES_VARIABLE),
            "Reverse proxies whose X-Forwarded-For is believed (none when unset)",
        ),
        (name(LOG_VARIABLE), "Log filter for stderr (required)"),
    ];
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
    // configuration without an issuer or a database, serves nobody.
    validate(profile).map_err(invalid)?;
    let config = Config::from_variables(profile.env_prefix(), read)?;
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
    let store = Store::connect(
        config.database,
        config.database_max_connections,
        &profile.service_policy().database,
    )
    .await
    .map_err(io::Error::other)?;
    let app = profile.app().trusted_proxies(config.trusted_proxies);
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
