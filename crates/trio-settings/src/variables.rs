//! Trio's own variables, each after the profile's prefix and `_`.
//!
//! Trio reads a variable only when the profile's choices need it: the sign-in way's,
//! the storage adapter's, the address to listen on, the log filter, and, when the
//! profile believes reverse proxies, the trusted proxies. "Required" means the
//! application refuses to start without it whenever it reads it. Each kind, presence,
//! and secrecy is a fact of how Trio reads the variable, not policy. None is
//! [`Sealing::Release`]: a profile that wants one in every release says so in its own
//! release check.

use crate::{Kind, Presence, Sealing, Setting};

/// The PostgreSQL connection URL, with `Storage::Postgres`. A secret: it holds the
/// database password.
pub const DATABASE_URL: Setting = Setting {
    name: "DATABASE_URL",
    description: "PostgreSQL URL",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Secret,
};

/// The most database connections the application opens, with `Storage::Postgres`.
pub const DATABASE_MAX_CONNECTIONS: Setting = Setting {
    name: "DATABASE_MAX_CONNECTIONS",
    description: "Database pool size, at least 1",
    kind: Kind::WholeNumber {
        min: 1,
        max: u32::MAX as u64,
    },
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The file the records are kept in, with `Storage::Embedded`.
pub const DATABASE_FILE: Setting = Setting {
    name: "DATABASE_FILE",
    description: "File the records are kept in",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The socket address the application listens on.
pub const BIND_ADDR: Setting = Setting {
    name: "BIND_ADDR",
    description: "Socket address to listen on",
    kind: Kind::SocketAddress,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The tracing filter for the log on stderr.
pub const LOG: Setting = Setting {
    name: "LOG",
    description: "Log filter for stderr",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The reverse proxies whose `X-Forwarded-For` header is believed, when the profile
/// believes any.
pub const TRUSTED_PROXIES: Setting = Setting {
    name: "TRUSTED_PROXIES",
    description: "Reverse proxies whose X-Forwarded-For is believed",
    kind: Kind::Text,
    presence: Presence::Optional,
    sealing: Sealing::Allowed,
};

/// The OpenID Connect issuer people sign in through, with OpenID Connect.
pub const OIDC_ISSUER: Setting = Setting {
    name: "OIDC_ISSUER",
    description: "OpenID Connect issuer",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The application's client ID at the provider, with OpenID Connect.
pub const OIDC_CLIENT_ID: Setting = Setting {
    name: "OIDC_CLIENT_ID",
    description: "Client ID at the provider",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The application's client secret at the provider, with OpenID Connect. A secret.
pub const OIDC_CLIENT_SECRET: Setting = Setting {
    name: "OIDC_CLIENT_SECRET",
    description: "Client secret at the provider",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Secret,
};

/// The address people open the application at, with either way of signing in.
pub const PUBLIC_URL: Setting = Setting {
    name: "PUBLIC_URL",
    description: "Address people open the application at",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// The provider group whose members are administrators, with OpenID Connect.
pub const ADMIN_GROUP: Setting = Setting {
    name: "ADMIN_GROUP",
    description: "Provider group of administrators",
    kind: Kind::Text,
    presence: Presence::Required,
    sealing: Sealing::Allowed,
};

/// Every variable Trio reads, whichever the profile's choices need.
pub const ALL: &[Setting] = &[
    DATABASE_URL,
    DATABASE_MAX_CONNECTIONS,
    DATABASE_FILE,
    BIND_ADDR,
    LOG,
    TRUSTED_PROXIES,
    OIDC_ISSUER,
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    PUBLIC_URL,
    ADMIN_GROUP,
];

/// Trio's own variable named `name`, after the prefix and `_`.
pub(crate) fn find(name: &str) -> Option<&'static Setting> {
    ALL.iter().find(|setting| setting.name == name)
}
