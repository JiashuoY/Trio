//! Who a request acts as.
//!
//! The component that authenticates requests inserts an [`Actor`] into the request's
//! extensions; handlers and later layers read it from there. Nothing else inserts one,
//! apart from the test helpers. Trio knows two roles: administrators, whom the identity
//! provider puts in a configured group, and members, everyone else. Applications add
//! their own authorization on top.

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts, OptionalFromRequestParts},
    http::{Extensions, HeaderMap, Method, header, request::Parts},
};
use serde::Serialize;

use crate::error::ApiError;

/// The cookie that holds a person's session token.
pub const SESSION_COOKIE: &str = "trio_session";

/// A signed-in person or a service account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Actor {
    /// A person's ID, or `service:<client_id>` for a service account.
    pub id: String,
    /// Whether this is a person or a program.
    pub kind: ActorKind,
    /// The name to show.
    pub name: String,
    /// What the actor may do in Trio itself.
    pub role: Role,
    /// The provider groups the person was in when they signed in, sorted. Empty for
    /// service accounts.
    pub groups: Vec<String>,
}

/// Whether an actor is a person or a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// A person who signed in.
    Person,
    /// A program with a registered client, sending bearer tokens.
    Service,
}

/// What an actor may do in Trio itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Manages sessions, service accounts, limits, and switches, and is never refused by
    /// a switch.
    Administrator,
    /// Everyone else.
    Member,
}

impl Actor {
    /// Whether the actor is an administrator.
    pub fn is_administrator(&self) -> bool {
        self.role == Role::Administrator
    }

    /// Refuses everyone but administrators with 403 `administrators_only`.
    pub fn require_administrator(&self) -> Result<(), ApiError> {
        if self.is_administrator() {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "administrators_only",
                "Only administrators may do this.",
            ))
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Actor>()
            .cloned()
            .ok_or_else(ApiError::unauthenticated)
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for Actor {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Actor>().cloned())
    }
}

/// The address of the client a request came from.
///
/// It is the TCP peer, unless the peer is one of the [`TrustedProxies`] the application
/// was started with: then it is the rightmost address in `X-Forwarded-For` that is not
/// a trusted proxy. [`App::start`](crate::App::start) resolves it once per request, so
/// the limits and the audit trail see the same address. `None` when the service runs
/// without connection information, as in tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddress(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddress {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(client_address(&parts.extensions)))
    }
}

/// The client address in a request's extensions, for middleware: the resolved
/// [`ClientAddress`], or else the TCP peer.
pub fn client_address(extensions: &Extensions) -> Option<IpAddr> {
    match extensions.get::<ClientAddress>() {
        Some(ClientAddress(address)) => *address,
        None => extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip().to_canonical()),
    }
}

/// A network of reverse proxies whose `X-Forwarded-For` header Trio believes, written
/// as an address (`10.0.0.7`) or a network in CIDR notation (`10.0.0.0/8`, `fd00::/8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedProxy {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxy {
    /// Whether `address` lies in this network.
    pub fn contains(&self, address: IpAddr) -> bool {
        let prefix = u32::from(self.prefix);
        match (self.network, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for TrustedProxy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let invalid = || format!("{text:?} is not an IP address or a network such as 10.0.0.0/8");
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let network = IpAddr::from_str(address)
            .map_err(|_| invalid())?
            .to_canonical();
        let longest = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => longest,
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= longest)
                .ok_or_else(invalid)?,
        };
        Ok(Self { network, prefix })
    }
}

/// The reverse proxies whose `X-Forwarded-For` header Trio believes. Empty by default:
/// the client address is then always the TCP peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(pub Vec<TrustedProxy>);

impl TrustedProxies {
    /// Whether `address` is a trusted proxy.
    pub fn contains(&self, address: IpAddr) -> bool {
        self.0.iter().any(|proxy| proxy.contains(address))
    }

    /// The client address of a request from `peer`. A peer that is no trusted proxy is
    /// the client. Otherwise the `X-Forwarded-For` entries are read from the right, and
    /// the first one that is no trusted proxy is the client; entries further left could
    /// have been written by the client itself. When every entry is a trusted proxy the
    /// leftmost is the client, and an entry that is not an address stops the reading at
    /// the proxy that passed it on.
    pub fn resolve(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        if !self.contains(client) {
            return client;
        }
        let entries: Vec<&str> = headers
            .get_all(X_FORWARDED_FOR)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .collect();
        for entry in entries.iter().rev() {
            let Ok(address) = IpAddr::from_str(entry.trim()) else {
                return client;
            };
            client = address.to_canonical();
            if !self.contains(client) {
                return client;
            }
        }
        client
    }
}

impl FromStr for TrustedProxies {
    type Err = String;

    /// A comma-separated list of addresses and networks; empty for none.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(TrustedProxy::from_str)
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

/// The header reverse proxies append the address they received a request from to.
pub const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Whether a request carries a credential: an `Authorization` header, or the session
/// cookie.
pub fn carries_credential(headers: &HeaderMap) -> bool {
    headers.contains_key(header::AUTHORIZATION) || cookie(headers, SESSION_COOKIE).is_some()
}

/// The path people sign in at. With local accounts, a `POST` there carries a password,
/// and a refused password counts against the client address like a refused credential.
pub const SIGN_IN_PATH: &str = "/auth/sign-in";

/// Whether a request tries a password: a `POST` to [`SIGN_IN_PATH`].
pub fn tries_password(method: &Method, path: &str) -> bool {
    method == Method::POST && path == SIGN_IN_PATH
}

/// The value of the cookie `name` in a request's `Cookie` headers.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn credentials_are_an_authorization_header_or_the_session_cookie() {
        let mut headers = HeaderMap::new();
        assert!(!carries_credential(&headers));
        headers.insert(header::COOKIE, HeaderValue::from_static("theme=dark"));
        assert!(!carries_credential(&headers));
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; trio_session=secret"),
        );
        assert!(carries_credential(&headers));
        assert_eq!(cookie(&headers, SESSION_COOKIE).as_deref(), Some("secret"));
        let mut bearer = HeaderMap::new();
        bearer.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        assert!(carries_credential(&bearer));
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_str(value).unwrap());
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn trusted_proxies_are_addresses_and_networks() {
        let proxies: TrustedProxies = "10.0.0.0/8, 192.168.1.7 ,fd00::/8".parse().unwrap();
        assert!(proxies.contains(ip("10.200.0.1")));
        assert!(proxies.contains(ip("::ffff:10.1.2.3")));
        assert!(proxies.contains(ip("192.168.1.7")));
        assert!(!proxies.contains(ip("192.168.1.8")));
        assert!(proxies.contains(ip("fd12::1")));
        assert!(!proxies.contains(ip("fe80::1")));
        assert!(!proxies.contains(ip("11.0.0.1")));
        assert_eq!(
            "".parse::<TrustedProxies>().unwrap(),
            TrustedProxies::default()
        );
        let everything: TrustedProxies = "0.0.0.0/0".parse().unwrap();
        assert!(everything.contains(ip("8.8.8.8")));
        for bad in [
            "10.0.0.0/33",
            "fd00::/129",
            "proxy",
            "10.0.0.0/",
            "10.0.0.0/x",
        ] {
            assert!(bad.parse::<TrustedProxies>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_client_is_the_rightmost_untrusted_forwarded_address() {
        let proxies: TrustedProxies = "10.0.0.0/8".parse().unwrap();
        let proxy = ip("10.0.0.1");
        // Without trusted proxies, or from an untrusted peer, the header is ignored.
        assert_eq!(
            TrustedProxies::default().resolve(proxy, &forwarded("203.0.113.9")),
            proxy
        );
        assert_eq!(
            proxies.resolve(ip("198.51.100.1"), &forwarded("203.0.113.9")),
            ip("198.51.100.1")
        );
        // The client cannot choose its address by writing the header itself.
        assert_eq!(
            proxies.resolve(proxy, &forwarded("1.1.1.1, 203.0.113.9, 10.0.0.2")),
            ip("203.0.113.9")
        );
        let mut two = forwarded("1.1.1.1");
        two.append(X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.9"));
        assert_eq!(proxies.resolve(proxy, &two), ip("203.0.113.9"));
        // Only proxies: the leftmost; no header: the proxy; garbage: the proxy before it.
        assert_eq!(
            proxies.resolve(proxy, &forwarded("10.0.0.3, 10.0.0.2")),
            ip("10.0.0.3")
        );
        assert_eq!(proxies.resolve(proxy, &HeaderMap::new()), proxy);
        assert_eq!(
            proxies.resolve(proxy, &forwarded("203.0.113.9, nonsense, 10.0.0.2")),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn the_resolved_address_takes_precedence_over_the_peer() {
        let mut extensions = Extensions::new();
        assert_eq!(client_address(&extensions), None);
        extensions.insert(ConnectInfo(SocketAddr::new(ip("::ffff:10.0.0.1"), 1)));
        assert_eq!(client_address(&extensions), Some(ip("10.0.0.1")));
        extensions.insert(ClientAddress(Some(ip("203.0.113.9"))));
        assert_eq!(client_address(&extensions), Some(ip("203.0.113.9")));
    }

    #[test]
    fn only_administrators_pass_the_administrator_check() {
        let mut actor = Actor {
            id: "ada".into(),
            kind: ActorKind::Person,
            name: "Ada".into(),
            role: Role::Administrator,
            groups: vec![],
        };
        assert!(actor.require_administrator().is_ok());
        actor.role = Role::Member;
        let refusal = actor.require_administrator().unwrap_err();
        assert_eq!(refusal.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(refusal.code, "administrators_only");
        assert_eq!(
            serde_json::to_value(&actor).unwrap()["role"],
            serde_json::json!("member")
        );
    }
}
