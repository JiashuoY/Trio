//! Test support, with the `testing` feature: a fresh PostgreSQL database per test,
//! actors, an authenticator that trusts a test header, and a request builder.
//!
//! Tests that need PostgreSQL read the server from `TRIO_TEST_DATABASE_URL`, an account
//! allowed to create databases, and panic when it is not set: they are never skipped
//! quietly.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process,
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use sqlx::{
    AssertSqlSafe, Connection, PgConnection,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tower::ServiceExt;

use crate::{
    actor::{Actor, ActorKind, Role},
    app::{Catalog, is_public},
    component::{Component, Stage},
    error::ApiError,
    storage::Store,
};

/// The variable naming the PostgreSQL server tests create their databases on, such as
/// `postgres://trio:trio@127.0.0.1:5432/postgres`.
pub const TEST_DATABASE_URL_VARIABLE: &str = "TRIO_TEST_DATABASE_URL";

static NEXT_DATABASE: AtomicUsize = AtomicUsize::new(0);

/// A database that exists for the lifetime of one test, dropped when it is.
pub struct TestDatabase {
    server: PgConnectOptions,
    name: String,
}

impl TestDatabase {
    /// Creates an empty database named after the process and a counter.
    pub async fn new() -> Self {
        let url = std::env::var(TEST_DATABASE_URL_VARIABLE).unwrap_or_else(|_| {
            panic!(
                "set {TEST_DATABASE_URL_VARIABLE} to a PostgreSQL URL whose account can create \
                 databases, for example postgres://trio:trio@127.0.0.1:5432/postgres"
            )
        });
        let server = PgConnectOptions::from_str(&url)
            .unwrap_or_else(|error| panic!("{TEST_DATABASE_URL_VARIABLE} is invalid: {error}"));
        let name = format!(
            "trio_test_{}_{}",
            process::id(),
            NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
        );
        let mut connection = PgConnection::connect_with(&server)
            .await
            .expect("connect to the test database server");
        sqlx::query(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
        )))
        .execute(&mut connection)
        .await
        .expect("remove a stale test database");
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut connection)
            .await
            .expect("create a test database");
        let _ = connection.close().await;
        Self { server, name }
    }

    /// How to connect to the database.
    pub fn options(&self) -> PgConnectOptions {
        self.server.clone().database(&self.name)
    }

    /// A new pool of five connections and no schemas applied, as a freshly restarted
    /// process would have.
    pub async fn store(&self) -> Store {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(self.options())
            .await
            .expect("connect to the test database");
        Store::from_pool(pool)
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let server = self.server.clone();
        let name = self.name.clone();
        // The test's runtime may be the one dropping this value, so drop the database
        // from a separate thread with its own runtime.
        let result = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build a cleanup runtime")
                .block_on(async move {
                    let mut connection = PgConnection::connect_with(&server).await?;
                    sqlx::query(AssertSqlSafe(format!(
                        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                    )))
                    .execute(&mut connection)
                    .await?;
                    connection.close().await
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) && !thread::panicking() {
            eprintln!("could not drop test database {}", self.name);
        }
    }
}

/// A person with this ID and role, named after the ID, in no groups.
pub fn person(id: &str, role: Role) -> Actor {
    Actor {
        id: id.to_owned(),
        kind: ActorKind::Person,
        name: id.to_owned(),
        role,
        groups: Vec::new(),
    }
}

/// An administrator with this ID.
pub fn administrator(id: &str) -> Actor {
    person(id, Role::Administrator)
}

/// A member with this ID.
pub fn member(id: &str) -> Actor {
    person(id, Role::Member)
}

/// A service account with this client ID.
pub fn service(client_id: &str) -> Actor {
    Actor {
        id: format!("service:{client_id}"),
        kind: ActorKind::Service,
        name: client_id.to_owned(),
        role: Role::Member,
        groups: Vec::new(),
    }
}

/// The router with every request acting as `actor`, inserted as the outermost layer.
pub fn act_as(router: Router, actor: Actor) -> Router {
    router.layer(Extension(actor))
}

/// A component that authenticates requests by trusting the header
/// `Authorization: Test <role>:<id>`, where the role is `administrator`, `member`, or
/// `service`. Any other `Authorization` value answers 401 `access_token_invalid`; a
/// request without one acts as nobody and answers 401 `unauthenticated` unless its path
/// is public. It lets tests run the real [`crate::App::start`] composition without an
/// identity provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestAuthentication;

impl Component for TestAuthentication {
    fn name(&self) -> &'static str {
        "test-authentication"
    }

    fn stages(&self) -> &'static [Stage] {
        &[Stage::Authentication]
    }

    fn wrap(&self, stage: Stage, router: Router, _catalog: Catalog) -> Router {
        match stage {
            Stage::Authentication => router.layer(middleware::from_fn(test_authenticate)),
            _ => router,
        }
    }
}

/// The actor a `Test <role>:<id>` authorization value names.
fn test_actor(value: &str) -> Option<Actor> {
    let (role, id) = value.strip_prefix("Test ")?.split_once(':')?;
    if id.is_empty() {
        return None;
    }
    match role {
        "administrator" => Some(administrator(id)),
        "member" => Some(member(id)),
        "service" => Some(service(id)),
        _ => None,
    }
}

async fn test_authenticate(mut request: Request, next: Next) -> Response {
    if let Some(value) = request.headers().get(header::AUTHORIZATION) {
        let Some(actor) = value.to_str().ok().and_then(test_actor) else {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "access_token_invalid",
                "The access token is not valid.",
            )
            .into_response();
        };
        request.extensions_mut().insert(actor);
    } else if !is_public(request.uri().path()) {
        return ApiError::unauthenticated().into_response();
    }
    next.run(request).await
}

/// A request for a test to send through a router.
#[derive(Debug)]
pub struct Call {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Option<Value>,
    from: IpAddr,
}

impl Call {
    /// A request with this method and path, from 127.0.0.1.
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: HeaderMap::new(),
            body: None,
            from: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }

    /// A GET request.
    pub fn get(path: impl Into<String>) -> Self {
        Self::new(Method::GET, path)
    }

    /// Adds a header, keeping earlier ones with the same name.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.append(
            HeaderName::from_str(name).expect("a valid header name"),
            HeaderValue::from_str(value).expect("a valid header value"),
        );
        self
    }

    /// Sends this JSON body with `Content-Type: application/json`.
    pub fn json(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    /// Sends the request from this client address.
    pub fn from(mut self, address: IpAddr) -> Self {
        self.from = address;
        self
    }

    /// Sends the request and reads the whole reply.
    pub async fn send(self, router: &Router) -> Reply {
        let mut request = axum::http::Request::builder()
            .method(self.method)
            .uri(&self.path);
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        let body = match self.body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let mut request = request.body(body).expect("a valid request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(self.from, 40000)));
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("routers never fail");
        Reply::read(response).await
    }
}

/// A reply as a test sees it.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body as JSON; a body that is not JSON becomes a JSON string.
    pub body: Value,
}

impl Reply {
    /// Reads a response whole.
    pub async fn read(response: Response) -> Self {
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a readable body");
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Self {
            status,
            headers,
            body,
        }
    }

    /// The error code of an error reply.
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or_default()
    }

    /// The `Location` header.
    pub fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    /// The whole `Set-Cookie` header for the cookie `name`, if the reply sets it.
    pub fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| {
                value
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == name)
            })
            .map(str::to_owned)
    }

    /// The value the reply sets for the cookie `name`; empty when it clears it.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.set_cookie(name).map(|value| {
            value
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .map(|(_, value)| value.to_owned())
                .unwrap_or_default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authorization_names_an_actor() {
        assert_eq!(
            test_actor("Test administrator:ada"),
            Some(administrator("ada"))
        );
        assert_eq!(test_actor("Test member:ben"), Some(member("ben")));
        assert_eq!(
            test_actor("Test service:robot").unwrap().id,
            "service:robot"
        );
        for bad in ["Test owner:ada", "Test member:", "Bearer x", "Test member"] {
            assert_eq!(test_actor(bad), None, "{bad}");
        }
    }
}
