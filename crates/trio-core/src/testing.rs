//! Test support, with the `testing` feature: a storage adapter that keeps nothing,
//! actors, an authenticator that trusts a test header, and a request builder.
//!
//! The adapters' own crates bring test support for real storage.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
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
use tower::ServiceExt;

use crate::{
    actor::{Actor, ActorKind, Role},
    app::{Catalog, is_public},
    component::{Component, Stage},
    error::ApiError,
    reason::Reason,
    storage::{Adapter, Schema, StorageError, StorageFuture, Store, Transaction},
};

/// A storage adapter for tests of the application's composition: it remembers the
/// schemas it was asked to prepare or reset and keeps no records. It can be made
/// unavailable, as storage that cannot be reached. Clones share what they remember.
#[derive(Clone, Debug, Default)]
pub struct TestAdapter {
    applied: Arc<Mutex<Vec<String>>>,
    resets: Arc<Mutex<Vec<Vec<String>>>>,
    unavailable: Arc<AtomicBool>,
}

impl TestAdapter {
    /// A store kept by a new adapter, and the adapter to look into.
    pub fn store() -> (Store, TestAdapter) {
        let adapter = TestAdapter::default();
        (Store::new(adapter.clone()), adapter)
    }

    /// The names of the schemas prepared so far, in order.
    pub fn applied(&self) -> Vec<String> {
        self.applied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The names of the schemas each reset so far was given, one list per reset, in
    /// order.
    pub fn resets(&self) -> Vec<Vec<String>> {
        self.resets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Makes the adapter unavailable, or available again: while it is unavailable, every
    /// transaction it is asked to begin fails.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::SeqCst);
    }
}

/// Refuses `schemas`, as every adapter does, when Trio does not accept a name among
/// them.
fn invalid_name(schemas: &[Schema]) -> Result<(), StorageError> {
    match schemas
        .iter()
        .find(|schema| !crate::storage::valid_schema_name(&schema.name))
    {
        Some(schema) => Err(StorageError::InvalidName(schema.name.clone())),
        None => Ok(()),
    }
}

/// The names of `schemas`, in order.
fn names(schemas: &[Schema]) -> Vec<String> {
    schemas.iter().map(|schema| schema.name.clone()).collect()
}

/// A transaction of the [`TestAdapter`], which keeps nothing.
#[derive(Debug)]
pub struct TestTransaction;

impl Transaction for TestTransaction {
    fn commit(self: Box<Self>) -> StorageFuture<'static, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl Adapter for TestAdapter {
    fn name(&self) -> &'static str {
        "test"
    }

    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            self.check(schemas)?;
            self.applied
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(names(schemas));
            Ok(())
        })
    }

    /// Refuses a name Trio does not accept, as every adapter does.
    fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        invalid_name(schemas)
    }

    fn reset<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            invalid_name(schemas)?;
            if let Some(schema) = schemas
                .iter()
                .find(|schema| schema.name == "trio" || schema.name.starts_with("trio_"))
            {
                return Err(StorageError::Invalid(format!(
                    "schema {} holds Trio's own records, which a reset never drops",
                    schema.name
                )));
            }
            self.resets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(names(schemas));
            Ok(())
        })
    }

    fn begin(&self) -> StorageFuture<'_, Box<dyn Transaction>> {
        Box::pin(async {
            if self.unavailable.load(Ordering::SeqCst) {
                return Err(StorageError::failed("the test adapter is unavailable"));
            }
            Ok(Box::new(TestTransaction) as Box<dyn Transaction>)
        })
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
            return ApiError::refused(Reason::AccessTokenInvalid).into_response();
        };
        request.extensions_mut().insert(actor);
    } else if !is_public(request.uri().path()) {
        return ApiError::refused(Reason::Unauthenticated).into_response();
    }
    next.run(request).await
}

/// A request for a test to send through a router.
#[derive(Debug)]
pub struct Call {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Body,
    /// The content type of the body, when the call sets one.
    content_type: Option<&'static str>,
    /// The client address, kept as the request's `ConnectInfo`; none without one.
    from: Option<IpAddr>,
}

/// `text` encoded for a form body.
fn form_encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            b' ' => "+".to_owned(),
            other => format!("%{other:02X}"),
        })
        .collect()
}

impl Call {
    /// A request with this method and path, from 127.0.0.1, with an empty body.
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: HeaderMap::new(),
            body: Body::empty(),
            content_type: None,
            from: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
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
        self.body = Body::from(body.to_string());
        self.content_type = Some("application/json");
        self
    }

    /// Sends these fields as a form, with
    /// `Content-Type: application/x-www-form-urlencoded`.
    pub fn form(mut self, fields: &[(&str, &str)]) -> Self {
        let body = fields
            .iter()
            .map(|(name, value)| format!("{}={}", form_encoded(name), form_encoded(value)))
            .collect::<Vec<_>>()
            .join("&");
        self.body = Body::from(body);
        self.content_type = Some("application/x-www-form-urlencoded");
        self
    }

    /// Sends this body as it is, adding no `Content-Type`; set one with
    /// [`Call::header`] when the request needs it.
    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self.content_type = None;
        self
    }

    /// Sends the request from this client address.
    pub fn from(mut self, address: IpAddr) -> Self {
        self.from = Some(address);
        self
    }

    /// Sends the request with no client address: it carries no `ConnectInfo`, as when
    /// a test's router stands in for a whole service and no connection is made.
    pub fn without_client_address(mut self) -> Self {
        self.from = None;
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
        if let Some(content_type) = self.content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let mut request = request.body(self.body).expect("a valid request");
        if let Some(from) = self.from {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(from, 40000)));
        }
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
    /// The body as JSON. A body that is not JSON becomes a JSON string of its text, read
    /// as UTF-8 with any invalid sequence replaced, so an empty body reads as `""`.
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

    #[tokio::test]
    async fn a_call_without_a_client_address_carries_no_connect_info() {
        let router = Router::new().route(
            "/peer",
            axum::routing::get(|request: Request| async move {
                match request.extensions().get::<ConnectInfo<SocketAddr>>() {
                    Some(ConnectInfo(peer)) => peer.to_string(),
                    None => "none".to_owned(),
                }
            }),
        );
        let reply = Call::get("/peer").send(&router).await;
        assert_eq!(reply.body, Value::String("127.0.0.1:40000".to_owned()));
        let reply = Call::get("/peer")
            .without_client_address()
            .send(&router)
            .await;
        assert_eq!(reply.body, Value::String("none".to_owned()));
        let reply = Call::get("/peer")
            .without_client_address()
            .from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)))
            .send(&router)
            .await;
        assert_eq!(reply.body, Value::String("192.0.2.4:40000".to_owned()));
    }

    #[tokio::test]
    async fn a_raw_body_is_sent_as_it_is() {
        let router = Router::new().route(
            "/echo",
            axum::routing::post(|headers: HeaderMap, body: String| async move {
                let content_type = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("none")
                    .to_owned();
                format!("{content_type} {body}")
            }),
        );
        let reply = Call::new(Method::POST, "/echo")
            .body(Body::from("{not json"))
            .send(&router)
            .await;
        assert_eq!(reply.body, Value::String("none {not json".to_owned()));
        let reply = Call::new(Method::POST, "/echo")
            .header("content-type", "text/plain")
            .body(Body::empty())
            .send(&router)
            .await;
        assert_eq!(reply.body, Value::String("text/plain ".to_owned()));
    }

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
