//! Golden tests of a whole service, with the `testing` feature: test actors, requests
//! with and without a client address, the endpoint matrix, scripts, the normaliser, and
//! the committed files. The "greetings" module and every value here are made up for
//! these tests.

#![cfg(feature = "testing")]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, Request},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
};
use serde_json::{Value, json};
use trio::testing::golden::{
    Goldens, Matrix, Normaliser, Script, TestActor, acting, is_time, matrix, outcome, probe, send,
    send_json,
};
use trio_core::{
    ApiError, App, ClientAddress, Module, Payload, Reason, Status,
    endpoints::{self, Endpoint},
    testing::{Call, TestAdapter, TestAuthentication},
};

const GREETINGS: Module = Module {
    id: "greetings",
    name: "Greetings",
    summary: "Answers greetings.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/greetings"),
};

/// Who is visiting, as the application's own layers would insert it.
#[derive(Clone, Debug)]
struct Visitor(&'static str);

/// The application's own description of who may call an endpoint.
#[derive(Clone, Copy, Debug)]
enum Callers {
    Visitors,
}

/// The made-up registry; the deletion is listed first but sent last.
static ENDPOINTS: &[Endpoint<Callers>] = &[
    Endpoint::new(
        endpoints::Method::Delete,
        "/api/v1/greetings/{id}",
        &[],
        "greetings.close",
        Callers::Visitors,
        endpoints::Body::None,
    ),
    Endpoint::new(
        endpoints::Method::Get,
        "/api/v1/greetings",
        &[],
        "greetings.read",
        Callers::Visitors,
        endpoints::Body::None,
    ),
    Endpoint::new(
        endpoints::Method::Post,
        "/api/v1/greetings",
        &[],
        "greetings.send",
        Callers::Visitors,
        endpoints::Body::Json,
    ),
    Endpoint::new(
        endpoints::Method::Put,
        "/api/v1/greetings/{id}/card",
        &[],
        "greetings.card",
        Callers::Visitors,
        endpoints::Body::Bytes,
    ),
];

/// The visitor a request carries, or a refusal without one.
fn visitor(visitor: Option<Extension<Visitor>>) -> Result<Visitor, ApiError> {
    visitor
        .map(|Extension(visitor)| visitor)
        .ok_or_else(|| ApiError::refused(Reason::AdministratorsOnly))
}

/// The greetings routes, with full paths; a deletion closes them for good.
fn greetings() -> Router {
    let closed = Arc::new(AtomicBool::new(false));
    let read_closed = closed.clone();
    Router::new()
        .route(
            "/api/v1/greetings",
            get(move |extension: Option<Extension<Visitor>>| {
                let closed = read_closed.load(Ordering::SeqCst);
                async move {
                    let Visitor(name) = visitor(extension)?;
                    if closed {
                        return Ok(StatusCode::GONE.into_response());
                    }
                    Ok::<Response, ApiError>(format!("hello {name}").into_response())
                }
            })
            .post(
                |extension: Option<Extension<Visitor>>, Payload(_): Payload<Value>| async move {
                    visitor(extension)?;
                    Ok::<StatusCode, ApiError>(StatusCode::CREATED)
                },
            ),
        )
        .route(
            "/api/v1/greetings/{id}",
            delete(move |extension: Option<Extension<Visitor>>| async move {
                visitor(extension)?;
                closed.store(true, Ordering::SeqCst);
                Ok::<StatusCode, ApiError>(StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/api/v1/greetings/{id}/card",
            put(
                |extension: Option<Extension<Visitor>>, headers: HeaderMap| async move {
                    visitor(extension)?;
                    if headers.get(header::CONTENT_TYPE).is_none() {
                        return Ok(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                    }
                    Ok::<StatusCode, ApiError>(StatusCode::NO_CONTENT)
                },
            ),
        )
        .route(
            "/api/v1/greetings/peer",
            get(|request: Request| async move {
                match request.extensions().get::<ConnectInfo<SocketAddr>>() {
                    Some(ConnectInfo(peer)) => peer.to_string(),
                    None => "none".to_owned(),
                }
            }),
        )
}

fn guest() -> TestActor {
    TestActor::new("anonymous")
}

fn ada() -> TestActor {
    TestActor::new("ada").with(Visitor("ada"))
}

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 5150)
}

#[tokio::test]
async fn acting_inserts_the_actors_values() {
    let app = greetings();
    let reply = send_json(&app, &ada(), Method::GET, "/api/v1/greetings", None).await;
    assert_eq!(outcome(&reply), "200");
    assert_eq!(reply.body, json!("hello ada"));
    let reply = send_json(&app, &guest(), Method::GET, "/api/v1/greetings", None).await;
    assert_eq!(outcome(&reply), "403 trio.administrators_only");
    // `acting` is a router of its own, for calls a test builds itself.
    let reply = Call::get("/api/v1/greetings")
        .send(&acting(&app, &ada()))
        .await;
    assert_eq!(reply.body, json!("hello ada"));
    assert_eq!(ada().name(), "ada");
}

#[tokio::test]
async fn a_request_carries_a_client_address_only_from_an_actor_that_sets_one() {
    let app = greetings();
    let path = "/api/v1/greetings/peer";
    let reply = send_json(&app, &ada(), Method::GET, path, None).await;
    assert_eq!(reply.body, json!("none"));
    let reply = send(&app, &ada(), Method::GET, path, &[], Body::empty()).await;
    assert_eq!(reply.body, json!("none"));
    let reply = send_json(&app, &ada().from_address(peer()), Method::GET, path, None).await;
    assert_eq!(reply.body, json!("192.0.2.7:5150"));
}

#[tokio::test]
async fn the_started_service_resolves_the_client_address_of_an_actor_that_sets_one() {
    let routes = Router::new().route(
        "/address",
        get(|ClientAddress(address): ClientAddress| async move {
            address.map_or_else(|| "none".to_owned(), |address| address.to_string())
        }),
    );
    let (store, _adapter) = TestAdapter::store();
    let app = App::new()
        .module(GREETINGS, routes)
        .component(TestAuthentication)
        .start(&store)
        .await
        .expect("the service starts");
    let path = "/api/v1/greetings/address";
    let headers = [(header::AUTHORIZATION, "Test member:ada")];
    let reply = send(&app, &ada(), Method::GET, path, &headers, Body::empty()).await;
    assert_eq!(outcome(&reply), "200");
    assert_eq!(reply.body, json!("none"));
    let actor = ada().from_address(peer());
    let reply = send(&app, &actor, Method::GET, path, &headers, Body::empty()).await;
    assert_eq!(reply.body, json!("192.0.2.7"));
    let reply = send(&app, &actor, Method::GET, path, &[], Body::empty()).await;
    assert_eq!(outcome(&reply), "401 trio.unauthenticated");
}

#[tokio::test]
async fn the_matrix_sends_every_endpoint_as_every_actor() {
    let text = matrix(
        &greetings(),
        &Matrix {
            endpoints: ENDPOINTS,
            actors: &[guest(), ada()],
            preamble: "# greetings, as each actor\n",
            run_last: &["/api/v1/greetings/{id}"],
            filler: "x",
            name_width: 11,
        },
    )
    .await;
    // The body extractor refuses the malformed probe before the handler looks for a
    // visitor, so both actors read 400 there.
    assert_eq!(
        text,
        "# greetings, as each actor\n\
         \n\
         DELETE /api/v1/greetings/{id}\n\
         \x20 anonymous  403 trio.administrators_only\n\
         \x20 ada        204\n\
         \n\
         GET /api/v1/greetings\n\
         \x20 anonymous  403 trio.administrators_only\n\
         \x20 ada        200\n\
         \n\
         POST /api/v1/greetings\n\
         \x20 anonymous  400 trio.invalid_body\n\
         \x20 ada        400 trio.invalid_body\n\
         \n\
         PUT /api/v1/greetings/{id}/card\n\
         \x20 anonymous  403 trio.administrators_only\n\
         \x20 ada        204\n"
    );
    // Without `run_last`, the deletion is sent first and the greetings are gone.
    let text = matrix(
        &greetings(),
        &Matrix {
            endpoints: &ENDPOINTS[..2],
            actors: &[ada()],
            preamble: "",
            run_last: &[],
            filler: "x",
            name_width: 4,
        },
    )
    .await;
    assert_eq!(
        text,
        "\nDELETE /api/v1/greetings/{id}\n  ada 204\n\nGET /api/v1/greetings\n  ada 410\n"
    );
}

#[tokio::test]
async fn a_probe_fits_the_endpoints_body() {
    async fn read(body: Body) -> Vec<u8> {
        to_bytes(body, usize::MAX).await.unwrap().to_vec()
    }
    let (method, path, headers, body) = probe(&ENDPOINTS[0], "filler");
    assert_eq!(method, Method::DELETE);
    assert_eq!(path, "/api/v1/greetings/filler");
    assert!(headers.is_empty());
    assert!(read(body).await.is_empty());
    let (method, path, headers, body) = probe(&ENDPOINTS[2], "filler");
    assert_eq!((method, path.as_str()), (Method::POST, "/api/v1/greetings"));
    assert_eq!(headers, [(header::CONTENT_TYPE, "application/json")]);
    assert_eq!(read(body).await, b"{not json");
    let (method, path, headers, body) = probe(&ENDPOINTS[3], "filler");
    assert_eq!(
        (method, path.as_str()),
        (Method::PUT, "/api/v1/greetings/filler/card")
    );
    assert_eq!(headers, [(header::CONTENT_TYPE, "text/plain")]);
    assert!(read(body).await.is_empty());
}

#[tokio::test]
async fn a_script_records_headings_lines_and_steps() {
    let app = greetings();
    let mut script = Script::default();
    script.heading("signed out");
    let reply = script
        .step(&app, &guest(), Method::GET, "/api/v1/greetings", None)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    script.heading("visiting");
    script.line("ada sends a greeting");
    script
        .step(
            &app,
            &ada(),
            Method::POST,
            "/api/v1/greetings",
            Some(json!({"text": "hi"})),
        )
        .await;
    script
        .step(&app, &ada(), Method::POST, "/api/v1/greetings", None)
        .await;
    assert_eq!(
        script.text(),
        "## signed out\n\
         GET /api/v1/greetings as anonymous -> 403 trio.administrators_only\n\
         \n\
         ## visiting\n\
         ada sends a greeting\n\
         POST /api/v1/greetings as ada -> 201\n\
         POST /api/v1/greetings as ada -> 415 trio.unsupported_media_type\n"
    );
}

#[test]
fn the_normaliser_replaces_what_changes_between_runs() {
    let normaliser = Normaliser::new()
        .times("<time>")
        .today("2031-04-05", "<today>")
        .key("id", "<id>");
    let value = json!({
        "id": {"nested": "2031-04-05T06:07:08Z"},
        "sent": "2031-04-05 06:07",
        "day": "2031-04-05",
        "other_day": "2031-04-06",
        "items": [
            {"id": 7, "at": "2031-04-05T06:07:08Z", "count": 3},
            ["2031-04-05", "hello", null, true],
        ],
    });
    assert_eq!(
        normaliser.normalise(&value),
        json!({
            "id": "<id>",
            "sent": "<time>",
            "day": "<today>",
            "other_day": "2031-04-06",
            "items": [
                {"id": "<id>", "at": "<time>", "count": 3},
                ["<today>", "hello", null, true],
            ],
        })
    );
    // The time check comes before today: a time today reads as a time.
    let normaliser = Normaliser::new()
        .times("<time>")
        .today("2031-04-05 06:07", "<today>");
    assert_eq!(
        normaliser.normalise(&json!("2031-04-05 06:07")),
        json!("<time>")
    );
    assert_eq!(Normaliser::new().normalise(&value), value);
    assert!(is_time("2031-04-05T06:07"));
    assert!(!is_time("05/04/2031 06:07"));
}

/// A fresh directory under the system's temporary directory.
fn temporary_directory() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "trio-goldens-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&directory);
    directory
}

#[test]
fn goldens_are_written_when_updating_and_compared_otherwise() {
    let directory = temporary_directory();
    let goldens = Goldens::new(&directory, "GREETINGS_UPDATE_GOLDEN");
    goldens
        .clone()
        .updating(true)
        .check("greetings.txt", "one\ntwo\n");
    assert_eq!(
        std::fs::read_to_string(directory.join("greetings.txt")).unwrap(),
        "one\ntwo\n"
    );
    goldens.updating(false).check("greetings.txt", "one\ntwo\n");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_golden_that_differs_panics_at_its_first_different_line() {
    let directory = temporary_directory();
    let goldens = Goldens::new(&directory, "GREETINGS_UPDATE_GOLDEN");
    goldens
        .clone()
        .updating(true)
        .check("greetings.txt", "one\ntwo\nthree\n");
    let panic = std::panic::catch_unwind(|| {
        goldens
            .updating(false)
            .check("greetings.txt", "one\nTWO\nthree\n");
    });
    std::fs::remove_dir_all(&directory).unwrap();
    let panic = panic.expect_err("a golden that differs panics");
    let message = panic
        .downcast_ref::<String>()
        .expect("the panic message is a String");
    assert!(message.contains("at line 2"), "{message}");
}

#[test]
fn a_failed_comparison_names_the_variable_and_shows_both_texts() {
    let directory = temporary_directory();
    let goldens = Goldens::new(&directory, "GREETINGS_UPDATE_GOLDEN");
    goldens
        .clone()
        .updating(true)
        .check("greetings.txt", "one\ntwo\n");
    let panic = std::panic::catch_unwind(|| {
        goldens
            .clone()
            .updating(false)
            .check("greetings.txt", "one\nthree\n");
    })
    .unwrap_err();
    let message = panic.downcast_ref::<String>().unwrap();
    assert_eq!(
        message,
        &format!(
            "the service's behaviour differs from greetings.txt in {} at line 2; if the \
             change is intended, run the test with GREETINGS_UPDATE_GOLDEN=1 and review the \
             diff\n--- committed\none\ntwo\n--- rendered\none\nthree\n",
            directory.display()
        )
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
