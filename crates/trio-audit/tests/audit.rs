//! The audit trail: recording in the caller's transaction, the refusal layer and the
//! administrators' read endpoint, run through `App::start` on the embedded adapter.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use axum::{
    Json, Router,
    http::{Method, StatusCode},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy, Change, EVENTS_PATH, Refusal};
use trio_core::{
    Actor, ActorKind, ApiError, App, Catalog, ClientAddress, Component, Module, Reason, Role,
    Status, StorageError,
    testing::{Call, TestAuthentication, administrator, member, service},
};
use trio_embedded::{Embedded, EmbeddedPolicy};

/// Sends a call as an actor through [`TestAuthentication`].
trait Acting {
    fn acting(self, actor: &Actor) -> Self;
}

impl Acting for Call {
    fn acting(self, actor: &Actor) -> Self {
        let role = match (actor.kind, actor.role) {
            (ActorKind::Service, _) => "service",
            (ActorKind::Person, Role::Administrator) => "administrator",
            (ActorKind::Person, Role::Member) => "member",
        };
        let id = actor.id.strip_prefix("service:").unwrap_or(&actor.id);
        self.header("authorization", &format!("Test {role}:{id}"))
    }
}

const NOTES: Module = Module {
    id: "notes",
    name: "Notes",
    summary: "Keeps notes.",
    status: Status::Active,
    requirements: &[],
    requires: &[],
    api_prefix: Some("/api/v1/notes"),
};

/// A refusal body larger than any error envelope.
const HUGE: usize = 70_000;

const NOTES_TABLE: &str = "notes.notes";

/// Writes a note and its audit event in one transaction; `{"fail": true}` rolls both
/// back after recording.
async fn write_note(
    audit: Audit,
    actor: Actor,
    ClientAddress(address): ClientAddress,
    embedded: Embedded,
    Json(input): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let body = input["body"].as_str().unwrap_or("").to_owned();
    let mut transaction = embedded.write().await.map_err(ApiError::storage)?;
    let written = transaction
        .entries::<String>(NOTES_TABLE, "")
        .map_err(ApiError::storage)?
        .len();
    transaction
        .put(NOTES_TABLE, &format!("{written:06}"), &body)
        .map_err(ApiError::storage)?;
    audit
        .record(
            &mut transaction,
            &actor,
            address,
            Change {
                action: "notes.write",
                target: Some(&body),
                detail: json!({"length": body.len()}),
            },
        )
        .await
        .map_err(ApiError::storage)?;
    if input["fail"] == json!(true) {
        return Err(
            ApiError::keyed(StatusCode::CONFLICT, "note_rejected", "test.note_rejected")
                .with_message("The note was rejected."),
        );
    }
    transaction.commit().await.map_err(ApiError::storage)?;
    Ok((StatusCode::CREATED, Json(json!({"body": body}))))
}

fn locked() -> ApiError {
    ApiError::keyed(StatusCode::FORBIDDEN, "note_locked", "test.note_locked")
        .with_message("This note is locked.")
        .with("note", "first")
}

fn notes() -> Router {
    Router::new()
        .route("/", post(write_note))
        .route(
            "/locked",
            post(|| async { locked() })
                .get(|| async { locked() })
                .put(|| async { locked() })
                .delete(|| async { locked() }),
        )
        .route(
            "/plain",
            post(|| async { (StatusCode::FORBIDDEN, "no entry") }),
        )
        .route(
            "/huge",
            post(|| async { (StatusCode::FORBIDDEN, "x".repeat(HUGE)) }),
        )
        .route(
            "/bad",
            post(|| async {
                ApiError::keyed(StatusCode::BAD_REQUEST, "bad_note", "test.bad_note")
                    .with_message("The note is bad.")
            }),
        )
        .route(
            "/unauthorized",
            post(|| async { ApiError::refused(Reason::Unauthenticated) }),
        )
}

/// A component serving a public path that refuses, so that an anonymous request
/// reaches the refusal layer.
struct PublicRefusal;

impl Component for PublicRefusal {
    fn name(&self) -> &'static str {
        "public-refusal"
    }

    fn paths(&self) -> &'static [&'static str] {
        &["/auth/refuse"]
    }

    fn routes(&self, _catalog: Catalog) -> Router {
        Router::new().route("/auth/refuse", post(|| async { locked() }))
    }
}

async fn started() -> (Router, Embedded, Audit) {
    let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let store = embedded.store();
    let audit = Audit::new(
        store.clone(),
        Arc::new(embedded.clone()),
        AuditPolicy::for_tests(),
    )
    .unwrap();
    let router = App::new()
        .module(NOTES, notes())
        .embedded_tables("notes", &["notes"])
        .component(TestAuthentication)
        .component(PublicRefusal)
        .component(audit.clone())
        .start(&store)
        .await
        .expect("the application starts");
    (router, embedded, audit)
}

async fn count(store: &Embedded) -> usize {
    store.events().len()
}

async fn events(router: &Router, query: &str) -> Value {
    let reply = Call::new(Method::GET, format!("{EVENTS_PATH}{query}"))
        .acting(&administrator("root"))
        .send(router)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body
}

#[tokio::test]
async fn a_change_is_recorded_only_when_its_transaction_commits() {
    let (router, store, _audit) = started().await;
    let ada = member("ada");
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

    let reply = Call::new(Method::POST, "/api/v1/notes")
        .acting(&ada)
        .from(address)
        .json(json!({"body": "first", "fail": true}))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(count(&store).await, 0);

    let reply = Call::new(Method::POST, "/api/v1/notes")
        .acting(&ada)
        .from(address)
        .json(json!({"body": "second"}))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let listed = events(&router, "").await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    let event = &listed[0];
    assert_eq!(event["actor_id"], "ada");
    assert_eq!(event["actor_kind"], "person");
    assert_eq!(event["client_address"], "192.0.2.7");
    assert_eq!(event["action"], "notes.write");
    assert_eq!(event["target"], "second");
    assert_eq!(event["outcome"], "changed");
    assert_eq!(event["detail"], json!({"length": 6}));
    let occurred_at = event["occurred_at"].as_str().unwrap();
    assert_eq!(occurred_at.len(), "2026-01-02T03:04:05.678Z".len());
    assert!(occurred_at.ends_with('Z') && occurred_at.as_bytes()[10] == b'T');
    let notes: Vec<(String, String)> = store.read().unwrap().entries(NOTES_TABLE, "").unwrap();
    assert_eq!(notes, [("000000".to_owned(), "second".to_owned())]);
}

#[tokio::test]
async fn record_refuses_malformed_changes() {
    let (_router, store, audit) = started().await;
    let actor = service("billing-robot");
    let long = "a".repeat(201);
    let huge = json!({"text": "x".repeat(audit.policy().unwrap().max_detail_bytes)});
    for (action, detail) in [
        ("", json!({})),
        (long.as_str(), json!({})),
        ("notes.write\n", json!({})),
        ("notes.write", json!(["not", "an", "object"])),
        ("notes.write", json!(null)),
        ("notes.write", huge),
    ] {
        let mut transaction = store.write().await.unwrap();
        let error = audit
            .record(
                &mut transaction,
                &actor,
                None,
                Change {
                    action,
                    target: None,
                    detail,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, StorageError::Invalid(_)),
            "{action:?}: {error}"
        );
    }
    // The longest action and a multi-byte one at the limit are accepted.
    let mut transaction = store.write().await.unwrap();
    for action in ["a".repeat(200), "ä".repeat(200)] {
        audit
            .record(
                &mut transaction,
                &actor,
                None,
                Change {
                    action: &action,
                    target: Some("t"),
                    detail: json!({}),
                },
            )
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
    let events = store.events();
    let kinds: Vec<&Value> = events
        .iter()
        .map(|(_, event)| &event["actor_kind"])
        .collect();
    assert_eq!(kinds, ["service", "service"]);
    let ids: Vec<&Value> = events.iter().map(|(_, event)| &event["actor_id"]).collect();
    assert_eq!(ids, ["service:billing-robot", "service:billing-robot"]);
}

#[tokio::test]
async fn concurrent_records_all_land() {
    let (_router, store, audit) = started().await;
    let tasks: Vec<_> = (0..20)
        .map(|index| {
            let store = store.clone();
            let audit = audit.clone();
            tokio::spawn(async move {
                let mut transaction = store.write().await.unwrap();
                audit
                    .record(
                        &mut transaction,
                        &member(&format!("person-{index}")),
                        None,
                        Change {
                            action: "notes.write",
                            target: None,
                            detail: json!({"index": index}),
                        },
                    )
                    .await
                    .unwrap();
                transaction.commit().await.unwrap();
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(count(&store).await, 20);
}

#[tokio::test]
async fn the_layer_records_refused_changes() {
    let (router, store, _audit) = started().await;
    let ada = member("ada");

    let reply = Call::new(Method::POST, "/api/v1/notes/locked")
        .acting(&ada)
        .from(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // The body reaches the client unchanged.
    assert_eq!(
        reply.body,
        json!({"error": {
            "code": "note_locked",
            "key": "test.note_locked",
            "message": "This note is locked.",
            "parameters": {"note": "first"},
        }})
    );
    assert_eq!(reply.headers["content-type"], "application/json");

    for method in [Method::PUT, Method::DELETE] {
        let reply = Call::new(method, "/api/v1/notes/locked")
            .acting(&ada)
            .send(&router)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
    }

    let listed = events(&router, "").await;
    let actions: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            "DELETE /api/v1/notes/locked",
            "PUT /api/v1/notes/locked",
            "POST /api/v1/notes/locked",
        ]
    );
    let first = &listed[2];
    assert_eq!(first["outcome"], "refused");
    assert_eq!(first["actor_id"], "ada");
    assert_eq!(first["client_address"], "198.51.100.1");
    assert_eq!(first["target"], Value::Null);
    assert_eq!(
        first["detail"],
        json!({"code": "note_locked", "key": "test.note_locked", "message": "This note is locked."})
    );
    assert_eq!(count(&store).await, 3);
}

#[tokio::test]
async fn the_layer_ignores_reads_other_statuses_and_anonymous_requests() {
    let (router, store, _audit) = started().await;
    let ada = member("ada");

    let read = Call::new(Method::GET, "/api/v1/notes/locked")
        .acting(&ada)
        .send(&router)
        .await;
    assert_eq!(read.status, StatusCode::FORBIDDEN);
    for (path, status) in [
        ("/api/v1/notes/bad", StatusCode::BAD_REQUEST),
        ("/api/v1/notes/unauthorized", StatusCode::UNAUTHORIZED),
        ("/api/v1/notes/nowhere", StatusCode::NOT_FOUND),
    ] {
        let reply = Call::new(Method::POST, path)
            .acting(&ada)
            .send(&router)
            .await;
        assert_eq!(reply.status, status, "{path}");
    }
    let anonymous = Call::new(Method::POST, "/api/v1/notes/locked")
        .send(&router)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    // An anonymous request on a public path reaches the layer and is not recorded.
    let public = Call::new(Method::POST, "/auth/refuse").send(&router).await;
    assert_eq!(public.status, StatusCode::FORBIDDEN);
    assert_eq!(public.body["error"]["code"], "note_locked");
    // A member reading the trail is refused, and the refused read is not recorded.
    let reply = Call::new(Method::GET, EVENTS_PATH)
        .acting(&ada)
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(count(&store).await, 0);
}

#[tokio::test]
async fn the_layer_falls_back_for_refusals_without_an_envelope() {
    let (router, _store, _audit) = started().await;
    let ada = member("ada");

    let plain = Call::new(Method::POST, "/api/v1/notes/plain")
        .acting(&ada)
        .send(&router)
        .await;
    assert_eq!(plain.status, StatusCode::FORBIDDEN);
    assert_eq!(plain.body, json!("no entry"));

    let huge = Call::new(Method::POST, "/api/v1/notes/huge")
        .acting(&ada)
        .send(&router)
        .await;
    assert_eq!(huge.status, StatusCode::FORBIDDEN);
    assert_eq!(huge.body.as_str().unwrap().len(), HUGE);

    let listed = events(&router, "").await;
    for event in listed.as_array().unwrap() {
        assert_eq!(
            event["detail"],
            json!({"code": "forbidden", "message": "Refused."})
        );
    }
    assert_eq!(listed.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_failed_write_leaves_the_refusal_unchanged() {
    let (router, store, _audit) = started().await;
    store.break_storage();
    let reply = Call::new(Method::POST, "/api/v1/notes/locked")
        .acting(&member("ada"))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.body["error"]["code"], "note_locked");
    assert_eq!(reply.body["error"]["parameters"], json!({"note": "first"}));

    // Reading the trail now fails with the storage envelope.
    let reply = Call::new(Method::GET, EVENTS_PATH)
        .acting(&administrator("root"))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reply.body["error"]["code"], "storage_error");
}

#[tokio::test]
async fn long_paths_are_cut_to_the_action_limit() {
    let (router, _store, audit) = started().await;
    // A refusal at a long path, as a switch or handler would give it.
    let path = format!("/api/v1/notes/{}", "ü".repeat(300));
    let action = format!("POST {path}");
    audit
        .record_refusal(
            &member("ada"),
            None,
            Refusal {
                action: &action,
                target: Some("long"),
                code: "c",
                key: None,
                message: &"m".repeat(10_000),
            },
        )
        .await;
    let listed = events(&router, "").await;
    let recorded = listed[0]["action"].as_str().unwrap();
    assert_eq!(recorded.chars().count(), 200);
    assert!(action.starts_with(recorded));
    assert_eq!(listed[0]["target"], "long");
    // The message is cut to the longest that fits the policy's largest detail.
    let max_detail_bytes = AuditPolicy::for_tests().max_detail_bytes;
    let detail = &listed[0]["detail"];
    let kept = detail["message"].as_str().unwrap().len();
    assert!(kept < 10_000);
    assert!(trio_audit::detail_bytes(detail) <= max_detail_bytes);
    assert!(
        trio_audit::detail_bytes(&json!({"code": "c", "message": "m".repeat(kept + 1)}))
            > max_detail_bytes
    );
}

#[tokio::test]
async fn the_trail_is_for_administrators_and_filters() {
    let (router, store, audit) = started().await;

    // Anonymous callers are refused by authentication.
    let reply = Call::new(Method::GET, EVENTS_PATH).send(&router).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    // Members and services are refused.
    for actor in [member("ada"), service("robot")] {
        let reply = Call::new(Method::GET, EVENTS_PATH)
            .acting(&actor)
            .send(&router)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.body["error"]["code"], "administrators_only");
    }

    let mut transaction = store.write().await.unwrap();
    for (actor, action, target) in [
        (member("ada"), "notes.write", Some("one")),
        (member("bob"), "notes.write", Some("two")),
        (member("ada"), "notes.erase", Some("one")),
        (service("robot"), "notes.write", None),
    ] {
        audit
            .record(
                &mut transaction,
                &actor,
                None,
                Change {
                    action,
                    target,
                    detail: json!({}),
                },
            )
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
    audit
        .record_refusal(
            &member("ada"),
            None,
            Refusal {
                action: "POST /api/v1/notes/locked",
                target: None,
                code: "note_locked",
                key: None,
                message: "This note is locked.",
            },
        )
        .await;

    let positions = |listed: &Value| -> Vec<i64> {
        listed
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["position"].as_i64().unwrap())
            .collect()
    };
    let max = audit.policy().unwrap().events_per_read;
    let all = events(&router, "").await;
    let everything = positions(&all);
    assert_eq!(everything.len(), 5);
    assert!(everything.windows(2).all(|pair| pair[0] > pair[1]));
    let [fifth, fourth, third, second, first] = everything[..] else {
        unreachable!()
    };

    for (query, expected) in [
        ("?actor_id=ada", vec![fifth, third, first]),
        ("?actor_id=service:robot", vec![fourth]),
        ("?target=one", vec![third, first]),
        ("?action=notes.write", vec![fourth, second, first]),
        ("?outcome=refused", vec![fifth]),
        ("?outcome=changed&actor_id=ada", vec![third, first]),
        ("?limit=2", vec![fifth, fourth]),
        (&format!("?before={third}"), vec![second, first]),
        (&format!("?before={third}&limit=1"), vec![second]),
        ("?actor_id=nobody", vec![]),
        (&format!("?limit={max}"), everything.clone()),
    ] {
        assert_eq!(
            positions(&events(&router, query).await),
            expected,
            "{query}"
        );
    }

    for query in [
        "?limit=0",
        &format!("?limit={}", max + 1),
        "?limit=many",
        "?before=0",
        "?before=-3",
        "?outcome=maybe",
        "?person_id=ada",
    ] {
        let reply = Call::new(Method::GET, format!("{EVENTS_PATH}{query}"))
            .acting(&administrator("root"))
            .send(&router)
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(reply.body["error"]["code"], "invalid_query", "{query}");
    }
}

#[tokio::test]
async fn a_read_returns_at_most_the_events_per_read() {
    let (router, store, audit) = started().await;
    let max = audit.policy().unwrap().events_per_read;
    let mut transaction = store.write().await.unwrap();
    for index in 0..=max {
        audit
            .record(
                &mut transaction,
                &member("ada"),
                None,
                Change {
                    action: "notes.write",
                    target: None,
                    detail: json!({"index": index}),
                },
            )
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
    let all = events(&router, "").await;
    assert_eq!(all.as_array().unwrap().len(), max as usize);
    // The newest come first.
    assert_eq!(all[0]["detail"]["index"], json!(max));
    let reply = Call::new(Method::GET, format!("{EVENTS_PATH}?limit={}", max + 1))
        .acting(&administrator("root"))
        .send(&router)
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.body["error"]["parameters"]["max"], json!(max));
}

#[tokio::test]
async fn a_policy_that_does_not_hold_together_is_refused() {
    let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let broken = AuditPolicy {
        events_per_read: 0,
        ..AuditPolicy::for_tests()
    };
    let error = Audit::new(embedded.store(), Arc::new(embedded), broken)
        .err()
        .unwrap();
    assert!(error.contains("events_per_read"), "{error}");
}

#[tokio::test]
async fn with_the_trail_off_changes_go_through_and_nothing_is_kept() {
    let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
    let store = embedded.store();
    let audit = Audit::off();
    assert!(audit.policy().is_none());
    assert!(audit.store().is_none());
    let router = App::new()
        .module(NOTES, notes())
        .embedded_tables("notes", &["notes"])
        .component(TestAuthentication)
        .component(audit)
        .start(&store)
        .await
        .expect("the application starts");
    // Handlers record their changes the same way, and the change is kept.
    let written = Call::new(Method::POST, "/api/v1/notes")
        .acting(&member("ada"))
        .json(json!({"body": "first"}))
        .send(&router)
        .await;
    assert_eq!(written.status, StatusCode::CREATED, "{}", written.body);
    assert_eq!(embedded.records(NOTES_TABLE).len(), 1);
    // A refusal answers as before, and nothing is recorded anywhere.
    let refused = Call::new(Method::POST, "/api/v1/notes/locked")
        .acting(&member("ada"))
        .send(&router)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(count(&embedded).await, 0);
    // There is no trail to read.
    let read = Call::new(Method::GET, EVENTS_PATH)
        .acting(&administrator("root"))
        .send(&router)
        .await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
}
