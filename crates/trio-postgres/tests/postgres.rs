//! The PostgreSQL adapter against a fresh database per test: schemas, the append-only
//! audit trail, and Trio's engines keeping their records through it, composed with
//! `App::start`. Needs `TRIO_TEST_DATABASE_URL`.

use std::sync::Arc;

use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy, Change, Refusal};
use trio_core::{
    Actor, Adapter, ApiError, App, ClientAddress, Module, Schema, StartError, Status, StorageError,
    testing::{Call, Reply, TestAuthentication, member},
};
use trio_guard::{Guard, GuardPolicy};
use trio_identity::{
    AccountInput, Identity, LocalAccountConfig, SessionPolicy, SignIn, SignInConfig,
    testing::{Account, FakeProvider, PUBLIC_URL, account},
};
use trio_postgres::{Postgres, sqlx, testing::TestDatabase};

fn schema(name: &str, sql: &'static str) -> Schema {
    Schema {
        name: name.to_owned(),
        sql,
    }
}

#[tokio::test]
async fn applies_schemas_once_in_order() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let schemas = [
        schema("first", "CREATE TABLE things (id integer PRIMARY KEY);"),
        schema(
            "second",
            "CREATE TABLE uses (id integer REFERENCES first.things);
             INSERT INTO first.things VALUES (1); INSERT INTO uses VALUES (1);",
        ),
    ];
    postgres.apply(&schemas).await.unwrap();
    // A restarted process applies the same SQL again without effect.
    let again = database.postgres().await;
    again.apply(&schemas).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM second.uses")
        .fetch_one(again.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
    // The search path is back to the default afterwards.
    let path: String = sqlx::query_scalar("SHOW search_path")
        .fetch_one(again.pool())
        .await
        .unwrap();
    assert!(!path.contains("second"), "{path}");

    // Order matters: a schema cannot reference one applied after it.
    let other = TestDatabase::new().await;
    let error = other
        .postgres()
        .await
        .apply(&[schemas[1].clone(), schemas[0].clone()])
        .await
        .unwrap_err();
    assert!(
        matches!(&error, StorageError::Apply { schema, .. } if schema == "second"),
        "{error}"
    );
    // The failed transaction left nothing behind.
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_namespace WHERE nspname IN ('first', 'second')",
    )
    .fetch_one(other.postgres().await.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn refuses_changed_sql_and_invalid_names() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    postgres
        .apply(&[schema("first", "CREATE TABLE things (id integer);")])
        .await
        .unwrap();
    let error = postgres
        .apply(&[schema("first", "CREATE TABLE things (id bigint);")])
        .await
        .unwrap_err();
    assert!(matches!(&error, StorageError::Mismatch { schema } if schema == "first"));
    assert!(error.to_string().contains("no migrations"), "{error}");

    // A schema made by hand, without Trio's mark, is refused too.
    sqlx::query("CREATE SCHEMA by_hand")
        .execute(postgres.pool())
        .await
        .unwrap();
    assert!(matches!(
        postgres.apply(&[schema("by_hand", "SELECT 1;")]).await,
        Err(StorageError::Mismatch { .. })
    ));

    for name in ["Bad", "x; DROP SCHEMA first", ""] {
        assert!(matches!(
            postgres.apply(&[schema(name, "SELECT 1;")]).await,
            Err(StorageError::InvalidName(found)) if found == name
        ));
    }
}

#[tokio::test]
async fn concurrent_starts_both_succeed() {
    let database = TestDatabase::new().await;
    let schemas = [
        schema("first", "CREATE TABLE things (id integer);"),
        schema("second", "CREATE TABLE more (id integer);"),
    ];
    let (one, two) = (database.postgres().await, database.postgres().await);
    let (left, right) = tokio::join!(one.apply(&schemas), two.apply(&schemas));
    left.unwrap();
    right.unwrap();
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

const NOTES_SQL: &str = "CREATE TABLE notes (body text NOT NULL);";

/// Writes a note and its audit record in one transaction.
async fn write_note(
    postgres: Postgres,
    audit: Audit,
    actor: Actor,
    ClientAddress(address): ClientAddress,
) -> Result<StatusCode, ApiError> {
    let mut transaction = postgres.begin().await.map_err(ApiError::storage)?;
    sqlx::query("INSERT INTO notes.notes (body) VALUES ('first')")
        .execute(&mut *transaction)
        .await
        .map_err(ApiError::storage)?;
    let change = Change {
        action: "notes.write",
        target: Some("first"),
        detail: json!({}),
    };
    audit
        .record(&mut transaction, &actor, address, change)
        .await
        .map_err(ApiError::storage)?;
    transaction.commit().await.map_err(ApiError::storage)?;
    Ok(StatusCode::CREATED)
}

async fn list_notes(postgres: Postgres) -> Result<Json<Value>, ApiError> {
    let notes: Vec<String> = sqlx::query_scalar("SELECT body FROM notes.notes")
        .fetch_all(postgres.pool())
        .await
        .map_err(ApiError::storage)?;
    Ok(Json(json!({"notes": notes})))
}

fn notes(sql: &'static str) -> App {
    App::new()
        .module(
            NOTES,
            Router::new().route("/", get(list_notes).post(write_note)),
        )
        .storage("notes", sql)
}

#[tokio::test]
async fn changed_module_sql_is_refused_at_start() {
    let database = TestDatabase::new().await;
    for _ in 0..2 {
        let _ = notes(NOTES_SQL)
            .component(TestAuthentication)
            .start(&database.store().await)
            .await
            .unwrap();
    }
    let error = notes("CREATE TABLE notes (body varchar(10) NOT NULL);")
        .component(TestAuthentication)
        .start(&database.store().await)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, StartError::Storage(StorageError::Mismatch { schema }) if schema == "notes"),
        "{error}"
    );
}

#[tokio::test]
async fn audit_events_are_append_only() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let store = postgres.store();
    let audit = Audit::new(
        store.clone(),
        Arc::new(postgres.clone()),
        AuditPolicy::for_tests(),
    )
    .unwrap();
    let _ = App::new()
        .component(TestAuthentication)
        .component(audit.clone())
        .start(&store)
        .await
        .unwrap();
    audit
        .record_refusal(
            &member("ada"),
            None,
            Refusal {
                action: "POST /api/v1/notes",
                target: None,
                code: "note_locked",
                message: "This note is locked.",
            },
        )
        .await;
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM trio_audit.events")
            .fetch_one(postgres.pool())
            .await
            .unwrap()
    };
    assert_eq!(count().await, 1);
    for statement in [
        "UPDATE trio_audit.events SET action = 'forged'",
        "DELETE FROM trio_audit.events",
        "TRUNCATE trio_audit.events",
    ] {
        let error = sqlx::query(statement)
            .execute(postgres.pool())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("audit events are append-only"),
            "{statement}: {error}"
        );
    }
    assert_eq!(count().await, 1);
}

/// Trio's engines with the made-up test policies, keeping their records in
/// `postgres`, around the notes module.
async fn engines(postgres: &Postgres, provider: &FakeProvider) -> Router {
    let store = postgres.store();
    let records = Arc::new(postgres.clone());
    let audit = Audit::new(store.clone(), records.clone(), AuditPolicy::for_tests()).unwrap();
    let identity = Identity::new(
        store.clone(),
        records.clone(),
        audit.clone(),
        SessionPolicy::for_tests(),
        SignIn::oidc_for_tests(),
        SignInConfig::OpenIdConnect(provider.config(PUBLIC_URL)),
    )
    .unwrap();
    let guard = Guard::new(
        store.clone(),
        records,
        audit.clone(),
        GuardPolicy::for_tests(),
    )
    .unwrap();
    notes(NOTES_SQL)
        .component(identity)
        .component(audit)
        .component(guard)
        .start(&store)
        .await
        .unwrap()
}

fn ada() -> Account {
    account("sub-ada", "ada", &["trio-administrators"])
}

fn ben() -> Account {
    account("sub-ben", "ben", &["staff"])
}

async fn call(router: &Router, method: Method, path: &str, cookie: &str, body: Value) -> Reply {
    Call::new(method, path)
        .header("cookie", cookie)
        .json(body)
        .send(router)
        .await
}

async fn get_as(router: &Router, path: &str, cookie: &str) -> Reply {
    Call::get(path).header("cookie", cookie).send(router).await
}

#[tokio::test]
async fn the_engines_keep_their_records_in_postgresql() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let provider = FakeProvider::start().await;
    let router = engines(&postgres, &provider).await;
    let admin = provider.sign_in(&router, &ada()).await.unwrap();
    let first = provider.sign_in(&router, &ben()).await.unwrap();
    let second = provider.sign_in(&router, &ben()).await.unwrap();

    // Sessions and people.
    let me = get_as(&router, "/api/v1/trio/identity/me", &first).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert!(
        me.body["session_expires_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    let people = get_as(&router, "/api/v1/trio/identity/people", &admin).await;
    assert_eq!(people.body[1]["person_id"], "ben", "{}", people.body);
    assert_eq!(people.body[1]["open_sessions"], 2);

    // A module's change and its audit record share one transaction.
    let written = call(&router, Method::POST, "/api/v1/notes", &first, json!({})).await;
    assert_eq!(written.status, StatusCode::CREATED, "{}", written.body);
    let listed = get_as(&router, "/api/v1/notes", &first).await;
    assert_eq!(listed.body, json!({"notes": ["first"]}));

    // Revoking ends both of ben's sessions.
    let revoked = call(
        &router,
        Method::DELETE,
        "/api/v1/trio/identity/people/ben/sessions",
        &admin,
        json!({}),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    assert_eq!(revoked.body["revoked_sessions"], 2);
    for ended in [&first, &second] {
        let refused = get_as(&router, "/api/v1/trio/identity/me", ended).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }

    // Service accounts.
    let path = "/api/v1/trio/identity/service-accounts/robot";
    let put = call(&router, Method::PUT, path, &admin, json!({"name": "Robot"})).await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.body["created_by"], "ada");
    let token = provider.access_token("robot", json!({}));
    let used = Call::get("/api/v1/trio/identity/me")
        .header("authorization", &format!("Bearer {token}"))
        .send(&router)
        .await;
    assert_eq!(used.body["name"], "Robot", "{}", used.body);
    let accounts = get_as(&router, "/api/v1/trio/identity/service-accounts", &admin).await;
    assert!(
        accounts.body[0]["last_used_at"].as_str().is_some(),
        "{}",
        accounts.body
    );
    let deleted = call(&router, Method::DELETE, path, &admin, json!({})).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);

    // The guard's limits, switches, and lockdown.
    let limits = call(
        &router,
        Method::PUT,
        "/api/v1/trio/guard/limits",
        &admin,
        json!({"protection": "on", "requests_per_minute": 500,
               "request_timeout_seconds": 20, "refusal_wait_seconds": 0}),
    )
    .await;
    assert_eq!(limits.status, StatusCode::OK, "{}", limits.body);
    assert_eq!(limits.body["changed_by"], "ada");
    let member = provider.sign_in(&router, &ben()).await.unwrap();
    let switched = call(
        &router,
        Method::PUT,
        "/api/v1/trio/guard/switches/notes",
        &admin,
        json!({"state": "off", "reason": "Moving"}),
    )
    .await;
    assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
    // A refused change is recorded; a refused read is not.
    let refused = call(&router, Method::POST, "/api/v1/notes", &member, json!({})).await;
    assert_eq!(refused.code(), "module_switched_off");
    for state in ["on", "off"] {
        let lockdown = call(
            &router,
            Method::PUT,
            "/api/v1/trio/guard/lockdown",
            &admin,
            json!({"state": state, "reason": "Checking"}),
        )
        .await;
        assert_eq!(lockdown.status, StatusCode::OK, "{}", lockdown.body);
        assert_eq!(lockdown.body["state"], state);
    }

    // Every change is in the audit trail, newest first.
    let events = get_as(&router, "/api/v1/trio/audit/events", &admin).await;
    let actions: Vec<&str> = events
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap())
        .collect();
    for action in [
        "identity.sign_in",
        "notes.write",
        "identity.revoke_sessions",
        "identity.put_service_account",
        "identity.delete_service_account",
        "guard.change_limits",
        "guard.switch_module",
        "guard.lockdown",
    ] {
        assert!(actions.contains(&action), "{action}: {actions:?}");
    }
    let refusal = events
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["outcome"] == "refused")
        .unwrap();
    assert_eq!(refusal["actor_id"], "ben");

    // A restarted process keeps the stored limits and switches.
    let restarted = engines(&postgres, &provider).await;
    let admin = provider.sign_in(&restarted, &ada()).await.unwrap();
    let limits = get_as(&restarted, "/api/v1/trio/guard/limits", &admin).await;
    assert_eq!(limits.body["requests_per_minute"], 500, "{}", limits.body);
    let switches = get_as(&restarted, "/api/v1/trio/guard/switches", &admin).await;
    assert_eq!(switches.body[0]["state"], "off", "{}", switches.body);
}

#[tokio::test]
async fn local_accounts_are_kept_in_postgresql() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let store = postgres.store();
    let records = Arc::new(postgres.clone());
    let audit = Audit::new(store.clone(), records.clone(), AuditPolicy::for_tests()).unwrap();
    let identity = Identity::new(
        store.clone(),
        records,
        audit.clone(),
        SessionPolicy::for_tests(),
        SignIn::local_for_tests(),
        SignInConfig::LocalAccounts(LocalAccountConfig {
            public_url: PUBLIC_URL.to_owned(),
        }),
    )
    .unwrap();
    let app = App::new()
        .component(identity.clone())
        .component(audit)
        .start(&store)
        .await
        .unwrap();
    let command_line = Actor {
        id: "trio".to_owned(),
        kind: trio_core::ActorKind::Person,
        name: "Trio command line".to_owned(),
        role: trio_core::Role::Administrator,
        groups: Vec::new(),
    };
    let input = |person_id: &str, administrator| AccountInput {
        person_id: person_id.to_owned(),
        name: format!("{person_id} the tester"),
        email: None,
        password: "a long password".to_owned(),
        administrator,
    };
    identity
        .create_account(&command_line, None, input("ada", true))
        .await
        .unwrap();
    let again = identity
        .create_account(&command_line, None, input("ada", false))
        .await
        .unwrap_err();
    assert_eq!(again.code, "account_exists");
    let sign_in = |password: &'static str| {
        Call::new(Method::POST, "/auth/sign-in")
            .form(&[("person_id", "ada"), ("password", password)])
    };
    assert_eq!(
        sign_in("not the password").send(&app).await.code(),
        "sign_in_refused"
    );
    let signed_in = sign_in("a long password").send(&app).await;
    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
    let session = format!("trio_session={}", signed_in.cookie("trio_session").unwrap());
    let call = |method: Method, path: &str| Call::new(method, path).header("cookie", &session);
    let me = call(Method::GET, "/api/v1/trio/identity/me")
        .send(&app)
        .await;
    assert_eq!(me.body["role"], "administrator");
    let created = call(Method::POST, "/api/v1/trio/identity/accounts")
        .json(json!({
            "person_id": "bob",
            "name": "Bob",
            "email": "bob@trio.test",
            "password": "bob's password",
            "administrator": false,
        }))
        .send(&app)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let disabled = call(Method::PUT, "/api/v1/trio/identity/accounts/bob/enabled")
        .json(json!({"enabled": false}))
        .send(&app)
        .await;
    assert_eq!(disabled.body["enabled"], false);
    let changed = call(Method::PUT, "/api/v1/trio/identity/accounts/bob/password")
        .json(json!({"password": "bob's new password"}))
        .send(&app)
        .await;
    assert_eq!(changed.body["changed_by"], "ada");
    let listed = call(Method::GET, "/api/v1/trio/identity/accounts")
        .send(&app)
        .await;
    assert_eq!(listed.body[1]["person_id"], "bob");
    assert_eq!(listed.body[1]["email"], "bob@trio.test");
    assert_eq!(listed.body[1]["enabled"], false);
    let hash: String = sqlx::query_scalar(
        "SELECT password_hash FROM trio_identity.accounts WHERE person_id = 'bob'",
    )
    .fetch_one(postgres.pool())
    .await
    .unwrap();
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM trio_audit.events WHERE action LIKE 'identity.%' ORDER BY position",
    )
    .fetch_all(postgres.pool())
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "identity.create_account",
            "identity.sign_in",
            "identity.create_account",
            "identity.enable_account",
            "identity.change_password",
        ]
    );

    // An account disabled while its password is checked: the sign-in waits for the
    // change in progress, sees it once it commits, and opens no session.
    let created = call(Method::POST, "/api/v1/trio/identity/accounts")
        .json(json!({
            "person_id": "cy",
            "name": "Cy",
            "password": "cy's password",
            "administrator": false,
        }))
        .send(&app)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let mut change = postgres.pool().begin().await.unwrap();
    sqlx::query("UPDATE trio_identity.accounts SET enabled = false WHERE person_id = 'cy'")
        .execute(&mut *change)
        .await
        .unwrap();
    let signing_in = tokio::spawn({
        let app = app.clone();
        async move {
            Call::new(Method::POST, "/auth/sign-in")
                .form(&[("person_id", "cy"), ("password", "cy's password")])
                .send(&app)
                .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!signing_in.is_finished());
    change.commit().await.unwrap();
    let refused = signing_in.await.unwrap();
    assert_eq!(refused.code(), "sign_in_refused", "{}", refused.body);
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM trio_identity.sessions WHERE person_id = 'cy'")
            .fetch_one(postgres.pool())
            .await
            .unwrap();
    assert_eq!(sessions, 0);
}
