//! The PostgreSQL adapter against a fresh database per test: schemas and their reset,
//! refused database roles, the schema checks it offers tests, the append-only audit
//! trail, the owner and the start history, and Trio's engines keeping their records
//! through it, composed with `App::start`. Needs `TRIO_TEST_DATABASE_URL`.

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use trio_audit::{Audit, AuditPolicy, Change, Refusal};
use trio_core::{
    Actor, Adapter, ApiError, App, ClientAddress, Component, Module, OwnerStore, READINESS_PATH,
    ReadinessPolicy, Schema, StartError, Status, StorageError, owner_refusal,
    testing::{Call, Reply, TestAuthentication, member},
};
use trio_guard::{Guard, GuardPolicy};
use trio_identity::{
    AccountInput, Identity, IdentityStore, LocalAccountConfig, SessionPolicy, SignIn, SignInConfig,
    store::{NewSession, Person},
    testing::{Account, FakeProvider, PUBLIC_URL, account},
};
use trio_postgres::{
    PoolPolicy, Postgres, RefusedRoles,
    sqlx::{self, Connection},
    testing::{self, TestDatabase},
};

fn schema(name: &str, sql: &'static str) -> Schema {
    Schema {
        name: name.to_owned(),
        sql: Some(sql),
        tables: &[],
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

/// Owners, with one seeded at creation.
const OWNERS_SQL: &str = "CREATE TABLE owners (owner_id text PRIMARY KEY);
    INSERT INTO owners VALUES ('seed');";

/// Things, each with its owner, with one seeded at creation.
const THINGS_SQL: &str = "CREATE TABLE things (
        thing text NOT NULL,
        owner_id text NOT NULL REFERENCES owners.owners (owner_id)
    );
    INSERT INTO things VALUES ('seeded', 'seed');";

fn owners_and_things() -> [Schema; 2] {
    [schema("owners", OWNERS_SQL), schema("things", THINGS_SQL)]
}

/// The mark of each schema named, in order: `None` for a schema without one or that
/// does not exist.
async fn marks(postgres: &Postgres, names: &[&str]) -> Vec<Option<String>> {
    let mut marks = Vec::new();
    for name in names {
        let mark: Option<Option<String>> = sqlx::query_scalar(
            "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = $1",
        )
        .bind(name)
        .fetch_optional(postgres.pool())
        .await
        .unwrap();
        marks.push(mark.flatten());
    }
    marks
}

/// The owners and the things kept, each in order.
async fn rows(postgres: &Postgres) -> (Vec<String>, Vec<String>) {
    let owners = sqlx::query_scalar("SELECT owner_id FROM owners.owners ORDER BY owner_id")
        .fetch_all(postgres.pool())
        .await
        .unwrap();
    let things = sqlx::query_scalar("SELECT thing FROM things.things ORDER BY thing")
        .fetch_all(postgres.pool())
        .await
        .unwrap();
    (owners, things)
}

#[tokio::test]
async fn reset_drops_and_reapplies_every_schema_in_one_transaction() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let schemas = owners_and_things();
    postgres.apply(&schemas).await.unwrap();
    let marked = marks(&postgres, &["owners", "things"]).await;
    assert!(
        marked.iter().all(|mark| mark
            .as_deref()
            .is_some_and(|mark| mark.starts_with("trio-schema md5:"))),
        "{marked:?}"
    );
    sqlx::raw_sql(
        "INSERT INTO owners.owners VALUES ('a'); INSERT INTO things.things VALUES ('b', 'a');",
    )
    .execute(postgres.pool())
    .await
    .unwrap();

    postgres.reset(&schemas).await.unwrap();
    // The rows are gone, and the seeded rows and the marks are back.
    assert_eq!(
        rows(&postgres).await,
        (vec!["seed".to_owned()], vec!["seeded".to_owned()])
    );
    assert_eq!(marks(&postgres, &["owners", "things"]).await, marked);

    // A reset whose SQL fails changes nothing: the schemas, their marks, and their rows
    // are as they were.
    sqlx::query("INSERT INTO owners.owners VALUES ('kept')")
        .execute(postgres.pool())
        .await
        .unwrap();
    let broken = [
        schema("owners", OWNERS_SQL),
        schema("things", "CREATE TABLE things (thing no_such_type);"),
    ];
    let error = postgres.reset(&broken).await.unwrap_err();
    assert!(
        matches!(&error, StorageError::Apply { schema, .. } if schema == "things"),
        "{error}"
    );
    assert_eq!(
        rows(&postgres).await,
        (
            vec!["kept".to_owned(), "seed".to_owned()],
            vec!["seeded".to_owned()]
        )
    );
    assert_eq!(marks(&postgres, &["owners", "things"]).await, marked);

    // A schema the reset drops takes along what depends on it outside the list: here,
    // the foreign key of things to owners. The table of things stays.
    postgres
        .reset(&[schema("owners", OWNERS_SQL)])
        .await
        .unwrap();
    let foreign_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE contype = 'f' \
         AND conrelid = 'things.things'::regclass",
    )
    .fetch_one(postgres.pool())
    .await
    .unwrap();
    assert_eq!(foreign_keys, 0);
    assert_eq!(rows(&postgres).await.1, ["seeded"]);
}

#[tokio::test]
async fn a_schema_without_sql_is_refused() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let tables_only = Schema {
        name: "notes".to_owned(),
        sql: None,
        tables: &["notes"],
    };
    for result in [
        // The check refuses it the same way, without connecting.
        Adapter::check(
            &postgres,
            &[schema("owners", OWNERS_SQL), tables_only.clone()],
        ),
        postgres
            .apply(&[schema("owners", OWNERS_SQL), tables_only.clone()])
            .await,
        postgres
            .reset(&[schema("owners", OWNERS_SQL), tables_only.clone()])
            .await,
    ] {
        match result {
            Err(StorageError::Unsupported(message)) => assert_eq!(
                message,
                "schema notes brings no SQL, which the PostgreSQL adapter needs; a module gives \
                 its SQL with App::postgres_sql"
            ),
            other => panic!("expected the schema to be refused, got {other:?}"),
        }
    }
    // Nothing ran, not even for the schema before it.
    assert_eq!(marks(&postgres, &["owners", "notes"]).await, [None, None]);
}

#[tokio::test]
async fn a_reset_of_trios_own_schemas_is_refused() {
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
                key: None,
                message: "This note is locked.",
            },
        )
        .await;
    // The audit trail is a component's, so the store remembers nothing to reset.
    assert!(store.resettable().is_empty());
    assert!(matches!(store.reset().await, Err(StorageError::Invalid(_))));
    let audit_schema = audit.schema().unwrap();
    assert_eq!(audit_schema.name, "trio_audit");
    for schemas in [
        vec![audit_schema.clone()],
        vec![schema("owners", OWNERS_SQL), audit_schema],
        vec![schema("trio", "SELECT 1;")],
    ] {
        match postgres.reset(&schemas).await {
            Err(StorageError::Invalid(message)) => {
                assert!(
                    message.ends_with("holds Trio's own records, which a reset never drops"),
                    "{message}"
                );
            }
            other => panic!("expected the reset to be refused, got {other:?}"),
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM trio_audit.events")
        .fetch_one(postgres.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(marks(&postgres, &["owners"]).await, [None]);
}

#[tokio::test]
async fn reset_and_apply_wait_for_each_other() {
    let database = TestDatabase::new().await;
    let schemas = owners_and_things();
    let (one, two) = (database.postgres().await, database.postgres().await);
    let (reset, applied) = tokio::join!(one.reset(&schemas), two.apply(&schemas));
    reset.unwrap();
    applied.unwrap();
    let (left, right) = tokio::join!(one.reset(&schemas), two.reset(&schemas));
    left.unwrap();
    right.unwrap();
    assert_eq!(
        rows(&one).await,
        (vec!["seed".to_owned()], vec!["seeded".to_owned()])
    );
    let marked = marks(&one, &["owners", "things"]).await;
    assert!(
        marked.iter().all(|mark| mark
            .as_deref()
            .is_some_and(|mark| mark.starts_with("trio-schema md5:"))),
        "{marked:?}"
    );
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

#[tokio::test]
async fn refused_roles_follow_the_policy() {
    let database = TestDatabase::new().await;
    let brought = database.postgres().await;
    let (role, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper, rolbypassrls FROM pg_roles \
         WHERE rolname = current_user",
    )
    .fetch_one(brought.pool())
    .await
    .unwrap();
    // The test role decides which branch runs: CI connects as a superuser, which also
    // has BYPASSRLS, and a local ordinary role is refused by no policy.
    for (superuser, bypass_row_level_security) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let refused_roles = RefusedRoles {
            superuser,
            bypass_row_level_security,
        };
        let expected = if superuser && rolsuper {
            Some(format!(
                "the database role {role} is a superuser, which bypasses row-level security; \
                 the profile refuses it, so connect as an ordinary role"
            ))
        } else if bypass_row_level_security && rolbypassrls {
            Some(format!(
                "the database role {role} has BYPASSRLS, which bypasses row-level security; the \
                 profile refuses it, so connect as a role without it"
            ))
        } else {
            None
        };
        let policy = PoolPolicy {
            refused_roles,
            ..PoolPolicy::for_tests()
        };
        let connected = Postgres::connect(database.options(), 2, &policy)
            .await
            .map(|_| ());
        // A pool the application brought is checked only when it asks, and agrees.
        let checked = brought.refuse_roles(&refused_roles).await;
        for (how, result) in [("connect", connected), ("refuse_roles", checked)] {
            match (&expected, result) {
                (None, Ok(())) => {}
                (Some(message), Err(StorageError::Refused(found))) => {
                    assert_eq!(&found, message, "{how} with {refused_roles:?}");
                    assert_eq!(StorageError::Refused(found).to_string(), *message);
                }
                (expected, result) => panic!(
                    "{how} with {refused_roles:?} for role {role}: expected {expected:?}, got \
                     {result:?}"
                ),
            }
        }
    }
}

/// Owners, and a trigger function that notes changes.
const CHECKED_OWNERS_SQL: &str = "CREATE TABLE people (owner_id text PRIMARY KEY);
    CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;";

/// Things, each table kept apart by `owner_id` in another way, or not at all.
const CHECKED_THINGS_SQL: &str = "
    CREATE TABLE scoped (owner_id text NOT NULL REFERENCES owners.people);
    ALTER TABLE scoped ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
    CREATE POLICY owned ON scoped USING (owner_id = current_user::text);
    CREATE TRIGGER changes_noted AFTER INSERT OR UPDATE OR DELETE ON scoped
        FOR EACH ROW EXECUTE FUNCTION owners.note();

    CREATE TABLE unforced (owner_id text NOT NULL);
    ALTER TABLE unforced ENABLE ROW LEVEL SECURITY;
    CREATE POLICY owned ON unforced USING (owner_id = current_user::text);
    CREATE TRIGGER a AFTER INSERT ON unforced FOR EACH ROW EXECUTE FUNCTION owners.note();

    CREATE TABLE disabled (owner_id text NOT NULL);
    ALTER TABLE disabled FORCE ROW LEVEL SECURITY;
    CREATE POLICY owned ON disabled USING (owner_id = current_user::text);

    CREATE TABLE loose (owner_id text NOT NULL);
    ALTER TABLE loose ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
    CREATE POLICY open ON loose USING (true);

    CREATE TABLE unpolicied (owner_id text NOT NULL);
    ALTER TABLE unpolicied ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

    CREATE TABLE unowned (b integer);";

#[tokio::test]
async fn testing_helpers_find_unscoped_tables_missing_triggers_and_references() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let pool = postgres.pool();
    assert!(testing::schemas(pool).await.is_empty());
    postgres
        .apply(&[
            schema("owners", CHECKED_OWNERS_SQL),
            schema("things", CHECKED_THINGS_SQL),
        ])
        .await
        .unwrap();

    assert_eq!(testing::schemas(pool).await, ["owners", "things"]);
    assert_eq!(
        testing::tables(pool, "things").await,
        [
            "disabled",
            "loose",
            "scoped",
            "unforced",
            "unowned",
            "unpolicied"
        ]
    );
    assert_eq!(testing::tables(pool, "owners").await, ["people"]);
    assert!(testing::tables(pool, "missing").await.is_empty());

    // Each unscoped table lacks one of: row-level security enabled, forced, and a
    // policy on the column.
    assert_eq!(
        testing::unscoped_tables(pool, &["things"], "owner_id").await,
        [
            "things.disabled",
            "things.loose",
            "things.unforced",
            "things.unpolicied"
        ]
    );
    assert_eq!(
        testing::unscoped_tables(pool, &["owners", "things"], "owner_id").await,
        [
            "owners.people",
            "things.disabled",
            "things.loose",
            "things.unforced",
            "things.unpolicied"
        ]
    );
    assert!(
        testing::unscoped_tables(pool, &["things"], "b")
            .await
            .contains(&"things.unowned".to_owned())
    );
    assert!(
        testing::unscoped_tables(pool, &["things"], "c")
            .await
            .is_empty()
    );

    // Only a trigger of that name counts.
    assert_eq!(
        testing::tables_without_trigger(
            pool,
            &["things.scoped", "things.unforced", "things.missing"],
            "changes_noted"
        )
        .await,
        ["things.missing", "things.unforced"]
    );

    assert_eq!(
        testing::referenced_schemas(pool, "things").await,
        ["owners"]
    );
    assert!(testing::referenced_schemas(pool, "owners").await.is_empty());
    assert!(
        testing::referenced_schemas(pool, "missing")
            .await
            .is_empty()
    );

    // Each kind of reference is followed on its own; the body of a function is text,
    // and is not.
    sqlx::query("CREATE FUNCTION owners.someone() RETURNS text LANGUAGE sql AS 'SELECT ''a'''")
        .execute(pool)
        .await
        .unwrap();
    for (kind, sql, expected) in [
        (
            "a foreign key",
            "CREATE TABLE a.b (owner_id text REFERENCES owners.people);",
            &["owners"][..],
        ),
        (
            "a trigger's function",
            "CREATE TABLE a.b (c integer);
             CREATE TRIGGER c AFTER INSERT ON a.b FOR EACH ROW EXECUTE FUNCTION owners.note();",
            &["owners"],
        ),
        (
            "a policy",
            "CREATE TABLE a.b (owner_id text);
             CREATE POLICY c ON a.b USING (owner_id = owners.someone());",
            &["owners"],
        ),
        (
            "a default",
            "CREATE TABLE a.b (owner_id text DEFAULT owners.someone());",
            &["owners"],
        ),
        (
            "a view",
            "CREATE VIEW a.b AS SELECT owner_id FROM owners.people;",
            &["owners"],
        ),
        (
            "a function's body",
            "CREATE FUNCTION a.b() RETURNS bigint LANGUAGE plpgsql
                 AS 'BEGIN RETURN (SELECT count(*) FROM owners.people); END';",
            &[],
        ),
    ] {
        sqlx::query("CREATE SCHEMA a").execute(pool).await.unwrap();
        sqlx::raw_sql(sql).execute(pool).await.unwrap();
        assert_eq!(
            testing::referenced_schemas(pool, "a").await,
            expected,
            "{kind}"
        );
        sqlx::query("DROP SCHEMA a CASCADE")
            .execute(pool)
            .await
            .unwrap();
    }

    // A partitioned table counts as a table, as each of its partitions does, and a
    // partition is checked on its own.
    sqlx::raw_sql(
        "CREATE SCHEMA a;
         CREATE TABLE a.b (owner_id text NOT NULL) PARTITION BY LIST (owner_id);
         ALTER TABLE a.b ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
         CREATE POLICY owned ON a.b USING (owner_id = current_user::text);
         CREATE TABLE a.c PARTITION OF a.b DEFAULT;",
    )
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(testing::tables(pool, "a").await, ["b", "c"]);
    assert_eq!(
        testing::unscoped_tables(pool, &["a"], "owner_id").await,
        ["a.c"]
    );
    sqlx::query("DROP SCHEMA a CASCADE")
        .execute(pool)
        .await
        .unwrap();

    // A temporary table brings schemas of PostgreSQL's own, which are left out.
    let mut connection = sqlx::PgConnection::connect_with(&database.options())
        .await
        .unwrap();
    sqlx::query("CREATE TEMPORARY TABLE a (b integer)")
        .execute(&mut connection)
        .await
        .unwrap();
    let temporary: Vec<String> = sqlx::query_scalar(
        "SELECT nspname::text FROM pg_namespace WHERE nspname LIKE 'pg\\_%temp\\_%'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(!temporary.is_empty());
    assert_eq!(testing::schemas(pool).await, ["owners", "things"]);
    connection.close().await.unwrap();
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
        .postgres_sql("notes", sql)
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
async fn readiness_checks_the_database() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let router = notes(NOTES_SQL)
        .component(TestAuthentication)
        .serve_readiness(ReadinessPolicy {
            check_timeout: Duration::from_millis(750),
            show_failed_checks: true,
        })
        .start(&postgres.store())
        .await
        .unwrap();
    let ready = Call::get(READINESS_PATH).send(&router).await;
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(ready.body, json!({"status": "ready"}));
    postgres.pool().close().await;
    let gone = Call::get(READINESS_PATH).send(&router).await;
    assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        gone.body,
        json!({"status": "not_ready", "failed": ["storage"]})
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
                key: None,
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

/// The profiles of the owner row, and the policy digests of the starts, in order.
async fn owner_and_starts(postgres: &Postgres) -> (Vec<String>, Vec<String>) {
    let owner = sqlx::query_scalar("SELECT profile FROM trio_core.owner")
        .fetch_all(postgres.pool())
        .await
        .unwrap();
    let starts = sqlx::query_scalar("SELECT policy_digest FROM trio_core.starts ORDER BY position")
        .fetch_all(postgres.pool())
        .await
        .unwrap();
    (owner, starts)
}

#[tokio::test]
async fn the_first_claim_keeps_the_owner_and_every_start_is_appended() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let first = postgres
        .claim("Made-up application", "sha256:first")
        .await
        .unwrap();
    assert_eq!(first.previous_policy_digest, None);
    assert!(
        first.claimed_at.ends_with('Z') && first.claimed_at.len() == 24,
        "{}",
        first.claimed_at
    );
    // A restarted process finds the owner it claimed and the start before it.
    let again = database.postgres().await;
    let second = again
        .claim("Made-up application", "sha256:second")
        .await
        .unwrap();
    assert_eq!(second.claimed_at, first.claimed_at);
    assert_eq!(
        second.previous_policy_digest.as_deref(),
        Some("sha256:first")
    );
    assert_eq!(testing::schemas(postgres.pool()).await, ["trio_core"]);
    assert_eq!(
        testing::tables(postgres.pool(), "trio_core").await,
        ["owner", "starts"]
    );

    // Another profile is refused, and nothing is written.
    match postgres
        .claim("Another made-up application", "sha256:third")
        .await
    {
        Err(StorageError::Refused(message)) => assert_eq!(
            message,
            owner_refusal("Made-up application", "Another made-up application")
        ),
        other => panic!("expected the claim to be refused, got {other:?}"),
    }
    // So is a claim without a name or a digest, before the database is touched.
    for (profile, digest) in [("", "sha256:third"), ("Made-up application", "")] {
        let refused = postgres.claim(profile, digest).await.unwrap_err();
        assert!(matches!(refused, StorageError::Invalid(_)), "{refused}");
    }
    assert_eq!(
        owner_and_starts(&postgres).await,
        (
            vec!["Made-up application".to_owned()],
            vec!["sha256:first".to_owned(), "sha256:second".to_owned()]
        )
    );

    // The schema is marked like every other, and a changed one is refused.
    let mark = marks(&postgres, &["trio_core"]).await.remove(0).unwrap();
    assert!(mark.starts_with("trio-schema md5:"), "{mark}");
    sqlx::query("COMMENT ON SCHEMA trio_core IS 'trio-schema md5:changed'")
        .execute(postgres.pool())
        .await
        .unwrap();
    let changed = postgres
        .claim("Made-up application", "sha256:third")
        .await
        .unwrap_err();
    assert!(
        matches!(&changed, StorageError::Mismatch { schema } if schema == "trio_core"),
        "{changed}"
    );
    assert_eq!(owner_and_starts(&postgres).await.1.len(), 2);
}

#[tokio::test]
async fn concurrent_first_claims_claim_once() {
    let database = TestDatabase::new().await;
    let (one, two) = (database.postgres().await, database.postgres().await);
    let (left, right) = tokio::join!(
        one.claim("Made-up application", "sha256:left"),
        two.claim("Made-up application", "sha256:right")
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_eq!(left.claimed_at, right.claimed_at);
    assert_eq!(
        [&left, &right]
            .iter()
            .filter(|ownership| ownership.previous_policy_digest.is_none())
            .count(),
        1
    );
    let (owner, starts) = owner_and_starts(&one).await;
    assert_eq!(owner, ["Made-up application"]);
    assert_eq!(starts.len(), 2);
}

#[tokio::test]
async fn the_owner_and_the_starts_cannot_be_rewritten() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    postgres
        .claim("Made-up application", "sha256:first")
        .await
        .unwrap();
    for statement in [
        "UPDATE trio_core.owner SET profile = 'Another made-up application'",
        "DELETE FROM trio_core.owner",
        "TRUNCATE trio_core.owner",
        "UPDATE trio_core.starts SET policy_digest = 'sha256:forged'",
        "DELETE FROM trio_core.starts",
        "TRUNCATE trio_core.starts",
    ] {
        let error = sqlx::query(statement)
            .execute(postgres.pool())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the owner and the start history are append-only"),
            "{statement}: {error}"
        );
    }
    // A second owner row cannot be added beside the first.
    let second = sqlx::query("INSERT INTO trio_core.owner (profile) VALUES ('Another')")
        .execute(postgres.pool())
        .await
        .unwrap_err();
    assert!(second.to_string().contains("owner_pkey"), "{second}");
    assert_eq!(
        owner_and_starts(&postgres).await,
        (
            vec!["Made-up application".to_owned()],
            vec!["sha256:first".to_owned()]
        )
    );
}

#[tokio::test]
async fn a_reset_keeps_the_owner() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    postgres
        .claim("Made-up application", "sha256:first")
        .await
        .unwrap();
    let store = postgres.store();
    store.apply(&owners_and_things()).await.unwrap();
    store.reset().await.unwrap();
    assert_eq!(
        owner_and_starts(&postgres).await,
        (
            vec!["Made-up application".to_owned()],
            vec!["sha256:first".to_owned()]
        )
    );
    // The core's schema is Trio's own, which a reset never drops.
    let core = schema(trio_postgres::CORE_SCHEMA, "SELECT 1;");
    match postgres.reset(&[core]).await {
        Err(StorageError::Invalid(message)) => assert!(
            message.ends_with("holds Trio's own records, which a reset never drops"),
            "{message}"
        ),
        other => panic!("expected the reset to be refused, got {other:?}"),
    }
    assert_eq!(owner_and_starts(&postgres).await.1.len(), 1);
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

#[tokio::test]
async fn a_delegated_session_ends_with_the_session_it_came_from() {
    let database = TestDatabase::new().await;
    let postgres = database.postgres().await;
    let provider = FakeProvider::start().await;
    // Starting the engines applies the identity's schema.
    let _router = engines(&postgres, &provider).await;
    let store = postgres.store();
    let policy = SessionPolicy::for_tests();
    let idle = policy.idle_timeout;
    let mut transaction = store.begin().await.unwrap();
    postgres
        .record_sign_in(
            &mut *transaction,
            &Person {
                person_id: "ada".to_owned(),
                subject: "sub-ada".to_owned(),
                name: "Ada".to_owned(),
                email: None,
            },
        )
        .await
        .unwrap();
    postgres
        .open_session(
            &mut *transaction,
            &NewSession {
                token_digest: "own".to_owned(),
                person_id: "ada".to_owned(),
                groups: vec!["staff".to_owned()],
                administrator: true,
                id_token: "id-token".to_owned(),
            },
            policy.session_lifetime,
            idle,
        )
        .await
        .unwrap();
    let from = postgres
        .delegate_session(&mut *transaction, "own", "delegated", idle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from.person_id, "ada");
    assert_eq!(from.groups, vec!["staff".to_owned()]);
    assert!(from.administrator);
    assert_eq!(
        postgres
            .delegate_session(&mut *transaction, "unknown", "other", idle)
            .await
            .unwrap(),
        None
    );
    transaction.commit().await.unwrap();

    let delegated = postgres
        .live_session("delegated", idle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delegated.expires_at, from.expires_at);
    assert_eq!(delegated.groups, from.groups);
    let mut transaction = store.begin().await.unwrap();
    let ended = postgres
        .end_session(&mut *transaction, "delegated")
        .await
        .unwrap()
        .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(ended.id_token, "");
}
