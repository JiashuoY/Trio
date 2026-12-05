//! Helpers for tests that need a real PostgreSQL server: each [`TestDatabase`] is a
//! fresh database, dropped again when the test ends.
//!
//! The schema checks read what a database holds from PostgreSQL's catalog, so an
//! application's tests can check its own SQL on any pool, its own test pools included:
//! [`schemas`] and [`tables`] list what exists, [`unscoped_tables`] finds the tables a
//! scope column does not keep apart under row-level security, [`tables_without_trigger`]
//! finds the tables a trigger is missing from, and [`referenced_schemas`] finds the
//! schemas a schema refers to. Each takes the names to check from the application, and
//! panics when the database cannot be read.

use std::{
    process,
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use sqlx::{
    AssertSqlSafe, Connection, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use trio_core::Store;

use crate::Postgres;

/// The variable that holds the URL of a PostgreSQL server whose account can create
/// databases.
pub const TEST_DATABASE_URL_VARIABLE: &str = "TRIO_TEST_DATABASE_URL";

static NEXT_DATABASE: AtomicUsize = AtomicUsize::new(0);

/// A fresh database on the server [`TEST_DATABASE_URL_VARIABLE`] names, dropped when
/// this value is dropped.
pub struct TestDatabase {
    server: PgConnectOptions,
    name: String,
}

impl TestDatabase {
    /// Creates a fresh database. Panics when the server cannot be reached.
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

    /// The options that connect to this database.
    pub fn options(&self) -> PgConnectOptions {
        self.server.clone().database(&self.name)
    }

    /// The adapter on a small pool of this database.
    pub async fn postgres(&self) -> Postgres {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(self.options())
            .await
            .expect("connect to the test database");
        Postgres::from_pool(pool)
    }

    /// A store kept in this database.
    pub async fn store(&self) -> Store {
        self.postgres().await.store()
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let server = self.server.clone();
        let name = self.name.clone();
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

/// The names read, sorted; panics, saying what could not be read, on an error.
fn sorted(read: Result<Vec<String>, sqlx::Error>, what: &str) -> Vec<String> {
    let mut names = read.unwrap_or_else(|error| panic!("could not read {what}: {error}"));
    names.sort();
    names
}

/// The names of the schemas in the database, sorted, other than PostgreSQL's own
/// (`pg_catalog`, `information_schema`, `pg_toast`, and the temporary schemas, whose
/// names start with `pg_`, a prefix PostgreSQL keeps to itself) and `public`.
pub async fn schemas(pool: &PgPool) -> Vec<String> {
    let query = sqlx::query_scalar(
        "SELECT nspname::text FROM pg_namespace \
         WHERE nspname NOT LIKE 'pg\\_%' AND nspname NOT IN ('information_schema', 'public')",
    );
    sorted(query.fetch_all(pool).await, "the schemas")
}

/// The names of the tables in `schema`, ordinary and partitioned, sorted and without
/// the schema; none when the schema does not exist.
pub async fn tables(pool: &PgPool, schema: &str) -> Vec<String> {
    let query = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')",
    )
    .bind(schema);
    sorted(query.fetch_all(pool).await, "the tables")
}

/// The tables in `schemas` that have a column named `column`, as `schema.table`, sorted,
/// that row-level security does not keep apart by that column. Each lacks at least one
/// of: row-level security enabled; row-level security forced, so that it holds for the
/// table's owner too; and a policy that refers to the column, as PostgreSQL records it
/// in `pg_depend`.
pub async fn unscoped_tables(pool: &PgPool, schemas: &[&str], column: &str) -> Vec<String> {
    let query = sqlx::query_scalar(
        "SELECT n.nspname::text || '.' || c.relname::text FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = $2 \
             AND a.attnum > 0 AND NOT a.attisdropped \
         WHERE n.nspname::text = ANY($1) AND c.relkind IN ('r', 'p') \
         AND NOT (c.relrowsecurity AND c.relforcerowsecurity AND EXISTS ( \
             SELECT FROM pg_policy p JOIN pg_depend d \
                 ON d.classid = 'pg_policy'::regclass AND d.objid = p.oid \
                 AND d.refclassid = 'pg_class'::regclass AND d.refobjid = c.oid \
                 AND d.refobjsubid = a.attnum \
             WHERE p.polrelid = c.oid))",
    )
    .bind(schemas)
    .bind(column);
    sorted(query.fetch_all(pool).await, "the unscoped tables")
}

/// The tables of `tables`, each named `schema.table`, that have no trigger named
/// `trigger`, sorted. A table that does not exist is listed too.
pub async fn tables_without_trigger(pool: &PgPool, tables: &[&str], trigger: &str) -> Vec<String> {
    let query = sqlx::query_scalar(
        "SELECT wanted FROM unnest($1::text[]) AS wanted \
         WHERE NOT EXISTS ( \
             SELECT FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname::text || '.' || c.relname::text = wanted AND t.tgname = $2)",
    )
    .bind(tables)
    .bind(trigger);
    sorted(
        query.fetch_all(pool).await,
        "the tables without the trigger",
    )
}

/// The other schemas the objects of `schema` refer to, sorted, as PostgreSQL records it
/// in `pg_depend`: the tables foreign keys refer to, the functions triggers run, and
/// what policies, column defaults, and views use, such as tables, functions, types, and
/// sequences. Triggers, policies, constraints, and defaults count in their table's
/// schema; the triggers PostgreSQL makes itself to keep foreign keys do not count.
/// `pg_catalog` is left out. The bodies of functions written as text, such as PL/pgSQL,
/// are not followed: PostgreSQL records nothing they refer to.
pub async fn referenced_schemas(pool: &PgPool, schema: &str) -> Vec<String> {
    let query = sqlx::query_scalar(
        "WITH dependencies AS ( \
             SELECT \
                 CASE d.classid \
                     WHEN 'pg_trigger'::regclass THEN ( \
                         SELECT c.relnamespace FROM pg_trigger t \
                         JOIN pg_class c ON c.oid = t.tgrelid \
                         WHERE t.oid = d.objid AND NOT t.tgisinternal) \
                     WHEN 'pg_policy'::regclass THEN ( \
                         SELECT c.relnamespace FROM pg_policy p \
                         JOIN pg_class c ON c.oid = p.polrelid WHERE p.oid = d.objid) \
                     WHEN 'pg_attrdef'::regclass THEN ( \
                         SELECT c.relnamespace FROM pg_attrdef a \
                         JOIN pg_class c ON c.oid = a.adrelid WHERE a.oid = d.objid) \
                     WHEN 'pg_rewrite'::regclass THEN ( \
                         SELECT c.relnamespace FROM pg_rewrite r \
                         JOIN pg_class c ON c.oid = r.ev_class WHERE r.oid = d.objid) \
                     ELSE to_regnamespace( \
                         (pg_identify_object(d.classid, d.objid, d.objsubid)).schema) \
                 END AS dependent, \
                 to_regnamespace( \
                     (pg_identify_object(d.refclassid, d.refobjid, d.refobjsubid)).schema \
                 ) AS referenced \
             FROM pg_depend d WHERE d.classid <> 0) \
         SELECT DISTINCT n.nspname::text FROM dependencies \
         JOIN pg_namespace n ON n.oid = dependencies.referenced \
         WHERE dependencies.dependent = (SELECT oid FROM pg_namespace WHERE nspname = $1) \
         AND n.oid <> dependencies.dependent AND n.nspname <> 'pg_catalog'",
    )
    .bind(schema);
    sorted(query.fetch_all(pool).await, "the referenced schemas")
}
