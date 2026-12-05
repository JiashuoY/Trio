//! Helpers for tests that need a real PostgreSQL server: each [`TestDatabase`] is a
//! fresh database, dropped again when the test ends.

use std::{
    process,
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use sqlx::{
    AssertSqlSafe, Connection, PgConnection,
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
