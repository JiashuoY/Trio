//! PostgreSQL storage: one connection pool, and one PostgreSQL schema per component
//! and module.
//!
//! Each schema is created from the SQL its owner brings, once, and marked with the MD5
//! digest of that SQL. Trio is pre-alpha and has no migrations: SQL is edited in place,
//! and a database whose schema came from different SQL is refused.

use std::{fmt, time::Duration};

use axum::{extract::FromRequestParts, http::request::Parts};
use sqlx::{
    AssertSqlSafe, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

/// The namespace of Trio's advisory locks, so they cannot collide with other users of
/// the same database. The value spells "TRIO" in ASCII.
pub const LOCK_NAMESPACE: i32 = 0x5452_494f;

/// The PostgreSQL connection pool every component and module shares.
///
/// Under [`App::start`](crate::App::start) every request carries the store, so a
/// module's handlers take it as an extractor and reach their own schema, and open the
/// transaction an audit record goes into:
///
/// ```no_run
/// use trio_core::{ApiError, Store};
///
/// async fn count(store: Store) -> Result<String, ApiError> {
///     let count: i64 = trio_core::sqlx::query_scalar("SELECT count(*) FROM greetings.greetings")
///         .fetch_one(store.pool())
///         .await
///         .map_err(|error| ApiError::storage(&error))?;
///     Ok(count.to_string())
/// }
/// ```
#[derive(Clone, Debug)]
pub struct Store {
    pool: PgPool,
}

impl<S: Send + Sync> FromRequestParts<S> for Store {
    type Rejection = crate::ApiError;

    /// The store [`App::start`](crate::App::start) attached to the request; 500 for a
    /// service built without one, such as [`App::build`](crate::App::build).
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Store>().cloned().ok_or_else(|| {
            tracing::error!("a handler asked for the store, but the service has none");
            crate::ApiError::internal()
        })
    }
}

/// How the pool keeps its database connections. Trio holds no values of its own: the
/// application chooses each, and the pool library's own defaults never apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPolicy {
    /// How long a request may wait for a connection, opening one included, before it
    /// fails. Above zero.
    pub acquire_timeout: Duration,
    /// How long a connection may stay unused before it is closed; `None` keeps unused
    /// connections open. Above zero when set.
    pub connection_idle_timeout: Option<Duration>,
    /// How long a connection is used before it is closed and replaced; `None` keeps it
    /// for as long as it works. Above zero when set.
    pub connection_max_lifetime: Option<Duration>,
}

impl PoolPolicy {
    /// Checks that the values hold together: no duration is zero.
    pub fn validate(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.acquire_timeout.is_zero() {
            problems.push("acquire_timeout must be above zero");
        }
        if self
            .connection_idle_timeout
            .is_some_and(|idle| idle.is_zero())
        {
            problems.push("connection_idle_timeout must be above zero when set");
        }
        if self
            .connection_max_lifetime
            .is_some_and(|lifetime| lifetime.is_zero())
        {
            problems.push("connection_max_lifetime must be above zero when set");
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the pool policy does not hold together: {}",
                problems.join("; ")
            ))
        }
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> PoolPolicy {
        PoolPolicy {
            acquire_timeout: Duration::from_secs(23),
            connection_idle_timeout: Some(Duration::from_secs(97)),
            connection_max_lifetime: None,
        }
    }
}

/// A PostgreSQL schema to create from SQL.
///
/// The SQL must not create its own schema: Trio creates it and runs the SQL with the
/// schema first on the search path. It may qualify names, and may reference schemas
/// applied before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// The schema's name: a lowercase letter, then up to 62 lowercase letters, digits,
    /// or underscores.
    pub name: String,
    /// The SQL that creates the schema's tables, functions, and rows.
    pub sql: &'static str,
}

/// Why storage could not be opened or prepared.
#[derive(Debug)]
pub enum StorageError {
    /// PostgreSQL could not be reached.
    Connect(sqlx::Error),
    /// A schema name Trio does not accept.
    InvalidName(String),
    /// The schema exists but was created from different SQL.
    Mismatch {
        /// The schema's name.
        schema: String,
    },
    /// Creating the schema failed.
    Apply {
        /// The schema's name.
        schema: String,
        /// What PostgreSQL said.
        error: sqlx::Error,
    },
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "could not connect to PostgreSQL: {error}"),
            Self::InvalidName(name) => write!(
                formatter,
                "{name:?} is not a valid schema name; use a lowercase letter followed by up to \
                 62 lowercase letters, digits, or underscores"
            ),
            Self::Mismatch { schema } => write!(
                formatter,
                "PostgreSQL schema {schema} was created from different SQL; Trio is pre-alpha \
                 and has no migrations, so drop the schema (or the database) and start again"
            ),
            Self::Apply { schema, error } => {
                write!(
                    formatter,
                    "could not create PostgreSQL schema {schema}: {error}"
                )
            }
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(error) | Self::Apply { error, .. } => Some(error),
            Self::InvalidName(_) | Self::Mismatch { .. } => None,
        }
    }
}

/// Whether `name` matches `^[a-z][a-z0-9_]{0,62}$`.
pub fn valid_schema_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= 63
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

impl Store {
    /// Connects a pool of at most `max_connections`, kept as `policy` says. Connections
    /// are opened as they are needed. A superuser role is accepted with a warning, since
    /// it can bypass the triggers that keep the audit trail append-only.
    pub async fn connect(
        options: PgConnectOptions,
        max_connections: u32,
        policy: &PoolPolicy,
    ) -> Result<Store, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .min_connections(0)
            .acquire_timeout(policy.acquire_timeout)
            .idle_timeout(policy.connection_idle_timeout)
            .max_lifetime(policy.connection_max_lifetime)
            .connect_with(options)
            .await
            .map_err(StorageError::Connect)?;
        let superuser: bool =
            sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                .fetch_one(&pool)
                .await
                .map_err(StorageError::Connect)?;
        if superuser {
            tracing::warn!(
                "the database role is a superuser, which can bypass the append-only audit \
                 trail; connect as an ordinary role"
            );
        }
        Ok(Self { pool })
    }

    /// A store around an existing pool.
    pub fn from_pool(pool: PgPool) -> Store {
        Self { pool }
    }

    /// The connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Creates each schema that does not exist yet, in the given order, in one
    /// transaction. A schema that exists must have been created from the same SQL.
    /// Concurrent calls wait for each other on an advisory lock.
    pub async fn apply(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        let failed = |schema: &str| {
            let schema = schema.to_owned();
            move |error| StorageError::Apply { schema, error }
        };
        let mut transaction = self.pool.begin().await.map_err(StorageError::Connect)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, 0)")
            .bind(LOCK_NAMESPACE)
            .execute(&mut *transaction)
            .await
            .map_err(StorageError::Connect)?;
        for schema in schemas {
            if !valid_schema_name(&schema.name) {
                return Err(StorageError::InvalidName(schema.name.clone()));
            }
            let name = schema.name.as_str();
            let mark = format!(
                "trio-schema md5:{}",
                sqlx::query_scalar::<_, String>("SELECT md5($1)")
                    .bind(schema.sql)
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(failed(name))?
            );
            let existing: Option<Option<String>> = sqlx::query_scalar(
                "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = $1",
            )
            .bind(name)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failed(name))?;
            match existing {
                Some(found) if found.as_deref() == Some(mark.as_str()) => continue,
                Some(_) => {
                    return Err(StorageError::Mismatch {
                        schema: name.to_owned(),
                    });
                }
                None => {}
            }
            // The name was validated above, so it is safe to splice into SQL.
            for statement in [
                format!("CREATE SCHEMA {name}"),
                format!("SET LOCAL search_path TO {name}, pg_catalog"),
            ] {
                sqlx::query(AssertSqlSafe(statement))
                    .execute(&mut *transaction)
                    .await
                    .map_err(failed(name))?;
            }
            sqlx::raw_sql(schema.sql)
                .execute(&mut *transaction)
                .await
                .map_err(failed(name))?;
            for statement in [
                format!("COMMENT ON SCHEMA {name} IS '{mark}'"),
                "SET LOCAL search_path TO DEFAULT".to_owned(),
            ] {
                sqlx::query(AssertSqlSafe(statement))
                    .execute(&mut *transaction)
                    .await
                    .map_err(failed(name))?;
            }
        }
        transaction.commit().await.map_err(StorageError::Connect)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_names_are_lowercase_identifiers() {
        for good in ["a", "trio_audit", "greetings2", &"a".repeat(63)] {
            assert!(valid_schema_name(good), "{good}");
        }
        for bad in ["", "1a", "_a", "Trio", "a-b", "a;b", &"a".repeat(64), "a b"] {
            assert!(!valid_schema_name(bad), "{bad}");
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod database_tests {
    use super::*;
    use crate::testing::TestDatabase;

    #[test]
    fn a_pool_policy_must_hold_together() {
        let good = PoolPolicy::for_tests();
        assert_eq!(good.validate(), Ok(()));
        let off = PoolPolicy {
            connection_idle_timeout: None,
            connection_max_lifetime: None,
            ..good.clone()
        };
        assert_eq!(off.validate(), Ok(()));
        for broken in [
            PoolPolicy {
                acquire_timeout: Duration::ZERO,
                ..good.clone()
            },
            PoolPolicy {
                connection_idle_timeout: Some(Duration::ZERO),
                ..good.clone()
            },
            PoolPolicy {
                connection_max_lifetime: Some(Duration::ZERO),
                ..good.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }

    fn schema(name: &str, sql: &'static str) -> Schema {
        Schema {
            name: name.to_owned(),
            sql,
        }
    }

    #[tokio::test]
    async fn applies_schemas_once_in_order() {
        let database = TestDatabase::new().await;
        let store = database.store().await;
        let schemas = [
            schema("first", "CREATE TABLE things (id integer PRIMARY KEY);"),
            schema(
                "second",
                "CREATE TABLE uses (id integer REFERENCES first.things);
                 INSERT INTO first.things VALUES (1); INSERT INTO uses VALUES (1);",
            ),
        ];
        store.apply(&schemas).await.unwrap();
        // A restarted process applies the same SQL again without effect.
        let again = database.store().await;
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
            .store()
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
        .fetch_one(other.store().await.pool())
        .await
        .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn refuses_changed_sql_and_invalid_names() {
        let database = TestDatabase::new().await;
        let store = database.store().await;
        store
            .apply(&[schema("first", "CREATE TABLE things (id integer);")])
            .await
            .unwrap();
        let error = store
            .apply(&[schema("first", "CREATE TABLE things (id bigint);")])
            .await
            .unwrap_err();
        assert!(matches!(&error, StorageError::Mismatch { schema } if schema == "first"));
        assert!(error.to_string().contains("no migrations"), "{error}");

        // A schema made by hand, without Trio's mark, is refused too.
        sqlx::query("CREATE SCHEMA by_hand")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(matches!(
            store.apply(&[schema("by_hand", "SELECT 1;")]).await,
            Err(StorageError::Mismatch { .. })
        ));

        for name in ["Bad", "x; DROP SCHEMA first", ""] {
            assert!(matches!(
                store.apply(&[schema(name, "SELECT 1;")]).await,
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
        let (one, two) = (database.store().await, database.store().await);
        let (left, right) = tokio::join!(one.apply(&schemas), two.apply(&schemas));
        left.unwrap();
        right.unwrap();
    }
}
