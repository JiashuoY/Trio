//! The PostgreSQL storage adapter of Trio.
//!
//! Trio's engines keep their records in the PostgreSQL schemas `trio_identity`,
//! `trio_audit`, and `trio_guard`, and the core keeps the profile the database belongs
//! to and the policy digest of every start in `trio_core`, each created from the SQL
//! this crate holds; each module keeps its own in the schema `Module::schema` names, its
//! ID with underscores, created from the SQL it brings with `App::postgres_sql`.
//! `App::start` creates the modules' schemas in dependency order, each after the schemas
//! of the modules it requires, so its SQL may refer to theirs. Each schema is created
//! once and marked with the MD5 digest of its SQL. Trio is pre-alpha and has no
//! migrations: SQL is edited in place, and a database whose schema came from different
//! SQL is refused; start again with a new database. A module that brings no SQL is
//! refused by `App::check`, before a start writes anything, the claim included.
//!
//! [`Postgres::connect`] refuses the database role it connects as when the profile's
//! [`RefusedRoles`] say to: a superuser, which bypasses row-level security and can switch
//! triggers off, such as those that keep the owner record, the start history, and the
//! audit trail append-only, and a role with BYPASSRLS, which row-level security does not
//! apply to.
//!
//! For development and tests, `Store::reset` drops the modules' schemas with every
//! record in them and creates them again from their SQL, in one transaction: Trio's own
//! schemas, `trio_core` included, and the components' are kept. A dropped schema takes
//! along what depends on it in other schemas, such as a foreign key that refers to one of
//! its tables.
//!
//! Modules use PostgreSQL natively: a handler takes [`Postgres`] as an extractor and
//! runs its SQL on the [pool](Postgres::pool), or in a [`Transaction`] it shares with
//! the audit record of its change:
//!
//! ```no_run
//! use trio_audit::{Audit, Change};
//! use trio_core::{Actor, ApiError, ClientAddress};
//! use trio_postgres::Postgres;
//!
//! async fn greet(
//!     postgres: Postgres,
//!     audit: Audit,
//!     actor: Actor,
//!     ClientAddress(address): ClientAddress,
//! ) -> Result<String, ApiError> {
//!     let mut transaction = postgres.begin().await.map_err(ApiError::storage)?;
//!     trio_postgres::sqlx::query("INSERT INTO greetings.greetings (text) VALUES ('hello')")
//!         .execute(&mut *transaction)
//!         .await
//!         .map_err(ApiError::storage)?;
//!     let change = Change {
//!         action: "greetings.send",
//!         target: None,
//!         detail: serde_json::json!({}),
//!     };
//!     audit
//!         .record(&mut transaction, &actor, address, change)
//!         .await
//!         .map_err(ApiError::storage)?;
//!     transaction.commit().await.map_err(ApiError::storage)?;
//!     let count: i64 = trio_postgres::sqlx::query_scalar("SELECT count(*) FROM greetings.greetings")
//!         .fetch_one(postgres.pool())
//!         .await
//!         .map_err(ApiError::storage)?;
//!     Ok(count.to_string())
//! }
//! ```

use std::{
    ops::{Deref, DerefMut},
    time::Duration,
};

use axum::{extract::FromRequestParts, http::request::Parts};
use sqlx::{
    AssertSqlSafe, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use trio_core::{Adapter, ApiError, Schema, StorageError, StorageFuture, Store};

mod audit;
mod guard;
mod identity;
mod owner;
#[cfg(feature = "testing")]
pub mod testing;

pub use sqlx;

/// The namespace of Trio's advisory locks, so they cannot collide with other users of
/// the same database. The value spells "TRIO" in ASCII.
pub const LOCK_NAMESPACE: i32 = 0x5452_494f;

/// The schema the audit trail keeps its events in.
pub const AUDIT_SCHEMA: &str = "trio_audit";
/// The schema sign-in keeps its records in.
pub const IDENTITY_SCHEMA: &str = "trio_identity";
/// The schema the guard keeps its settings and switches in.
pub const GUARD_SCHEMA: &str = "trio_guard";
/// The schema the core keeps the profile the database belongs to, and the policy digest
/// of every start, in.
pub const CORE_SCHEMA: &str = "trio_core";

/// A timestamp column as UTC text with milliseconds, such as
/// `2026-12-05T10:00:00.000Z`.
macro_rules! utc {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')"
        )
    };
}
pub(crate) use utc;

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
    /// The database roles the pool refuses to connect as.
    pub refused_roles: RefusedRoles,
}

/// The database roles the pool refuses to connect as, checked when the pool is
/// connected. Each is refused only when its field says so: `false` leaves that
/// protection off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusedRoles {
    /// Refuse to connect as a superuser, which bypasses row-level security and can switch
    /// triggers off.
    pub superuser: bool,
    /// Refuse to connect as a role with BYPASSRLS, which row-level security does not apply
    /// to.
    pub bypass_row_level_security: bool,
}

/// Why `refused` refuses the role `role` with these attributes, or `None`. Superusers
/// are checked first. The attributes are taken as they are: a superuser without
/// BYPASSRLS is refused only when superusers are.
fn refusal(refused: &RefusedRoles, role: &str, superuser: bool, bypass: bool) -> Option<String> {
    if refused.superuser && superuser {
        Some(format!(
            "the database role {role} is a superuser, which bypasses row-level security; the \
             profile refuses it, so connect as an ordinary role"
        ))
    } else if refused.bypass_row_level_security && bypass {
        Some(format!(
            "the database role {role} has BYPASSRLS, which bypasses row-level security; the \
             profile refuses it, so connect as a role without it"
        ))
    } else {
        None
    }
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
            // Made up; refuses nothing, so tests may connect as any role.
            refused_roles: RefusedRoles {
                superuser: false,
                bypass_row_level_security: false,
            },
        }
    }
}

/// The PostgreSQL adapter: one connection pool every component and module shares.
#[derive(Clone, Debug)]
pub struct Postgres {
    pool: PgPool,
}

pub(crate) fn failed(error: sqlx::Error) -> StorageError {
    StorageError::failed(error)
}

impl Postgres {
    /// Connects a pool of at most `max_connections`, kept as `policy` says, and checks
    /// the role it connects as with [`Postgres::refuse_roles`] and the policy's
    /// `refused_roles`: a refused role closes the pool again. Connections are opened as
    /// they are needed. A superuser role the policy does not refuse is accepted with a
    /// warning, since it can bypass the triggers that keep the audit trail append-only.
    pub async fn connect(
        options: PgConnectOptions,
        max_connections: u32,
        policy: &PoolPolicy,
    ) -> Result<Postgres, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .min_connections(0)
            .acquire_timeout(policy.acquire_timeout)
            .idle_timeout(policy.connection_idle_timeout)
            .max_lifetime(policy.connection_max_lifetime)
            .connect_with(options)
            .await
            .map_err(failed)?;
        let postgres = Self { pool };
        let superuser = match postgres.check_role(&policy.refused_roles).await {
            Ok(superuser) => superuser,
            Err(error) => {
                postgres.pool.close().await;
                return Err(error);
            }
        };
        if superuser {
            tracing::warn!(
                "the database role is a superuser, which can bypass the append-only audit \
                 trail; connect as an ordinary role"
            );
        }
        Ok(postgres)
    }

    /// The adapter around an existing pool. It checks nothing about the pool's role;
    /// [`Postgres::refuse_roles`] does.
    pub fn from_pool(pool: PgPool) -> Postgres {
        Self { pool }
    }

    /// Refuses the role the pool connects as, with [`StorageError::Refused`] naming it,
    /// when `refused` says to: a superuser, or a role with BYPASSRLS. [`Postgres::connect`]
    /// checks its pool with the profile's choice; an application can check a pool it
    /// brought itself, such as in its tests.
    pub async fn refuse_roles(&self, refused: &RefusedRoles) -> Result<(), StorageError> {
        self.check_role(refused).await.map(|_| ())
    }

    /// Refuses the pool's role as [`Postgres::refuse_roles`] does, and otherwise says
    /// whether it is a superuser.
    async fn check_role(&self, refused: &RefusedRoles) -> Result<bool, StorageError> {
        let (role, superuser, bypass): (String, bool, bool) = sqlx::query_as(
            "SELECT current_user::text, rolsuper, rolbypassrls FROM pg_roles \
             WHERE rolname = current_user",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(failed)?;
        match refusal(refused, &role, superuser, bypass) {
            Some(message) => Err(StorageError::Refused(message)),
            None => Ok(superuser),
        }
    }

    /// The connection pool, for a module's SQL.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// A store kept by this adapter.
    pub fn store(&self) -> Store {
        Store::new(self.clone())
    }

    /// Begins a transaction a module's SQL and its audit records share.
    pub async fn begin(&self) -> Result<Transaction, StorageError> {
        Ok(Transaction(self.pool.begin().await.map_err(failed)?))
    }

    /// Begins a transaction that holds Trio's advisory lock until it ends, so that
    /// applies and resets wait for each other.
    async fn begin_locked(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, StorageError> {
        let mut transaction = self.pool.begin().await.map_err(failed)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1, 0)")
            .bind(LOCK_NAMESPACE)
            .execute(&mut *transaction)
            .await
            .map_err(failed)?;
        Ok(transaction)
    }

    async fn apply_schemas(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        let mut transaction = self.begin_locked().await?;
        apply_in(&mut transaction, schemas).await?;
        transaction.commit().await.map_err(failed)
    }

    async fn reset_schemas(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        let mut transaction = self.begin_locked().await?;
        for (name, _) in checked(schemas)? {
            if name == "trio" || name.starts_with("trio_") {
                return Err(StorageError::Invalid(format!(
                    "schema {name} holds Trio's own records, which a reset never drops"
                )));
            }
        }
        for schema in schemas.iter().rev() {
            // The name was validated above, so it is safe to splice into SQL.
            sqlx::query(AssertSqlSafe(format!(
                "DROP SCHEMA IF EXISTS {} CASCADE",
                schema.name
            )))
            .execute(&mut *transaction)
            .await
            .map_err(failed)?;
        }
        apply_in(&mut transaction, schemas).await?;
        transaction.commit().await.map_err(failed)
    }
}

/// The name and SQL of each schema, once every name is valid and every schema brings
/// SQL.
fn checked(schemas: &[Schema]) -> Result<Vec<(&str, &'static str)>, StorageError> {
    schemas
        .iter()
        .map(|schema| {
            if !trio_core::valid_schema_name(&schema.name) {
                return Err(StorageError::InvalidName(schema.name.clone()));
            }
            let sql = schema.sql.ok_or_else(|| {
                StorageError::Unsupported(format!(
                    "schema {} brings no SQL, which the PostgreSQL adapter needs; a module gives \
                     its SQL with App::postgres_sql",
                    schema.name
                ))
            })?;
            Ok((schema.name.as_str(), sql))
        })
        .collect()
}

/// Creates each schema that does not exist yet, in the given order, in `transaction`,
/// and checks that each that does was created from the same SQL. Nothing runs until
/// every name is valid and every schema brings SQL.
async fn apply_in(transaction: &mut PgConnection, schemas: &[Schema]) -> Result<(), StorageError> {
    let failed_in = |schema: &str| {
        let schema = schema.to_owned();
        move |error: sqlx::Error| StorageError::Apply {
            schema,
            error: Box::new(error),
        }
    };
    for (name, sql) in checked(schemas)? {
        let mark = format!(
            "trio-schema md5:{}",
            sqlx::query_scalar::<_, String>("SELECT md5($1)")
                .bind(sql)
                .fetch_one(&mut *transaction)
                .await
                .map_err(failed_in(name))?
        );
        let existing: Option<Option<String>> = sqlx::query_scalar(
            "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = $1",
        )
        .bind(name)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(failed_in(name))?;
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
                .map_err(failed_in(name))?;
        }
        sqlx::raw_sql(sql)
            .execute(&mut *transaction)
            .await
            .map_err(failed_in(name))?;
        for statement in [
            format!("COMMENT ON SCHEMA {name} IS '{mark}'"),
            "SET LOCAL search_path TO DEFAULT".to_owned(),
        ] {
            sqlx::query(AssertSqlSafe(statement))
                .execute(&mut *transaction)
                .await
                .map_err(failed_in(name))?;
        }
    }
    Ok(())
}

impl Adapter for Postgres {
    fn name(&self) -> &'static str {
        "PostgreSQL"
    }

    /// Creates each schema that does not exist yet, in the given order, in one
    /// transaction. A schema that exists must have been created from the same SQL, and
    /// a schema without SQL is refused. Concurrent applies and resets wait for each
    /// other on an advisory lock.
    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(self.apply_schemas(schemas))
    }

    /// Refuses an invalid name, or a schema without SQL, without connecting.
    fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        checked(schemas).map(drop)
    }

    /// Drops each schema with `DROP SCHEMA ... CASCADE`, in reverse order, and creates
    /// them again, in order, in one transaction under the same advisory lock. CASCADE
    /// also drops what depends on a schema from outside the list, such as a foreign key
    /// in another schema that refers to one of its tables. `trio` and `trio_*`, which
    /// hold Trio's own records, are refused.
    fn reset<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(self.reset_schemas(schemas))
    }

    fn begin(&self) -> StorageFuture<'_, Box<dyn trio_core::Transaction>> {
        Box::pin(async {
            let transaction = Postgres::begin(self).await?;
            Ok(Box::new(transaction) as Box<dyn trio_core::Transaction>)
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Postgres {
    type Rejection = ApiError;

    /// The adapter of the store the request carries; 500 for a service whose store is
    /// kept by another adapter, or that has none.
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let store = Store::from_request_parts(parts, state).await?;
        store.adapter::<Postgres>().cloned().ok_or_else(|| {
            tracing::error!(
                adapter = store.name(),
                "a handler asked for PostgreSQL, but the store is kept by another adapter"
            );
            ApiError::refused(trio_core::Reason::Internal)
        })
    }
}

/// A PostgreSQL transaction: SQL runs on it through `&mut *transaction`, and the audit
/// trail records in it. Dropping it without committing rolls it back.
#[derive(Debug)]
pub struct Transaction(sqlx::Transaction<'static, sqlx::Postgres>);

impl Transaction {
    /// Commits the transaction.
    pub async fn commit(self) -> Result<(), StorageError> {
        self.0.commit().await.map_err(failed)
    }

    /// Rolls the transaction back.
    pub async fn rollback(self) -> Result<(), StorageError> {
        self.0.rollback().await.map_err(failed)
    }
}

impl Deref for Transaction {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.0
    }
}

impl DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.0
    }
}

impl trio_core::Transaction for Transaction {
    fn commit(self: Box<Self>) -> StorageFuture<'static, ()> {
        Box::pin(Transaction::commit(*self))
    }
}

/// The connection of a PostgreSQL transaction behind `transaction`.
pub(crate) fn connection(
    transaction: &mut dyn trio_core::Transaction,
) -> Result<&mut PgConnection, StorageError> {
    Ok(&mut *trio_core::downcast::<Transaction>(transaction)?)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn roles_are_refused_as_the_policy_says() {
        let superuser = Some(
            "the database role a is a superuser, which bypasses row-level security; the profile \
             refuses it, so connect as an ordinary role",
        );
        let bypass = Some(
            "the database role a has BYPASSRLS, which bypasses row-level security; the profile \
             refuses it, so connect as a role without it",
        );
        // Each role kind, as (rolsuper, rolbypassrls), with what each policy, as
        // (superuser, bypass_row_level_security), answers it.
        let cases = [
            ((false, false), [None, None, None, None]),
            ((true, false), [None, None, superuser, superuser]),
            ((false, true), [None, bypass, None, bypass]),
            ((true, true), [None, bypass, superuser, superuser]),
        ];
        let policies = [(false, false), (false, true), (true, false), (true, true)];
        for ((is_superuser, has_bypass), answers) in cases {
            for ((superuser, bypass_row_level_security), answer) in
                policies.into_iter().zip(answers)
            {
                let refused = RefusedRoles {
                    superuser,
                    bypass_row_level_security,
                };
                assert_eq!(
                    refusal(&refused, "a", is_superuser, has_bypass).as_deref(),
                    answer,
                    "{refused:?} against rolsuper {is_superuser}, rolbypassrls {has_bypass}"
                );
            }
        }
    }
}
