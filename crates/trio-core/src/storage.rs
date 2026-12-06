//! Storage: where Trio and the modules keep their records.
//!
//! Storage is an adapter the application's profile chooses at compile time, such as an
//! embedded database in the application's own file or a PostgreSQL server. Trio's
//! engines keep their records through small storage traits each adapter implements, and
//! never through an adapter's own language; modules use their adapter's native access,
//! which the adapter's own crate offers.
//!
//! This module holds what every adapter shares: the [`Store`] handle every request
//! carries, the [`Adapter`] it wraps, the [`Schema`] a component or module declares its
//! storage with, the [`Transaction`] a change and its audit record share, and the
//! [`StorageError`] adapters report.

use std::{
    any::Any,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{extract::FromRequestParts, http::request::Parts};

/// A future a storage operation returns.
pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StorageError>> + Send + 'a>>;

/// A storage adapter: one kind of storage Trio's engines and the modules keep their
/// records in.
///
/// An adapter's crate implements this trait and the storage traits of Trio's engines, and
/// offers modules its native access, such as a connection pool or a table API.
pub trait Adapter: Any + Send + Sync {
    /// The adapter's name, for messages, such as `PostgreSQL`.
    fn name(&self) -> &'static str;

    /// Prepares the schemas components and modules bring, in the given order, in one
    /// transaction. A schema the storage already holds must come from the same
    /// declaration, or the result is [`StorageError::Mismatch`]. A schema that brings
    /// nothing the adapter keeps is refused with [`StorageError::Unsupported`].
    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()>;

    /// Refuses, without reading or writing the storage, schemas this adapter could never
    /// prepare, with the error [`Adapter::apply`] would give for them: a name it does not
    /// accept, or a schema that brings nothing the adapter keeps. Whatever only the
    /// storage can tell, such as a schema whose declaration changed since the storage
    /// recorded it, is left to `apply`. [`App::check`](crate::App::check) runs it, so a
    /// start is refused for these before anything is written. By default it refuses
    /// nothing.
    fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        let _ = schemas;
        Ok(())
    }

    /// Drops these schemas with every record in them and prepares them again, in the
    /// given order, in one transaction: when it fails nothing changes. For development
    /// and tests. Adapters refuse a schema named `trio` or `trio_*`, which holds Trio's
    /// own records.
    fn reset<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()>;

    /// Begins a transaction: changes made in it, and the audit records made with them,
    /// are kept together when it commits, and discarded together when it is dropped.
    fn begin(&self) -> StorageFuture<'_, Box<dyn Transaction>>;
}

/// A transaction of a storage adapter, which the engines' storage traits and the audit
/// trail take so that a change and its record are kept or discarded together.
///
/// Dropping a transaction without committing it discards its changes. An adapter's crate
/// offers its own transaction type with native access; it is this trait's
/// implementation, so a module passes it where a `&mut dyn Transaction` is asked for.
pub trait Transaction: Any + Send {
    /// Commits the changes.
    fn commit(self: Box<Self>) -> StorageFuture<'static, ()>;
}

/// The adapter's own transaction behind `transaction`, or
/// [`StorageError::ForeignTransaction`] when another adapter began it. Adapters use this
/// to reach their native transaction in their implementations of the storage traits.
pub fn downcast<T: Transaction>(transaction: &mut dyn Transaction) -> Result<&mut T, StorageError> {
    let any: &mut dyn Any = transaction;
    any.downcast_mut::<T>()
        .ok_or(StorageError::ForeignTransaction)
}

/// The storage every component and module shares: the adapter the profile chose.
///
/// Under [`App::start`](crate::App::start) every request carries the store, so a
/// handler takes it as an extractor; the adapter's crate offers an extractor of its own
/// with native access.
///
/// A store remembers the modules' schemas it prepared, so that [`Store::reset`] can
/// prepare them again. Clones share what it remembers; a store made anew from an
/// adapter remembers nothing.
#[derive(Clone)]
pub struct Store {
    adapter: Arc<dyn Adapter>,
    resettable: Arc<Mutex<Vec<Schema>>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Store")
            .field("adapter", &self.adapter.name())
            .field("resettable", &self.resettable())
            .finish()
    }
}

impl Store {
    /// A store kept by `adapter`, remembering no schema yet.
    pub fn new(adapter: impl Adapter) -> Store {
        Store {
            adapter: Arc::new(adapter),
            resettable: Arc::default(),
        }
    }

    /// The adapter's name, such as `PostgreSQL`.
    pub fn name(&self) -> &'static str {
        self.adapter.name()
    }

    /// The adapter, when it is an `A`.
    pub fn adapter<A: Adapter>(&self) -> Option<&A> {
        let any: &dyn Any = &*self.adapter;
        any.downcast_ref::<A>()
    }

    /// Prepares these schemas, in order, and remembers each for [`Store::reset`]; see
    /// [`Adapter::apply`]. A schema remembered before under the same name is replaced in
    /// place; a failed apply remembers nothing.
    pub async fn apply(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        self.adapter.apply(schemas).await?;
        self.remember(schemas);
        Ok(())
    }

    /// Refuses schemas the adapter could never prepare, without touching the storage;
    /// see [`Adapter::check`].
    pub(crate) fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        self.adapter.check(schemas)
    }

    /// Prepares the components' schemas and then the modules', in one call of the
    /// adapter, and remembers only the modules'. Trio's own records and the components'
    /// records, including what [`Component::start`](crate::Component::start) seeds, are
    /// never reset.
    pub(crate) async fn prepare(
        &self,
        components: &[Schema],
        modules: &[Schema],
    ) -> Result<(), StorageError> {
        let schemas: Vec<Schema> = components.iter().chain(modules).cloned().collect();
        self.adapter.apply(&schemas).await?;
        self.remember(modules);
        Ok(())
    }

    fn remember(&self, schemas: &[Schema]) {
        let mut resettable = self
            .resettable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for schema in schemas {
            match resettable
                .iter_mut()
                .find(|remembered| remembered.name == schema.name)
            {
                Some(remembered) => *remembered = schema.clone(),
                None => resettable.push(schema.clone()),
            }
        }
    }

    /// The names of the schemas [`Store::reset`] prepares again, in order.
    pub fn resettable(&self) -> Vec<String> {
        self.resettable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|schema| schema.name.clone())
            .collect()
    }

    /// For development and tests: drops every remembered schema with its records and
    /// prepares it again, in one transaction; see [`Adapter::reset`]. Under
    /// [`App::start`](crate::App::start) these are the modules' schemas. Trio's own
    /// records and the components' are kept, and
    /// [`Component::start`](crate::Component::start) is not repeated.
    pub async fn reset(&self) -> Result<(), StorageError> {
        let schemas = self
            .resettable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if schemas.is_empty() {
            return Err(StorageError::Invalid(
                "no module's schema was applied through this store, so there is nothing to \
                 reset"
                    .to_owned(),
            ));
        }
        self.adapter.reset(&schemas).await
    }

    /// Begins a transaction; see [`Adapter::begin`].
    pub async fn begin(&self) -> Result<Box<dyn Transaction>, StorageError> {
        self.adapter.begin().await
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Store {
    type Rejection = crate::ApiError;

    /// The store [`App::start`](crate::App::start) attached to the request; 500 for a
    /// service built without one, such as [`App::build`](crate::App::build).
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Store>().cloned().ok_or_else(|| {
            tracing::error!("a handler asked for the store, but the service has none");
            crate::ApiError::refused(crate::Reason::Internal)
        })
    }
}

/// The storage a component or module keeps its records in, declared for each adapter
/// it supports: SQL for an adapter that keeps SQL schemas, such as PostgreSQL, and table
/// names for an adapter that keeps tables of its own, such as the embedded one. An
/// adapter refuses a schema that brings nothing it keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// The schema's name: a lowercase letter, then up to 62 lowercase letters, digits,
    /// or underscores.
    pub name: String,
    /// The SQL that creates the schema's tables, functions, and rows, for an adapter
    /// that keeps SQL schemas. It must not create the schema itself: the adapter creates
    /// it and runs the SQL with the schema first on the search path. It may qualify
    /// names, and may reference schemas applied before it.
    pub sql: Option<&'static str>,
    /// The names of the schema's tables, without the schema, for an adapter that keeps
    /// tables of its own; each passes [`valid_table_name`].
    pub tables: &'static [&'static str],
}

/// Why storage could not be opened, prepared, read, or changed.
#[derive(Debug)]
pub enum StorageError {
    /// The storage could not be reached, or failed.
    Failed(Box<dyn std::error::Error + Send + Sync>),
    /// A schema name Trio does not accept.
    InvalidName(String),
    /// The storage holds the schema, made from a different declaration (SQL or table
    /// list) than the one given.
    Mismatch {
        /// The schema's name.
        schema: String,
    },
    /// Creating the schema failed.
    Apply {
        /// The schema's name.
        schema: String,
        /// What the storage said.
        error: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A record the storage refuses to keep, such as an audit event over the policy's
    /// caps.
    Invalid(String),
    /// Something the adapter does not keep, such as a schema that brings only SQL to an
    /// adapter without SQL.
    Unsupported(String),
    /// The storage is reached as something the profile refuses, such as a database role.
    Refused(String),
    /// A transaction another adapter began.
    ForeignTransaction,
}

impl StorageError {
    /// A failure of the storage, with the error it reported.
    pub fn failed(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> StorageError {
        StorageError::Failed(error.into())
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(error) => write!(formatter, "storage failed: {error}"),
            Self::InvalidName(name) => write!(
                formatter,
                "{name:?} is not a valid schema name; use a lowercase letter followed by up to \
                 62 lowercase letters, digits, or underscores"
            ),
            Self::Mismatch { schema } => write!(
                formatter,
                "schema {schema} in the storage was made from a different declaration than the \
                 one the application brings; Trio is pre-alpha and has no migrations, so start \
                 again with new storage"
            ),
            Self::Apply { schema, error } => {
                write!(formatter, "could not create schema {schema}: {error}")
            }
            Self::Invalid(message) | Self::Unsupported(message) | Self::Refused(message) => {
                formatter.write_str(message)
            }
            Self::ForeignTransaction => {
                formatter.write_str("the transaction was begun by another storage adapter")
            }
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed(error) | Self::Apply { error, .. } => Some(&**error),
            _ => None,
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

/// Whether `name` may name a table of a [`Schema`]: by the rule for schema names,
/// `^[a-z][a-z0-9_]{0,62}$`, so a module can use the same table names with either
/// adapter. A table's full name, `<schema>.<table>`, is then at most 127 characters.
pub fn valid_table_name(name: &str) -> bool {
    valid_schema_name(name)
}

/// The text Trio answers times with: UTC with milliseconds, such as
/// `2026-12-05T10:00:00.000Z`, from milliseconds since 1970. Adapters that keep times
/// as numbers write them with it.
pub fn utc_text(milliseconds: i64) -> String {
    let days = milliseconds.div_euclid(86_400_000);
    let in_day = milliseconds.rem_euclid(86_400_000);
    let (year, month, day) = civil_date(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        in_day / 3_600_000,
        in_day / 60_000 % 60,
        in_day / 1_000 % 60,
        in_day % 1_000
    )
}

/// The proleptic Gregorian date `days` after 1970-01-01. The Gregorian calendar repeats
/// every 400 years, 146,097 days, so the date is counted in 400-year eras starting on
/// 1 March, which puts the leap day at the end of each year.
fn civil_date(days: i64) -> (i64, i64, i64) {
    // 719,468 days lie between 0000-03-01 and 1970-01-01.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months from March, each 30 or 31 days, by the 153-day pattern of five months.
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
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

    #[test]
    fn times_are_written_in_utc_with_milliseconds() {
        assert_eq!(utc_text(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_text(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_text(951_868_799_999), "2000-02-29T23:59:59.999Z");
        assert_eq!(utc_text(1_798_243_200_123), "2026-12-26T00:00:00.123Z");
        assert_eq!(utc_text(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(utc_text(4_107_542_400_000), "2100-03-01T00:00:00.000Z");
        // Every day of four centuries counts up by one, across month and year ends.
        let mut previous = civil_date(-1);
        for days in 0..146_097 {
            let date = civil_date(days);
            let next_day = date.2 == previous.2 + 1 && date.1 == previous.1;
            let next_month = date.2 == 1 && (date.1 == previous.1 + 1 || date.1 == 1);
            assert!(next_day || next_month, "{previous:?} then {date:?}");
            previous = date;
        }
        assert_eq!(previous, (2369, 12, 31));
    }

    #[test]
    fn table_names_follow_the_rule_for_schema_names() {
        for good in ["a", "messages", "lines_2", &"a".repeat(63)] {
            assert!(valid_table_name(good), "{good}");
        }
        for bad in ["", "1a", "_a", "Things", "a-b", "a.b", &"a".repeat(64)] {
            assert!(!valid_table_name(bad), "{bad}");
        }
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn store_reset_prepares_again_what_was_applied() {
        use crate::{
            App, Component, Module, Status,
            testing::{TestAdapter, TestAuthentication},
        };
        use axum::Router;

        fn schema(name: &str, sql: &'static str) -> Schema {
            Schema {
                name: name.to_owned(),
                sql: Some(sql),
                tables: &[],
            }
        }

        let (store, adapter) = TestAdapter::store();
        let nothing = store.reset().await.unwrap_err();
        assert!(
            matches!(&nothing, StorageError::Invalid(message) if message.contains("nothing to reset")),
            "{nothing}"
        );
        assert!(adapter.resets().is_empty());

        store
            .apply(&[schema("a", "SELECT 1;"), schema("b", "SELECT 1;")])
            .await
            .unwrap();
        // The same name replaces the earlier schema in its place.
        store.apply(&[schema("b", "SELECT 2;")]).await.unwrap();
        // A failed apply is not remembered.
        let refused = store
            .apply(&[schema("c", "SELECT 1;"), schema("Bad", "SELECT 1;")])
            .await
            .unwrap_err();
        assert!(matches!(refused, StorageError::InvalidName(_)), "{refused}");
        assert_eq!(store.resettable(), ["a", "b"]);
        // Clones share what the store remembers; a store made anew remembers nothing.
        assert_eq!(store.clone().resettable(), ["a", "b"]);
        assert!(Store::new(adapter.clone()).resettable().is_empty());
        store.reset().await.unwrap();
        assert_eq!(adapter.resets(), [["a", "b"]]);
        // Trio's own schemas are never reset.
        for own in ["trio", "trio_things"] {
            let refused = adapter
                .reset(&[schema("a", "SELECT 1;"), schema(own, "SELECT 1;")])
                .await
                .unwrap_err();
            assert!(
                matches!(&refused, StorageError::Invalid(message) if message.contains("Trio's own records")),
                "{refused}"
            );
        }
        assert_eq!(adapter.resets(), [["a", "b"]]);

        // App::start remembers the modules' schemas in dependency order, and not the
        // components'.
        struct Keeper;
        impl Component for Keeper {
            fn name(&self) -> &'static str {
                "keeper"
            }
            fn schema(&self) -> Option<Schema> {
                Some(schema("c", "SELECT 1;"))
            }
        }
        const M1: Module = Module {
            id: "m1",
            name: "First",
            summary: "Comes first.",
            status: Status::Active,
            requirements: &[],
            requires: &[],
            api_prefix: Some("/api/v1/m1"),
        };
        const M2: Module = Module {
            id: "m2",
            name: "Second",
            summary: "Needs the first.",
            requires: &["m1"],
            api_prefix: Some("/api/v1/m2"),
            ..M1
        };
        let (store, adapter) = TestAdapter::store();
        let _ = App::new()
            .module(M2, Router::new())
            .module(M1, Router::new())
            .postgres_sql("m2", "SELECT 1;")
            .embedded_tables("m1", &["things"])
            .component(TestAuthentication)
            .component(Keeper)
            .start(&store)
            .await
            .unwrap();
        assert_eq!(adapter.applied(), ["c", "m1", "m2"]);
        assert_eq!(store.resettable(), ["m1", "m2"]);
        store.reset().await.unwrap();
        assert_eq!(adapter.resets(), [["m1", "m2"]]);
    }

    #[test]
    fn a_transaction_of_another_adapter_is_refused() {
        struct Mine;
        struct Theirs;
        impl Transaction for Mine {
            fn commit(self: Box<Self>) -> StorageFuture<'static, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        impl Transaction for Theirs {
            fn commit(self: Box<Self>) -> StorageFuture<'static, ()> {
                Box::pin(async { Ok(()) })
            }
        }
        let mut mine: Box<dyn Transaction> = Box::new(Mine);
        assert!(downcast::<Mine>(&mut *mine).is_ok());
        assert!(matches!(
            downcast::<Theirs>(&mut *mine),
            Err(StorageError::ForeignTransaction)
        ));
    }
}
