//! Storage: where Trio and the modules keep their records.
//!
//! Storage is an adapter the application's profile chooses at compile time, such as an
//! embedded database in the application's own file or a PostgreSQL server. Trio's
//! engines keep their records through small storage traits each adapter implements, and
//! never through an adapter's own language; modules use their adapter's native access,
//! which the adapter's own crate offers.
//!
//! This module holds what every adapter shares: the [`Store`] handle every request
//! carries, the [`Adapter`] it wraps, the [`Transaction`] a change and its audit record
//! share, and the [`StorageError`] adapters report.

use std::{any::Any, fmt, future::Future, pin::Pin, sync::Arc};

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

    /// Prepares the schemas components and modules bring, in the given order. An adapter
    /// that keeps no schemas refuses any with [`StorageError::Unsupported`].
    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()>;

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
#[derive(Clone)]
pub struct Store {
    adapter: Arc<dyn Adapter>,
}

impl fmt::Debug for Store {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Store")
            .field("adapter", &self.adapter.name())
            .finish()
    }
}

impl Store {
    /// A store kept by `adapter`.
    pub fn new(adapter: impl Adapter) -> Store {
        Store {
            adapter: Arc::new(adapter),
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

    /// Prepares these schemas, in order; see [`Adapter::apply`].
    pub async fn apply(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        self.adapter.apply(schemas).await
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
            crate::ApiError::internal()
        })
    }
}

/// A SQL schema to create, for an adapter that keeps SQL schemas.
///
/// The SQL must not create its own schema: the adapter creates it and runs the SQL with
/// the schema first on the search path. It may qualify names, and may reference schemas
/// applied before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// The schema's name: a lowercase letter, then up to 62 lowercase letters, digits,
    /// or underscores.
    pub name: String,
    /// The SQL that creates the schema's tables, functions, and rows.
    pub sql: &'static str,
}

/// Why storage could not be opened, prepared, read, or changed.
#[derive(Debug)]
pub enum StorageError {
    /// The storage could not be reached, or failed.
    Failed(Box<dyn std::error::Error + Send + Sync>),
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
        /// What the storage said.
        error: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A record the storage refuses to keep, such as an audit event over the policy's
    /// caps.
    Invalid(String),
    /// Something the adapter does not keep, such as a SQL schema in an adapter without
    /// SQL.
    Unsupported(String),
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
                "schema {schema} was created from different SQL; Trio is pre-alpha and has no \
                 migrations, so drop the schema (or the database) and start again"
            ),
            Self::Apply { schema, error } => {
                write!(formatter, "could not create schema {schema}: {error}")
            }
            Self::Invalid(message) | Self::Unsupported(message) => formatter.write_str(message),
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
