//! The embedded storage adapter of Trio: every record in one file the application
//! opens itself, with no database server, on [redb](https://docs.rs/redb).
//!
//! Trio's engines keep their records in tables whose names start with `trio_`. Modules
//! keep theirs in tables of their own, named after the module, such as
//! `greetings.messages`: each table maps text keys, in byte order, to JSON values. A
//! handler takes [`Embedded`] as an extractor, reads in a [`ReadTransaction`], and
//! changes records in a [`WriteTransaction`] it shares with the audit record of its
//! change:
//!
//! ```no_run
//! use trio_audit::{Audit, Change};
//! use trio_core::{Actor, ApiError, ClientAddress};
//! use trio_embedded::Embedded;
//!
//! async fn greet(
//!     embedded: Embedded,
//!     audit: Audit,
//!     actor: Actor,
//!     ClientAddress(address): ClientAddress,
//! ) -> Result<String, ApiError> {
//!     let mut transaction = embedded.write().await.map_err(ApiError::storage)?;
//!     let count: u64 = transaction
//!         .get("greetings.counts", "hello")
//!         .map_err(ApiError::storage)?
//!         .unwrap_or(0);
//!     transaction
//!         .put("greetings.counts", "hello", &(count + 1))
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
//!     Ok((count + 1).to_string())
//! }
//! ```
//!
//! One write transaction runs at a time; the next waits for it to commit or drop, for
//! at most the [`EmbeddedPolicy`]'s wait, and then fails. Reads never wait. Trio is
//! pre-alpha and has no migrations: a record Trio cannot read is reported, never
//! converted.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{extract::FromRequestParts, http::request::Parts};
use redb::{
    Database, ReadableDatabase, ReadableTable, TableDefinition, TableError, TableHandle,
    backends::InMemoryBackend,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex, OwnedMutexGuard};
use trio_core::{Adapter, ApiError, Schema, StorageError, StorageFuture, Store};

mod audit;
mod guard;
mod identity;
#[cfg(feature = "testing")]
pub mod testing;

pub use redb;

/// How the embedded adapter lets writes take turns. Trio holds no values of its own:
/// the application chooses each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedPolicy {
    /// How long a write may wait for the write before it to commit or drop before it
    /// fails, so one slow write cannot hold up every request that writes, such as
    /// sign-in keeping a session's last use. Above zero.
    pub write_wait_timeout: Duration,
}

impl EmbeddedPolicy {
    /// Checks that the values hold together: the wait is above zero.
    pub fn validate(&self) -> Result<(), String> {
        if self.write_wait_timeout.is_zero() {
            Err(
                "the embedded storage policy does not hold together: write_wait_timeout \
                 must be above zero"
                    .to_owned(),
            )
        } else {
            Ok(())
        }
    }

    /// Made-up values for Trio's own tests. They are not a recommendation: an
    /// application chooses its own.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn for_tests() -> EmbeddedPolicy {
        EmbeddedPolicy {
            write_wait_timeout: Duration::from_secs(19),
        }
    }
}

/// The embedded adapter: one database file every component and module shares.
#[derive(Clone)]
pub struct Embedded {
    database: Arc<Database>,
    writer: Arc<Mutex<()>>,
    write_wait_timeout: Duration,
    #[cfg(feature = "testing")]
    broken: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for Embedded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Embedded").finish_non_exhaustive()
    }
}

pub(crate) fn failed(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> StorageError {
    StorageError::failed(error)
}

impl Embedded {
    /// Opens the database file at `path`, creating it when it does not exist, with
    /// writes taking turns as `policy` says. Only one process may have the file open.
    pub fn open(path: impl AsRef<Path>, policy: &EmbeddedPolicy) -> Result<Embedded, StorageError> {
        policy.validate().map_err(StorageError::Invalid)?;
        Ok(Self::around(
            Database::create(path).map_err(failed)?,
            policy,
        ))
    }

    /// A database kept in memory and lost when the last clone is dropped, such as for
    /// tests, with writes taking turns as `policy` says.
    pub fn in_memory(policy: &EmbeddedPolicy) -> Result<Embedded, StorageError> {
        policy.validate().map_err(StorageError::Invalid)?;
        let database = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(failed)?;
        Ok(Self::around(database, policy))
    }

    fn around(database: Database, policy: &EmbeddedPolicy) -> Embedded {
        Embedded {
            database: Arc::new(database),
            writer: Arc::new(Mutex::new(())),
            write_wait_timeout: policy.write_wait_timeout,
            #[cfg(feature = "testing")]
            broken: Arc::default(),
        }
    }

    /// A store kept by this adapter.
    pub fn store(&self) -> Store {
        Store::new(self.clone())
    }

    /// Begins a read of the records as they are now. Writes committed afterwards are
    /// not seen.
    pub fn read(&self) -> Result<ReadTransaction, StorageError> {
        self.check()?;
        Ok(ReadTransaction {
            inner: self.database.begin_read().map_err(failed)?,
        })
    }

    /// Begins a write, once the write before it has committed or been dropped. Fails
    /// when that takes longer than the policy's `write_wait_timeout`.
    pub async fn write(&self) -> Result<WriteTransaction, StorageError> {
        self.check()?;
        let writer = tokio::time::timeout(
            self.write_wait_timeout,
            Arc::clone(&self.writer).lock_owned(),
        )
        .await
        .map_err(|_| {
            failed(format!(
                "a write waited longer than {:?} for the write before it to end",
                self.write_wait_timeout
            ))
        })?;
        Ok(WriteTransaction {
            inner: self.database.begin_write().map_err(failed)?,
            _writer: writer,
        })
    }

    #[cfg(feature = "testing")]
    fn check(&self) -> Result<(), StorageError> {
        if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
            Err(failed("the storage was broken for a test"))
        } else {
            Ok(())
        }
    }

    #[cfg(not(feature = "testing"))]
    fn check(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

impl Adapter for Embedded {
    fn name(&self) -> &'static str {
        "embedded"
    }

    /// The embedded adapter keeps no SQL: a module that brings a schema is refused.
    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            match schemas.first() {
                None => Ok(()),
                Some(schema) => Err(StorageError::Unsupported(format!(
                    "the embedded adapter keeps no SQL, so it cannot create schema {}; keep the \
                     module's records in its own tables instead",
                    schema.name
                ))),
            }
        })
    }

    fn begin(&self) -> StorageFuture<'_, Box<dyn trio_core::Transaction>> {
        Box::pin(async {
            let transaction = self.write().await?;
            Ok(Box::new(transaction) as Box<dyn trio_core::Transaction>)
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Embedded {
    type Rejection = ApiError;

    /// The adapter of the store the request carries; 500 for a service whose store is
    /// kept by another adapter, or that has none.
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let store = Store::from_request_parts(parts, state).await?;
        store.adapter::<Embedded>().cloned().ok_or_else(|| {
            tracing::error!(
                adapter = store.name(),
                "a handler asked for the embedded adapter, but the store is kept by another \
                 adapter"
            );
            ApiError::internal()
        })
    }
}

/// Whether a module may name a table `name`: 1 to 200 lowercase letters, digits, dots,
/// underscores, or hyphens, starting with a letter, and not `trio` or starting with
/// `trio_` or `trio.`, which Trio keeps for itself.
pub fn valid_table_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= 200
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
        && name != "trio"
        && !name.starts_with("trio_")
        && !name.starts_with("trio.")
}

fn module_table(
    name: &str,
) -> Result<TableDefinition<'_, &'static str, &'static [u8]>, StorageError> {
    if valid_table_name(name) {
        Ok(TableDefinition::new(name))
    } else {
        Err(StorageError::Invalid(format!(
            "{name:?} is not a table name a module may use; use the module's ID, a dot, and a \
             name of lowercase letters, digits, underscores, or hyphens"
        )))
    }
}

/// A table of text keys and JSON values.
pub(crate) type JsonTable = TableDefinition<'static, &'static str, &'static [u8]>;

pub(crate) fn encode<V: Serialize>(value: &V) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(value).map_err(failed)
}

pub(crate) fn decode<V: DeserializeOwned>(
    table: &str,
    key: &str,
    bytes: &[u8],
) -> Result<V, StorageError> {
    serde_json::from_slice(bytes).map_err(|error| {
        StorageError::Invalid(format!(
            "record {key:?} of table {table} is unreadable: {error}"
        ))
    })
}

pub(crate) fn get_in<V: DeserializeOwned>(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    name: &str,
    key: &str,
) -> Result<Option<V>, StorageError> {
    match table.get(key).map_err(failed)? {
        Some(value) => decode(name, key, value.value()).map(Some),
        None => Ok(None),
    }
}

pub(crate) fn entries_in<V: DeserializeOwned>(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    name: &str,
    prefix: &str,
) -> Result<Vec<(String, V)>, StorageError> {
    let mut entries = Vec::new();
    for entry in table.range(prefix..).map_err(failed)? {
        let (key, value) = entry.map_err(failed)?;
        let key = key.value();
        if !key.starts_with(prefix) {
            break;
        }
        entries.push((key.to_owned(), decode(name, key, value.value())?));
    }
    Ok(entries)
}

/// A read of the records as they were when it began.
pub struct ReadTransaction {
    inner: redb::ReadTransaction,
}

impl ReadTransaction {
    /// The value kept under `key` in a module's table, if any.
    pub fn get<V: DeserializeOwned>(
        &self,
        table: &str,
        key: &str,
    ) -> Result<Option<V>, StorageError> {
        self.get_from(module_table(table)?, key)
    }

    /// Every key of a module's table that starts with `prefix`, with its value, in key
    /// order. An empty prefix lists the whole table.
    pub fn entries<V: DeserializeOwned>(
        &self,
        table: &str,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        self.entries_from(module_table(table)?, prefix)
    }

    /// The redb transaction, for reads the table API does not offer. It reads every
    /// table, Trio's included, as a module's SQL can read Trio's schemas with
    /// PostgreSQL. A write offers no such handle: modules change records through the
    /// table API alone, which refuses Trio's table names.
    pub fn redb(&self) -> &redb::ReadTransaction {
        &self.inner
    }

    pub(crate) fn get_from<V: DeserializeOwned>(
        &self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        key: &str,
    ) -> Result<Option<V>, StorageError> {
        match self.inner.open_table(definition) {
            Ok(table) => get_in(&table, definition.name(), key),
            Err(TableError::TableDoesNotExist(_)) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    pub(crate) fn entries_from<V: DeserializeOwned>(
        &self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        match self.inner.open_table(definition) {
            Ok(table) => entries_in(&table, definition.name(), prefix),
            Err(TableError::TableDoesNotExist(_)) => Ok(Vec::new()),
            Err(error) => Err(failed(error)),
        }
    }
}

/// A write: its changes, and the audit records made with them, are kept together when
/// it [commits](WriteTransaction::commit), and discarded together when it is dropped.
pub struct WriteTransaction {
    // Declared before the writer's guard, so the transaction ends before the next
    // write may begin.
    inner: redb::WriteTransaction,
    _writer: OwnedMutexGuard<()>,
}

impl WriteTransaction {
    /// The value kept under `key` in a module's table, including changes made in this
    /// transaction.
    pub fn get<V: DeserializeOwned>(
        &self,
        table: &str,
        key: &str,
    ) -> Result<Option<V>, StorageError> {
        self.get_from(module_table(table)?, key)
    }

    /// Every key of a module's table that starts with `prefix`, with its value, in key
    /// order, including changes made in this transaction.
    pub fn entries<V: DeserializeOwned>(
        &self,
        table: &str,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        self.entries_from(module_table(table)?, prefix)
    }

    /// Keeps `value` under `key` in a module's table, replacing any value there.
    pub fn put<V: Serialize>(
        &mut self,
        table: &str,
        key: &str,
        value: &V,
    ) -> Result<(), StorageError> {
        self.put_into(module_table(table)?, key, value)
    }

    /// Removes `key` from a module's table. Returns whether it was there.
    pub fn remove(&mut self, table: &str, key: &str) -> Result<bool, StorageError> {
        self.remove_from(module_table(table)?, key)
    }

    /// Commits the changes.
    pub async fn commit(self) -> Result<(), StorageError> {
        let WriteTransaction { inner, _writer } = self;
        // Committing writes the file and waits for the disk.
        let committed = tokio::task::spawn_blocking(move || inner.commit())
            .await
            .map_err(failed)?;
        drop(_writer);
        committed.map_err(failed)
    }

    pub(crate) fn get_from<V: DeserializeOwned>(
        &self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        key: &str,
    ) -> Result<Option<V>, StorageError> {
        let table = self.inner.open_table(definition).map_err(failed)?;
        get_in(&table, definition.name(), key)
    }

    pub(crate) fn entries_from<V: DeserializeOwned>(
        &self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        let table = self.inner.open_table(definition).map_err(failed)?;
        entries_in(&table, definition.name(), prefix)
    }

    pub(crate) fn put_into<V: Serialize>(
        &mut self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        key: &str,
        value: &V,
    ) -> Result<(), StorageError> {
        let bytes = encode(value)?;
        let mut table = self.inner.open_table(definition).map_err(failed)?;
        table.insert(key, bytes.as_slice()).map_err(failed)?;
        Ok(())
    }

    pub(crate) fn remove_from(
        &mut self,
        definition: TableDefinition<'_, &'static str, &'static [u8]>,
        key: &str,
    ) -> Result<bool, StorageError> {
        let mut table = self.inner.open_table(definition).map_err(failed)?;
        let removed = table.remove(key).map_err(failed)?.is_some();
        Ok(removed)
    }
}

impl trio_core::Transaction for WriteTransaction {
    fn commit(self: Box<Self>) -> StorageFuture<'static, ()> {
        Box::pin(WriteTransaction::commit(*self))
    }
}

/// The write transaction behind `transaction`.
pub(crate) fn writing(
    transaction: &mut dyn trio_core::Transaction,
) -> Result<&mut WriteTransaction, StorageError> {
    trio_core::downcast::<WriteTransaction>(transaction)
}

/// Milliseconds since 1970, by the system clock.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

/// A length of time in milliseconds.
pub(crate) fn millis(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_name_their_own_tables() {
        for good in [
            "greetings.messages",
            "a",
            "sales-orders.lines_2",
            &"a".repeat(200),
        ] {
            assert!(valid_table_name(good), "{good}");
        }
        for bad in [
            "",
            "trio",
            "trio_audit.events",
            "trio.anything",
            "Greetings.messages",
            "1table",
            ".table",
            "a b",
            &"a".repeat(201),
        ] {
            assert!(!valid_table_name(bad), "{bad}");
        }
        // A module ID that merely starts with the letters is not Trio's.
        assert!(valid_table_name("triolet.notes"));
    }

    #[tokio::test]
    async fn writes_are_kept_when_committed_and_discarded_when_dropped() {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let read = embedded.read().unwrap();
        assert_eq!(read.get::<String>("greetings.messages", "a").unwrap(), None);

        let mut kept = embedded.write().await.unwrap();
        kept.put("greetings.messages", "a", &"hello").unwrap();
        kept.put("greetings.messages", "b", &"hi").unwrap();
        kept.put("greetings.other", "a", &"elsewhere").unwrap();
        assert_eq!(
            kept.get::<String>("greetings.messages", "a")
                .unwrap()
                .as_deref(),
            Some("hello")
        );
        kept.commit().await.unwrap();

        let mut dropped = embedded.write().await.unwrap();
        dropped.put("greetings.messages", "c", &"lost").unwrap();
        assert!(dropped.remove("greetings.messages", "a").unwrap());
        drop(dropped);

        // A read sees the records as they were when it began.
        assert_eq!(read.get::<String>("greetings.messages", "a").unwrap(), None);
        let read = embedded.read().unwrap();
        let entries: Vec<(String, String)> = read.entries("greetings.messages", "").unwrap();
        assert_eq!(
            entries,
            [
                ("a".to_owned(), "hello".to_owned()),
                ("b".to_owned(), "hi".to_owned())
            ]
        );
        let entries: Vec<(String, String)> = read.entries("greetings.messages", "b").unwrap();
        assert_eq!(entries, [("b".to_owned(), "hi".to_owned())]);

        let refused = read.get::<String>("trio_audit.events", "1").unwrap_err();
        assert!(matches!(refused, StorageError::Invalid(_)), "{refused}");
    }

    #[tokio::test]
    async fn a_value_of_another_shape_is_reported() {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let mut write = embedded.write().await.unwrap();
        write.put("greetings.counts", "a", &"many").unwrap();
        let unreadable = write.get::<u64>("greetings.counts", "a").unwrap_err();
        assert!(
            matches!(unreadable, StorageError::Invalid(_)),
            "{unreadable}"
        );
    }

    #[tokio::test]
    async fn writes_wait_for_each_other() {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let first = embedded.write().await.unwrap();
        let waiting = tokio::spawn({
            let embedded = embedded.clone();
            async move {
                let mut second = embedded.write().await.unwrap();
                let count: u64 = second.get("greetings.counts", "a").unwrap().unwrap_or(0);
                second.put("greetings.counts", "a", &(count + 1)).unwrap();
                second.commit().await.unwrap();
            }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        let mut first = first;
        first.put("greetings.counts", "a", &1_u64).unwrap();
        first.commit().await.unwrap();
        waiting.await.unwrap();
        let count: Option<u64> = embedded
            .read()
            .unwrap()
            .get("greetings.counts", "a")
            .unwrap();
        assert_eq!(count, Some(2));
    }

    #[tokio::test]
    async fn a_write_that_waits_too_long_fails() {
        let policy = EmbeddedPolicy {
            write_wait_timeout: Duration::from_millis(50),
        };
        let embedded = Embedded::in_memory(&policy).unwrap();
        let first = embedded.write().await.unwrap();
        let started = std::time::Instant::now();
        let refused = embedded.write().await.err().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(
            refused.to_string().contains("waited longer than 50ms"),
            "{refused}"
        );
        // Once the first write ends, the next begins.
        drop(first);
        embedded.write().await.unwrap();
    }

    #[test]
    fn a_policy_without_a_wait_is_refused() {
        let policy = EmbeddedPolicy {
            write_wait_timeout: Duration::ZERO,
        };
        assert!(
            policy
                .validate()
                .unwrap_err()
                .contains("write_wait_timeout")
        );
        assert!(matches!(
            Embedded::in_memory(&policy),
            Err(StorageError::Invalid(_))
        ));
        EmbeddedPolicy::for_tests().validate().unwrap();
    }

    #[tokio::test]
    async fn a_file_keeps_its_records() {
        let directory = std::env::temp_dir().join(format!(
            "trio-embedded-test-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("trio.redb");
        {
            let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
            let mut write = embedded.write().await.unwrap();
            write.put("greetings.messages", "a", &"kept").unwrap();
            write.commit().await.unwrap();
        }
        let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
        let kept: Option<String> = embedded
            .read()
            .unwrap()
            .get("greetings.messages", "a")
            .unwrap();
        assert_eq!(kept.as_deref(), Some("kept"));
        drop(embedded);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn schemas_are_refused() {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        embedded.apply(&[]).await.unwrap();
        let refused = embedded
            .apply(&[Schema {
                name: "greetings".to_owned(),
                sql: "CREATE TABLE greetings (text text)",
            }])
            .await
            .unwrap_err();
        assert!(matches!(refused, StorageError::Unsupported(_)), "{refused}");
    }
}
