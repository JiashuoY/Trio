//! The embedded storage adapter of Trio: every record in one file the application
//! opens itself, with no database server, on [redb](https://docs.rs/redb).
//!
//! Trio's engines keep their records in tables whose names start with `trio_`, and the
//! core keeps two of its own: `trio_core.owner`, the profile the file belongs to, claimed
//! at its first start, and `trio_core.starts`, the policy digest of every start. Modules
//! keep theirs in tables of their own, which each module declares with
//! `App::embedded_tables` and which are named after its schema, `Module::schema`, its ID
//! with underscores: the table `messages` of the module `greetings` is
//! `greetings.messages`. Each table maps text keys, in byte order, to JSON values, and
//! a module reaches no table it did not declare. A handler takes [`Embedded`] as an
//! extractor, reads in a [`ReadTransaction`], and changes records in a
//! [`WriteTransaction`] it shares with the audit record of its change:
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
//! at most the [`EmbeddedPolicy`]'s wait, and then fails. Reads never wait. The adapter
//! keeps no row-level security. Trio is pre-alpha and has no migrations: the file
//! records each module's declared tables and refuses a changed declaration, and a
//! record Trio cannot read is reported, never converted; start again with a new file.
//!
//! For development and tests, `Store::reset` empties the modules' declared tables in
//! one write: Trio's own tables, the owner and the start history included, and the
//! components' are kept.

use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{extract::FromRequestParts, http::request::Parts};
use redb::{
    Database, ReadableDatabase, ReadableTable, TableDefinition, TableError, TableHandle,
    backends::InMemoryBackend,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex, OwnedMutexGuard};
use trio_core::{
    Adapter, ApiError, Schema, StorageError, StorageFuture, Store, valid_schema_name,
    valid_table_name,
};

mod audit;
mod guard;
mod identity;
mod owner;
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

/// The table that records each module's declared tables: the schema's name, and the
/// sorted JSON array of its table names.
pub(crate) const SCHEMAS: JsonTable = JsonTable::new("trio_storage.schemas");

/// The full names, `<schema>.<table>`, of the tables applied schemas declare.
type Declared = Arc<RwLock<BTreeSet<String>>>;

/// The embedded adapter: one database file every component and module shares.
#[derive(Clone)]
pub struct Embedded {
    database: Arc<Database>,
    writer: Arc<Mutex<()>>,
    write_wait_timeout: Duration,
    declared: Declared,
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
    /// writes taking turns as `policy` says. One process at a time may have the file
    /// open, because redb locks it: a second open fails while the first is open.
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
            declared: Declared::default(),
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
        self.refuse_when_broken()?;
        Ok(ReadTransaction {
            inner: self.database.begin_read().map_err(failed)?,
            declared: Arc::clone(&self.declared),
        })
    }

    /// Begins a write, once the write before it has committed or been dropped. Fails
    /// when that takes longer than the policy's `write_wait_timeout`.
    pub async fn write(&self) -> Result<WriteTransaction, StorageError> {
        self.refuse_when_broken()?;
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
            declared: Arc::clone(&self.declared),
            _writer: writer,
        })
    }

    #[cfg(feature = "testing")]
    fn refuse_when_broken(&self) -> Result<(), StorageError> {
        if self.broken.load(std::sync::atomic::Ordering::SeqCst) {
            Err(failed("the storage was broken for a test"))
        } else {
            Ok(())
        }
    }

    #[cfg(not(feature = "testing"))]
    fn refuse_when_broken(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

impl Adapter for Embedded {
    fn name(&self) -> &'static str {
        "embedded"
    }

    /// Records each schema's declared tables, in one write, and makes them reachable.
    /// A schema recorded before must declare the same tables, or the result is
    /// [`StorageError::Mismatch`]; one that declares none, such as a schema with SQL
    /// alone, is refused. The tables themselves are created when first written. The
    /// names `trio` and `trio_*` are Trio's own.
    fn apply<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            if schemas.is_empty() {
                return Ok(());
            }
            let mut write = self.write().await?;
            apply_in(&mut write, schemas)?;
            // Before the next write may begin, so that a reset committed after this
            // apply is not undone here.
            write
                .commit_then(|| {
                    self.declared
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend(full_names(schemas));
                })
                .await
        })
    }

    /// Refuses a name Trio keeps for its own records or does not accept, a schema that
    /// declares no tables, and an invalid table name, without opening a write.
    fn check(&self, schemas: &[Schema]) -> Result<(), StorageError> {
        checked(schemas).map(drop)
    }

    /// Deletes every table of these schemas, in reverse order, and records their
    /// declarations again, in order, in one write: when it fails nothing changes. The
    /// names `trio` and `trio_*`, which hold Trio's own records, are refused.
    fn reset<'a>(&'a self, schemas: &'a [Schema]) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let mut write = self.write().await?;
            reset_in(&mut write, schemas)?;
            // Before the next write may begin, so that an apply or reset committed after
            // this one is not undone here, and in one change, so that a concurrent
            // request never finds the tables undeclared.
            write
                .commit_then(|| {
                    let mut declared = self
                        .declared
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    for schema in schemas {
                        let prefix = format!("{}.", schema.name);
                        declared.retain(|name| !name.starts_with(&prefix));
                    }
                    declared.extend(full_names(schemas));
                })
                .await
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
            ApiError::refused(trio_core::Reason::Internal)
        })
    }
}

/// The full names, `<schema>.<table>`, of the tables `schemas` declare.
fn full_names(schemas: &[Schema]) -> impl Iterator<Item = String> + '_ {
    schemas.iter().flat_map(|schema| {
        schema
            .tables
            .iter()
            .map(move |table| format!("{}.{table}", schema.name))
    })
}

/// Whether `name`, a schema's or a table's, is one Trio keeps for its own records.
fn trios_own(name: &str) -> bool {
    name == "trio" || name.starts_with("trio_") || name.starts_with("trio.")
}

/// The name and the sorted, distinct table names of each schema, once every schema has
/// a name a module may use and declares tables with valid names.
fn checked(schemas: &[Schema]) -> Result<Vec<(&str, Vec<&'static str>)>, StorageError> {
    schemas
        .iter()
        .map(|schema| {
            let name = schema.name.as_str();
            if trios_own(name) {
                return Err(StorageError::Invalid(format!(
                    "schema {name} is Trio's own: the names trio and trio_* hold Trio's own \
                     records"
                )));
            }
            if !valid_schema_name(name) {
                return Err(StorageError::InvalidName(name.to_owned()));
            }
            if schema.tables.is_empty() {
                return Err(StorageError::Unsupported(format!(
                    "schema {name} declares no tables, which the embedded adapter keeps; a \
                     module declares its tables with App::embedded_tables"
                )));
            }
            if let Some(table) = schema.tables.iter().find(|table| !valid_table_name(table)) {
                return Err(StorageError::Invalid(format!(
                    "schema {name} declares table name {table:?}, which is not a lowercase \
                     letter followed by up to 62 lowercase letters, digits, or underscores"
                )));
            }
            let mut tables = schema.tables.to_vec();
            tables.sort_unstable();
            tables.dedup();
            Ok((name, tables))
        })
        .collect()
}

/// Records the declared tables of each schema in `write`, in order: a schema recorded
/// before must declare the same tables.
fn apply_in(write: &mut WriteTransaction, schemas: &[Schema]) -> Result<(), StorageError> {
    for (name, tables) in checked(schemas)? {
        match write.get_from::<Vec<String>>(SCHEMAS, name)? {
            Some(recorded) if recorded == tables => {}
            Some(_) => {
                return Err(StorageError::Mismatch {
                    schema: name.to_owned(),
                });
            }
            None => write.put_into(SCHEMAS, name, &tables)?,
        }
    }
    Ok(())
}

/// Deletes every table of each schema in `write`, in reverse order, with its record,
/// then records the declarations again, in order.
fn reset_in(write: &mut WriteTransaction, schemas: &[Schema]) -> Result<(), StorageError> {
    let checked = checked(schemas)?;
    for (name, _) in checked.iter().rev() {
        let prefix = format!("{name}.");
        let tables: Vec<_> = write
            .inner
            .list_tables()
            .map_err(failed)?
            .filter(|table| table.name().starts_with(&prefix))
            .collect();
        for table in tables {
            write.inner.delete_table(table).map_err(failed)?;
        }
        write.remove_from(SCHEMAS, name)?;
    }
    for (name, tables) in &checked {
        write.put_into(SCHEMAS, name, tables)?;
    }
    Ok(())
}

/// A module's table `name`, which an applied schema declared.
fn module_table<'n>(
    declared: &RwLock<BTreeSet<String>>,
    name: &'n str,
) -> Result<TableDefinition<'n, &'static str, &'static [u8]>, StorageError> {
    if trios_own(name) {
        return Err(StorageError::Invalid(format!(
            "{name:?} is not a table name a module may use; Trio keeps trio, trio_*, and \
             trio.* for its own records"
        )));
    }
    let known = declared
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(name);
    if known {
        Ok(TableDefinition::new(name))
    } else {
        Err(StorageError::Invalid(format!(
            "table {name} is not declared; a module declares its tables with \
             App::embedded_tables and names them <its schema>.<table>, such as \
             greetings.messages"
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
    declared: Declared,
}

impl ReadTransaction {
    /// The value kept under `key` in a module's table, if any.
    pub fn get<V: DeserializeOwned>(
        &self,
        table: &str,
        key: &str,
    ) -> Result<Option<V>, StorageError> {
        self.get_from(module_table(&self.declared, table)?, key)
    }

    /// Every key of a module's table that starts with `prefix`, with its value, in key
    /// order. An empty prefix lists the whole table.
    pub fn entries<V: DeserializeOwned>(
        &self,
        table: &str,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        self.entries_from(module_table(&self.declared, table)?, prefix)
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
    declared: Declared,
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
        self.get_from(module_table(&self.declared, table)?, key)
    }

    /// Every key of a module's table that starts with `prefix`, with its value, in key
    /// order, including changes made in this transaction.
    pub fn entries<V: DeserializeOwned>(
        &self,
        table: &str,
        prefix: &str,
    ) -> Result<Vec<(String, V)>, StorageError> {
        self.entries_from(module_table(&self.declared, table)?, prefix)
    }

    /// Keeps `value` under `key` in a module's table, replacing any value there.
    pub fn put<V: Serialize>(
        &mut self,
        table: &str,
        key: &str,
        value: &V,
    ) -> Result<(), StorageError> {
        self.put_into(module_table(&self.declared, table)?, key, value)
    }

    /// Removes `key` from a module's table. Returns whether it was there.
    pub fn remove(&mut self, table: &str, key: &str) -> Result<bool, StorageError> {
        self.remove_from(module_table(&self.declared, table)?, key)
    }

    /// Commits the changes.
    pub async fn commit(self) -> Result<(), StorageError> {
        self.commit_then(|| {}).await
    }

    /// Commits the changes and, once they are kept, runs `then` before the next write
    /// may begin.
    async fn commit_then(self, then: impl FnOnce()) -> Result<(), StorageError> {
        let WriteTransaction { inner, _writer, .. } = self;
        // Committing writes the file and waits for the disk.
        tokio::task::spawn_blocking(move || inner.commit())
            .await
            .map_err(failed)?
            .map_err(failed)?;
        then();
        drop(_writer);
        Ok(())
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
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;

    /// The made-up greetings module's schema, declaring three tables.
    fn greetings_schema() -> Schema {
        Schema {
            name: "greetings".to_owned(),
            sql: None,
            tables: &["messages", "other", "counts"],
        }
    }

    /// A made-up notes module's schema, declaring one table.
    fn notes_schema() -> Schema {
        Schema {
            name: "notes".to_owned(),
            sql: None,
            tables: &["notes"],
        }
    }

    /// An adapter kept in memory, with the greetings schema applied.
    async fn greetings() -> Embedded {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        embedded.apply(&[greetings_schema()]).await.unwrap();
        embedded
    }

    /// A path for a database file in a directory of its own, removed with
    /// `std::fs::remove_dir_all` on the path's parent.
    fn file_path(test: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "trio-embedded-test-{test}-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        directory.join("trio.redb")
    }

    #[tokio::test]
    async fn writes_are_kept_when_committed_and_discarded_when_dropped() {
        let embedded = greetings().await;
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
        let embedded = greetings().await;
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
        let embedded = greetings().await;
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
        let path = file_path("records");
        {
            let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
            embedded.apply(&[greetings_schema()]).await.unwrap();
            let mut write = embedded.write().await.unwrap();
            write.put("greetings.messages", "a", &"kept").unwrap();
            write.commit().await.unwrap();
        }
        let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
        embedded.apply(&[greetings_schema()]).await.unwrap();
        let kept: Option<String> = embedded
            .read()
            .unwrap()
            .get("greetings.messages", "a")
            .unwrap();
        assert_eq!(kept.as_deref(), Some("kept"));
        drop(embedded);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn a_second_open_of_the_same_file_is_refused() {
        let path = file_path("second-open");
        let first = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
        let refused = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap_err();
        assert!(matches!(refused, StorageError::Failed(_)), "{refused}");
        // Once the first is closed, the file opens again.
        drop(first);
        drop(Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn declared_tables_are_recorded_and_a_changed_declaration_is_refused() {
        let path = file_path("declared");
        let changed = Schema {
            tables: &["messages", "counts"],
            ..greetings_schema()
        };
        let expected = BTreeMap::from([(
            "greetings".to_owned(),
            vec![
                "counts".to_owned(),
                "messages".to_owned(),
                "other".to_owned(),
            ],
        )]);
        {
            let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
            // Nothing to apply writes nothing.
            embedded.apply(&[]).await.unwrap();
            assert!(embedded.table_names().is_empty());
            embedded.apply(&[greetings_schema()]).await.unwrap();
            assert_eq!(embedded.declared(), expected);
            // The same tables in another order, or named twice, are the same declaration.
            let same = Schema {
                tables: &["other", "counts", "messages", "counts"],
                ..greetings_schema()
            };
            embedded.apply(&[same]).await.unwrap();
            match embedded.apply(std::slice::from_ref(&changed)).await {
                Err(StorageError::Mismatch { schema }) => assert_eq!(schema, "greetings"),
                other => panic!("expected a mismatch, got {other:?}"),
            }
            assert_eq!(embedded.declared(), expected);
        }
        // A restarted process brings the same declaration, or is refused.
        let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
        embedded.apply(&[greetings_schema()]).await.unwrap();
        let refused = embedded.apply(&[changed]).await.unwrap_err();
        assert!(
            matches!(&refused, StorageError::Mismatch { schema } if schema == "greetings"),
            "{refused}"
        );
        assert_eq!(
            refused.to_string(),
            "schema greetings in the storage was made from a different declaration than the one \
             the application brings; Trio is pre-alpha and has no migrations, so start again \
             with new storage"
        );
        // A failed apply records nothing: the schema before the mismatched one is not
        // recorded either.
        let refused = embedded
            .apply(&[
                notes_schema(),
                Schema {
                    tables: &["messages"],
                    ..greetings_schema()
                },
            ])
            .await
            .unwrap_err();
        assert!(
            matches!(refused, StorageError::Mismatch { .. }),
            "{refused}"
        );
        assert_eq!(embedded.declared(), expected);
        let unreachable = embedded.read().unwrap().get::<String>("notes.notes", "a");
        assert!(matches!(unreachable, Err(StorageError::Invalid(_))));
        drop(embedded);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn sql_without_tables_and_trios_names_are_refused() {
        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let sql_only = Schema {
            name: "greetings".to_owned(),
            sql: Some("CREATE TABLE greetings (text text)"),
            tables: &[],
        };
        let refused = embedded
            .apply(std::slice::from_ref(&sql_only))
            .await
            .unwrap_err();
        match &refused {
            StorageError::Unsupported(message) => assert_eq!(
                message,
                "schema greetings declares no tables, which the embedded adapter keeps; a module \
                 declares its tables with App::embedded_tables"
            ),
            other => panic!("expected the schema to be refused, got {other}"),
        }
        // The check refuses it the same way, without a write.
        assert_eq!(
            Adapter::check(&embedded, std::slice::from_ref(&sql_only))
                .unwrap_err()
                .to_string(),
            refused.to_string()
        );
        let with_tables = |name: &str, tables: &'static [&'static str]| Schema {
            name: name.to_owned(),
            sql: None,
            tables,
        };
        for (schema, invalid) in [
            (with_tables("trio", &["things"]), true),
            (with_tables("trio_audit", &["events"]), true),
            (with_tables("trio_storage", &["schemas"]), true),
            (with_tables("trio_core", &["owner", "starts"]), true),
            (with_tables("greetings", &["Messages"]), true),
            (with_tables("greetings", &["a.b"]), true),
            (with_tables("Greetings", &["messages"]), false),
        ] {
            for result in [
                Adapter::check(&embedded, std::slice::from_ref(&schema)),
                embedded.apply(std::slice::from_ref(&schema)).await,
                embedded.reset(std::slice::from_ref(&schema)).await,
            ] {
                match result {
                    Err(StorageError::Invalid(_)) if invalid => {}
                    Err(StorageError::InvalidName(name)) if !invalid => {
                        assert_eq!(name, schema.name);
                    }
                    other => panic!("{schema:?}: expected a refusal, got {other:?}"),
                }
            }
        }
        // SQL is ignored next to tables.
        embedded
            .apply(&[Schema {
                tables: &["messages"],
                ..sql_only
            }])
            .await
            .unwrap();
        assert_eq!(embedded.declared().len(), 1);
        // A module's ID that merely starts with the letters is not Trio's.
        embedded
            .apply(&[with_tables("triolet", &["notes"])])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn only_declared_tables_are_reachable() {
        let embedded = greetings().await;
        let mut write = embedded.write().await.unwrap();
        write.put("greetings.messages", "a", &"hello").unwrap();
        for table in [
            "greetings.missing",
            "notes.notes",
            "greetings",
            "messages",
            "greetings-messages",
        ] {
            let refusals = [
                write.get::<String>(table, "a").err(),
                write.entries::<String>(table, "").err(),
                write.put(table, "a", &"hello").err(),
                write.remove(table, "a").err(),
                embedded.read().unwrap().get::<String>(table, "a").err(),
                embedded.read().unwrap().entries::<String>(table, "").err(),
            ];
            for refusal in refusals {
                match refusal {
                    Some(StorageError::Invalid(message)) => assert_eq!(
                        message,
                        format!(
                            "table {table} is not declared; a module declares its tables with \
                             App::embedded_tables and names them <its schema>.<table>, such as \
                             greetings.messages"
                        )
                    ),
                    other => panic!("{table}: expected a refusal, got {other:?}"),
                }
            }
        }
        // Trio's tables are refused to modules whatever is declared.
        for table in [
            "trio",
            "trio_audit.events",
            "trio_storage.schemas",
            "trio_core.owner",
            "trio.anything",
        ] {
            let refused = write.get::<Value>(table, "a").unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("Trio keeps trio, trio_*, and trio.*"),
                "{table}: {refused}"
            );
            assert!(write.put(table, "a", &"forged").is_err(), "{table}");
        }
        write.commit().await.unwrap();
        let entries: Vec<(String, String)> = embedded
            .read()
            .unwrap()
            .entries("greetings.messages", "")
            .unwrap();
        assert_eq!(entries, [("a".to_owned(), "hello".to_owned())]);
    }

    #[tokio::test]
    async fn reset_empties_the_declared_schemas() {
        let embedded = greetings().await;
        embedded.apply(&[notes_schema()]).await.unwrap();
        let mut write = embedded.write().await.unwrap();
        write.put("greetings.messages", "a", &"hello").unwrap();
        write.put("greetings.counts", "hello", &1_u64).unwrap();
        write.put("notes.notes", "a", &"kept").unwrap();
        write.commit().await.unwrap();
        let declared = embedded.declared();
        assert_eq!(
            embedded.table_names(),
            [
                "greetings.counts",
                "greetings.messages",
                "notes.notes",
                "trio_storage.schemas"
            ]
        );

        // A reset that fails changes nothing.
        embedded.break_storage();
        assert!(embedded.reset(&[greetings_schema()]).await.is_err());
        embedded.mend_storage();
        assert_eq!(embedded.records("greetings.messages").len(), 1);
        // Neither does one whose write is dropped before it commits.
        let mut write = embedded.write().await.unwrap();
        reset_in(&mut write, &[greetings_schema(), notes_schema()]).unwrap();
        drop(write);
        assert_eq!(embedded.records("greetings.messages").len(), 1);
        assert_eq!(embedded.records("greetings.counts").len(), 1);
        assert_eq!(embedded.declared(), declared);
        assert_eq!(embedded.table_names().len(), 4);

        embedded.reset(&[greetings_schema()]).await.unwrap();
        // The records are gone, and the declarations are kept.
        assert_eq!(
            embedded.table_names(),
            ["notes.notes", "trio_storage.schemas"]
        );
        assert_eq!(embedded.declared(), declared);
        let read = embedded.read().unwrap();
        assert_eq!(read.get::<String>("greetings.messages", "a").unwrap(), None);
        assert!(
            read.entries::<u64>("greetings.counts", "")
                .unwrap()
                .is_empty()
        );
        // Another schema's tables are untouched.
        assert_eq!(
            read.get::<String>("notes.notes", "a").unwrap().as_deref(),
            Some("kept")
        );
        drop(read);
        // The tables are reachable again at once.
        let mut write = embedded.write().await.unwrap();
        write.put("greetings.messages", "b", &"again").unwrap();
        write.commit().await.unwrap();
        assert_eq!(embedded.records("greetings.messages").len(), 1);

        // A reset records the declaration it is given.
        let fewer = Schema {
            tables: &["messages"],
            ..greetings_schema()
        };
        embedded.reset(std::slice::from_ref(&fewer)).await.unwrap();
        assert_eq!(embedded.declared()["greetings"], ["messages"]);
        let read = embedded.read().unwrap();
        assert!(read.get::<u64>("greetings.counts", "hello").is_err());
        assert!(
            read.entries::<String>("greetings.messages", "")
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_first_claim_keeps_the_owner_and_every_start_is_appended() {
        use trio_core::{OwnerStore, owner_refusal, utc_text};

        let path = file_path("owner");
        let first = {
            let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
            let first = embedded
                .claim("Made-up application", "sha256:first")
                .await
                .unwrap();
            assert_eq!(first.previous_policy_digest, None);
            first
        };
        // A restarted process finds the owner it claimed and the start before it.
        let embedded = Embedded::open(&path, &EmbeddedPolicy::for_tests()).unwrap();
        let second = embedded
            .claim("Made-up application", "sha256:second")
            .await
            .unwrap();
        assert_eq!(second.claimed_at, first.claimed_at);
        assert_eq!(
            second.previous_policy_digest.as_deref(),
            Some("sha256:first")
        );
        let owner = embedded.records("trio_core.owner");
        assert_eq!(owner.len(), 1);
        assert_eq!(owner[0].0, "owner");
        assert_eq!(owner[0].1["profile"], "Made-up application");
        let claimed_at = owner[0].1["claimed_at"].as_i64().unwrap();
        assert_eq!(first.claimed_at, utc_text(claimed_at));
        let digests: Vec<(u64, Value)> = embedded
            .starts()
            .into_iter()
            .map(|(position, start)| (position, start["policy_digest"].clone()))
            .collect();
        assert_eq!(
            digests,
            [(1, "sha256:first".into()), (2, "sha256:second".into())]
        );

        // Another profile is refused, and nothing is written.
        match embedded
            .claim("Another made-up application", "sha256:third")
            .await
        {
            Err(StorageError::Refused(message)) => assert_eq!(
                message,
                owner_refusal("Made-up application", "Another made-up application")
            ),
            other => panic!("expected the claim to be refused, got {other:?}"),
        }
        assert_eq!(embedded.records("trio_core.owner"), owner);
        assert_eq!(embedded.starts().len(), 2);
        // So is a claim without a name or a digest, before the storage is touched.
        for (profile, digest) in [("", "sha256:third"), ("Made-up application", "")] {
            let refused = embedded.claim(profile, digest).await.unwrap_err();
            assert!(matches!(refused, StorageError::Invalid(_)), "{refused}");
        }
        // An owner record Trio cannot read is reported.
        embedded
            .put_bytes("trio_core.owner", "owner", b"forged")
            .await;
        let unreadable = embedded
            .claim("Made-up application", "sha256:third")
            .await
            .unwrap_err();
        assert!(
            matches!(unreadable, StorageError::Invalid(_)),
            "{unreadable}"
        );
        assert_eq!(embedded.starts().len(), 2);
        drop(embedded);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_claims_claim_once() {
        use trio_core::OwnerStore;

        let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
        let (left, right) = tokio::join!(
            embedded.claim("Made-up application", "sha256:left"),
            embedded.claim("Made-up application", "sha256:right")
        );
        let (left, right) = (left.unwrap(), right.unwrap());
        assert_eq!(left.claimed_at, right.claimed_at);
        // One of them came first and found no start before it.
        assert_eq!(
            [&left, &right]
                .iter()
                .filter(|ownership| ownership.previous_policy_digest.is_none())
                .count(),
            1
        );
        assert_eq!(embedded.records("trio_core.owner").len(), 1);
        assert_eq!(embedded.starts().len(), 2);
    }

    #[tokio::test]
    async fn a_reset_keeps_the_owner() {
        use trio_core::OwnerStore;

        let embedded = greetings().await;
        embedded
            .claim("Made-up application", "sha256:first")
            .await
            .unwrap();
        let mut write = embedded.write().await.unwrap();
        write.put("greetings.messages", "a", &"hello").unwrap();
        write.commit().await.unwrap();
        embedded.reset(&[greetings_schema()]).await.unwrap();
        // The module's records are gone, and the owner and the start history stay.
        assert_eq!(
            embedded.table_names(),
            [
                "trio_core.owner",
                "trio_core.starts",
                "trio_storage.schemas"
            ]
        );
        assert_eq!(embedded.records("trio_core.owner").len(), 1);
        assert_eq!(embedded.starts().len(), 1);
        let again = embedded
            .claim("Made-up application", "sha256:second")
            .await
            .unwrap();
        assert_eq!(
            again.previous_policy_digest.as_deref(),
            Some("sha256:first")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn racing_apply_and_reset_leave_only_the_recorded_tables_reachable() {
        let fewer = Schema {
            tables: &["messages"],
            ..greetings_schema()
        };
        for _ in 0..50 {
            let embedded = Embedded::in_memory(&EmbeddedPolicy::for_tests()).unwrap();
            let applying = tokio::spawn({
                let embedded = embedded.clone();
                async move { embedded.apply(&[greetings_schema()]).await }
            });
            let resetting = tokio::spawn({
                let embedded = embedded.clone();
                let fewer = fewer.clone();
                async move { embedded.reset(&[fewer]).await }
            });
            // An apply that comes second meets the reset's declaration and is refused.
            match applying.await.unwrap() {
                Ok(()) | Err(StorageError::Mismatch { .. }) => {}
                Err(error) => panic!("{error}"),
            }
            resetting.await.unwrap().unwrap();
            // Whichever wrote first, the reset's declaration is the one recorded and
            // the one that decides which tables are reachable.
            assert_eq!(embedded.declared()["greetings"], ["messages"]);
            let read = embedded.read().unwrap();
            assert_eq!(read.get::<String>("greetings.messages", "a").unwrap(), None);
            for undeclared in ["greetings.counts", "greetings.other"] {
                assert!(read.get::<u64>(undeclared, "a").is_err());
            }
        }
    }
}
