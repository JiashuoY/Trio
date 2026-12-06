//! Helpers for Trio's tests: they reach Trio's own tables, which modules never do,
//! to read records as kept, tamper with them, make them older, or break the storage.

use std::{collections::BTreeMap, sync::atomic::Ordering, time::Duration};

use redb::{ReadableTable, TableDefinition, TableError, TableHandle};
use serde_json::Value;
use trio_core::Store;

use crate::{Embedded, SCHEMAS, audit::EVENTS, millis, owner::STARTS};

/// Milliseconds since 1970, as the adapter keeps times.
pub fn now() -> i64 {
    crate::now()
}

fn table(name: &str) -> TableDefinition<'_, &'static str, &'static [u8]> {
    TableDefinition::new(name)
}

impl Embedded {
    /// The embedded adapter of `store`. Panics for a store of another adapter.
    pub fn of(store: &Store) -> Embedded {
        store
            .adapter::<Embedded>()
            .cloned()
            .expect("the store is kept by the embedded adapter")
    }

    /// The name of every table in the file, Trio's and the modules', sorted.
    pub fn table_names(&self) -> Vec<String> {
        let read = self.read().expect("read the tables");
        let mut names: Vec<String> = read
            .inner
            .list_tables()
            .expect("list the tables")
            .map(|table| table.name().to_owned())
            .collect();
        names.sort();
        names
    }

    /// The tables each schema declares, as the file records them: the embedded
    /// counterpart of the schemas PostgreSQL keeps.
    pub fn declared(&self) -> BTreeMap<String, Vec<String>> {
        self.read()
            .expect("read the declarations")
            .entries_from(SCHEMAS, "")
            .expect("declarations are JSON")
            .into_iter()
            .collect()
    }

    /// Every record of a table with text keys, Trio's or a module's, as JSON, in key
    /// order.
    pub fn records(&self, name: &str) -> Vec<(String, Value)> {
        self.read()
            .expect("read the records")
            .entries_from(table(name), "")
            .expect("records are JSON")
    }

    /// Every audit event as kept, oldest first, with its position.
    pub fn events(&self) -> Vec<(u64, Value)> {
        self.positioned(EVENTS)
    }

    /// Every start as kept, oldest first, with its position: when it started and its
    /// policy digest.
    pub fn starts(&self) -> Vec<(u64, Value)> {
        self.positioned(STARTS)
    }

    /// Every record of a table keyed by position, oldest first; none when the table
    /// does not exist.
    fn positioned(&self, definition: TableDefinition<'_, u64, &'static [u8]>) -> Vec<(u64, Value)> {
        let read = self.read().expect("read the records");
        let records = match read.inner.open_table(definition) {
            Ok(records) => records,
            Err(TableError::TableDoesNotExist(_)) => return Vec::new(),
            Err(error) => panic!("open {}: {error}", definition.name()),
        };
        records
            .iter()
            .expect("list the records")
            .map(|entry| {
                let (position, bytes) = entry.expect("read a record");
                let record = serde_json::from_slice(bytes.value()).expect("records are JSON");
                (position.value(), record)
            })
            .collect()
    }

    /// Changes the JSON of the record under `key` in a table with text keys, which
    /// must be there.
    pub async fn edit(&self, name: &str, key: &str, change: impl FnOnce(&mut Value)) {
        let mut write = self.write().await.expect("begin a write");
        let mut record: Value = write
            .get_from(table(name), key)
            .expect("read the record")
            .unwrap_or_else(|| panic!("{name} has no record {key:?}"));
        change(&mut record);
        write
            .put_into(table(name), key, &record)
            .expect("write the record");
        write.commit().await.expect("commit the change");
    }

    /// Keeps `bytes` under `key` in a table with text keys, JSON or not.
    pub async fn put_bytes(&self, name: &str, key: &str, bytes: &[u8]) {
        let write = self.write().await.expect("begin a write");
        {
            let mut records = write.inner.open_table(table(name)).expect("open the table");
            records.insert(key, bytes).expect("write the record");
        }
        write.commit().await.expect("commit the change");
    }

    /// Removes the record under `key` from a table with text keys.
    pub async fn remove(&self, name: &str, key: &str) {
        let mut write = self.write().await.expect("begin a write");
        write
            .remove_from(table(name), key)
            .expect("remove the record");
        write.commit().await.expect("commit the change");
    }

    /// Makes every record of a table with text keys look `by` older: every time it
    /// keeps, a field whose name ends in `_at`, moves back by `by`.
    pub async fn age(&self, name: &str, by: Duration) {
        let mut write = self.write().await.expect("begin a write");
        let records: Vec<(String, Value)> = write
            .entries_from(table(name), "")
            .expect("records are JSON");
        for (key, mut record) in records {
            if let Value::Object(fields) = &mut record {
                for (field, value) in fields.iter_mut() {
                    if let (true, Some(time)) = (field.ends_with("_at"), value.as_i64()) {
                        *value = Value::from(time - millis(by));
                    }
                }
            }
            write
                .put_into(table(name), &key, &record)
                .expect("write the record");
        }
        write.commit().await.expect("commit the change");
    }

    /// Sets the time `field` of every record of a table with text keys to `ago` before
    /// now.
    pub async fn set_time(&self, name: &str, field: &str, ago: Duration) {
        let mut write = self.write().await.expect("begin a write");
        let records: Vec<(String, Value)> = write
            .entries_from(table(name), "")
            .expect("records are JSON");
        for (key, mut record) in records {
            record[field] = Value::from(now() - millis(ago));
            write
                .put_into(table(name), &key, &record)
                .expect("write the record");
        }
        write.commit().await.expect("commit the change");
    }

    /// Makes every later read and write fail, as storage that cannot be reached does.
    pub fn break_storage(&self) {
        self.broken.store(true, Ordering::SeqCst);
    }

    /// Lets reads and writes work again after [`Embedded::break_storage`].
    pub fn mend_storage(&self) {
        self.broken.store(false, Ordering::SeqCst);
    }
}
