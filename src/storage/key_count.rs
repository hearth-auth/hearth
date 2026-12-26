use std::collections::HashMap;
use std::sync::Arc;

use crate::core::{RealmId, COUNTED_KEY_PREFIXES};
use crate::storage::memtable::{Memtable, MemtableValue};
use crate::storage::sst::{KeyHashes, SstReader};
use crate::storage::wal::{WalEntry, WalOperation};
use crate::storage::StorageError;

type KeyValue = (Vec<u8>, Vec<u8>);

type CounterWrites = Vec<(Vec<u8>, u64)>;

type Batch = (Vec<KeyValue>, Vec<Vec<u8>>);

const COUNTER_KEY_PREFIX: &[u8] = b"\xFFcount:";

pub(crate) fn counter_key(prefix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(COUNTER_KEY_PREFIX.len() + prefix.len());
    key.extend_from_slice(COUNTER_KEY_PREFIX);
    key.extend_from_slice(prefix);
    key
}

pub(crate) fn is_counter_key(key: &[u8]) -> bool {
    key.starts_with(COUNTER_KEY_PREFIX)
}

pub(crate) fn counted_prefix_of(key: &[u8]) -> Option<&'static [u8]> {
    COUNTED_KEY_PREFIXES
        .iter()
        .copied()
        .find(|prefix| key.starts_with(prefix))
}

pub(crate) fn is_counted_prefix(prefix: &[u8]) -> bool {
    COUNTED_KEY_PREFIXES.contains(&prefix)
}

pub(crate) fn decode_count(stored: Option<&[u8]>) -> Result<u64, StorageError> {
    crate::storage::decode_u64_counter(stored)
}

fn touches_counted_keys(puts: &[(Vec<u8>, Vec<u8>)], deletes: &[Vec<u8>]) -> bool {
    puts.iter().any(|(key, _)| counted_prefix_of(key).is_some())
        || deletes.iter().any(|key| counted_prefix_of(key).is_some())
}

fn current_value(
    memtable: &Memtable,
    ssts: &dyn Fn() -> Arc<Vec<Arc<SstReader>>>,
    realm_id: &RealmId,
    key: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    match memtable.get_entry(realm_id, key) {
        Some(MemtableValue::Data(data)) => return Ok(Some(data)),
        Some(MemtableValue::Tombstone) => return Ok(None),
        None => {}
    }
    let hashes = KeyHashes::new(realm_id, key);
    for reader in ssts().iter() {
        match reader.get_caching_metadata(realm_id, key, hashes)? {
            Some(MemtableValue::Data(data)) => return Ok(Some(data)),
            Some(MemtableValue::Tombstone) => return Ok(None),
            None => {}
        }
    }
    Ok(None)
}

fn counter_puts(
    memtable: &Memtable,
    ssts: &dyn Fn() -> Arc<Vec<Arc<SstReader>>>,
    realm_id: &RealmId,
    puts: &[(Vec<u8>, Vec<u8>)],
    deletes: &[Vec<u8>],
) -> Result<Option<CounterWrites>, StorageError> {
    if !touches_counted_keys(puts, deletes) {
        return Ok(None);
    }
    let mut present: HashMap<&[u8], bool> = HashMap::new();
    let mut deltas: Vec<(&'static [u8], i64)> = Vec::new();
    let mut add = |prefix: &'static [u8], delta: i64| {
        if let Some(entry) = deltas.iter_mut().find(|(p, _)| *p == prefix) {
            entry.1 += delta;
        } else {
            deltas.push((prefix, delta));
        }
    };
    let ops = puts
        .iter()
        .map(|(key, _)| (key.as_slice(), true))
        .chain(deletes.iter().map(|key| (key.as_slice(), false)));
    for (key, exists_after) in ops {
        let Some(prefix) = counted_prefix_of(key) else {
            continue;
        };
        let existed = match present.get(key) {
            Some(existed) => *existed,
            None => current_value(memtable, ssts, realm_id, key)?.is_some(),
        };
        present.insert(key, exists_after);
        match (existed, exists_after) {
            (false, true) => add(prefix, 1),
            (true, false) => add(prefix, -1),
            _ => {}
        }
    }

    let mut writes = Vec::new();
    for (prefix, delta) in deltas {
        if delta == 0 {
            continue;
        }
        let key = counter_key(prefix);
        let old = decode_count(current_value(memtable, ssts, realm_id, &key)?.as_deref())?;
        let new = old.checked_add_signed(delta).unwrap_or_else(|| {
            tracing::error!(delta, "a kept key count went below zero; it stays at zero");
            0
        });
        writes.push((key, new));
    }
    Ok(Some(writes))
}

pub(crate) fn without_counter_keys(
    puts: &[(Vec<u8>, Vec<u8>)],
    deletes: &[Vec<u8>],
) -> Option<Batch> {
    if !puts.iter().any(|(key, _)| is_counter_key(key))
        && !deletes.iter().any(|k| is_counter_key(k))
    {
        return None;
    }
    Some((
        puts.iter()
            .filter(|(key, _)| !is_counter_key(key))
            .cloned()
            .collect(),
        deletes
            .iter()
            .filter(|key| !is_counter_key(key))
            .cloned()
            .collect(),
    ))
}

pub(crate) fn apply_counted(
    memtable: &Memtable,
    ssts: &dyn Fn() -> Arc<Vec<Arc<SstReader>>>,
    realm_id: &RealmId,
    puts: &[(Vec<u8>, Vec<u8>)],
    deletes: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, StorageError> {
    let Some(counters) = counter_puts(memtable, ssts, realm_id, puts, deletes)? else {
        memtable.apply_batch(realm_id, puts, deletes)?;
        return Ok(Vec::new());
    };
    let changed: Vec<Vec<u8>> = counters.iter().map(|(key, _)| key.clone()).collect();
    if counters.is_empty() {
        memtable.apply_batch(realm_id, puts, deletes)?;
        return Ok(changed);
    }
    let mut all_puts = puts.to_vec();
    let mut all_deletes = deletes.to_vec();
    for (key, count) in counters {
        if count == 0 {
            all_deletes.push(key);
        } else {
            all_puts.push((key, count.to_le_bytes().to_vec()));
        }
    }
    memtable.apply_batch(realm_id, &all_puts, &all_deletes)?;
    Ok(changed)
}

pub(crate) fn replay_counted(
    memtable: &Memtable,
    ssts: &dyn Fn() -> Arc<Vec<Arc<SstReader>>>,
    entry: &WalEntry,
) -> Result<(), StorageError> {
    let realm_id = &entry.realm_id;
    match entry.operation {
        WalOperation::Put if !is_counter_key(&entry.key) => {
            apply_counted(
                memtable,
                ssts,
                realm_id,
                &[(entry.key.clone(), entry.value.clone())],
                &[],
            )?;
        }
        WalOperation::Delete if !is_counter_key(&entry.key) => {
            apply_counted(
                memtable,
                ssts,
                realm_id,
                &[],
                std::slice::from_ref(&entry.key),
            )?;
        }
        WalOperation::Put | WalOperation::Delete => {}
        WalOperation::Batch => {
            let sub_entries = crate::storage::wal::decode_batch_payload(&entry.value)?;
            if !sub_entries
                .iter()
                .any(|sub| counted_prefix_of(&sub.key).is_some() || is_counter_key(&sub.key))
            {
                return memtable.apply_wal_entry(entry);
            }
            let mut put_run: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for sub in sub_entries.iter().filter(|sub| !is_counter_key(&sub.key)) {
                match sub.operation {
                    WalOperation::Delete => {
                        if !put_run.is_empty() {
                            apply_counted(memtable, ssts, realm_id, &put_run, &[])?;
                            put_run.clear();
                        }
                        apply_counted(
                            memtable,
                            ssts,
                            realm_id,
                            &[],
                            std::slice::from_ref(&sub.key),
                        )?;
                    }
                    WalOperation::Put => put_run.push((sub.key.clone(), sub.value.clone())),
                    WalOperation::Batch => {
                        return Err(StorageError::DeserializationFailed {
                            reason: "nested batch in WAL replay".to_string(),
                        });
                    }
                }
            }
            if !put_run.is_empty() {
                apply_counted(memtable, ssts, realm_id, &put_run, &[])?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{RealmId, USER_RECORD_KEY_PREFIX};
    use crate::storage::engine::{EmbeddedStorageEngine, StorageConfig};
    use crate::storage::StorageEngine;

    fn open(dir: &std::path::Path) -> EmbeddedStorageEngine {
        EmbeddedStorageEngine::open(StorageConfig::test_config(dir.to_path_buf())).expect("open")
    }

    fn user_key(name: &str) -> Vec<u8> {
        let mut key = USER_RECORD_KEY_PREFIX.to_vec();
        key.extend_from_slice(name.as_bytes());
        key
    }

    fn stored_count(engine: &EmbeddedStorageEngine, realm: &RealmId) -> u64 {
        let stored = engine
            .get(realm, &counter_key(USER_RECORD_KEY_PREFIX))
            .expect("get counter");
        decode_count(stored.as_deref()).expect("decode counter")
    }

    fn walked_count(engine: &EmbeddedStorageEngine, realm: &RealmId) -> u64 {
        let end = crate::storage::prefix_scan_end(USER_RECORD_KEY_PREFIX);
        let keys = engine
            .scan_keys(realm, USER_RECORD_KEY_PREFIX, &end)
            .expect("scan keys");
        keys.len() as u64
    }

    #[test]
    fn the_engine_counts_new_keys_and_removed_keys_under_a_counted_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let realm = RealmId::generate();

        for name in ["a", "b", "c"] {
            engine.put(&realm, &user_key(name), b"v").expect("put");
        }
        engine
            .put(&realm, &user_key("a"), b"v2")
            .expect("overwrite");
        engine.delete(&realm, &user_key("b")).expect("delete");
        engine
            .delete(&realm, &user_key("absent"))
            .expect("delete absent");
        engine
            .put(&realm, b"usr:email:a@example.com", b"x")
            .expect("uncounted put");

        assert_eq!(stored_count(&engine, &realm), 2);
        assert_eq!(walked_count(&engine, &realm), 2);
    }

    #[test]
    fn every_batch_write_path_keeps_the_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let realm = RealmId::generate();

        engine
            .put_batch(
                &realm,
                &[
                    (user_key("a"), b"v".to_vec()),
                    (user_key("b"), b"v".to_vec()),
                ],
            )
            .expect("put_batch");
        engine
            .write_batch(
                &realm,
                &[
                    (user_key("c"), b"v".to_vec()),
                    (user_key("d"), b"v".to_vec()),
                ],
                &[user_key("c"), user_key("a")],
            )
            .expect("write_batch");
        let handle = engine
            .enqueue_batch(&realm, &[(user_key("e"), b"v".to_vec())])
            .expect("enqueue_batch");
        engine.await_batch_durable(handle).expect("durable");

        assert_eq!(walked_count(&engine, &realm), 3);
        assert_eq!(stored_count(&engine, &realm), 3);
    }

    #[test]
    fn the_count_stays_exact_after_a_restart_that_replays_flushed_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        {
            let engine = open(dir.path());
            for name in ["a", "b", "c"] {
                engine.put(&realm, &user_key(name), b"v").expect("put");
            }
            engine.flush_memtable().expect("flush");
            engine.delete(&realm, &user_key("b")).expect("delete");
            engine.put(&realm, &user_key("d"), b"v").expect("put");
        }
        let engine = open(dir.path());

        assert_eq!(walked_count(&engine, &realm), 3);
        assert_eq!(stored_count(&engine, &realm), 3);
        assert_eq!(
            engine
                .count_prefix(&realm, USER_RECORD_KEY_PREFIX, 0)
                .expect("count"),
            3
        );
    }

    #[test]
    fn count_prefix_reads_the_kept_count_without_a_walk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let realm = RealmId::generate();
        for name in ["a", "b"] {
            engine.put(&realm, &user_key(name), b"v").expect("put");
        }
        engine.put_without_count_for_test(&realm, &user_key("hidden"), b"v");

        assert_eq!(walked_count(&engine, &realm), 3);
        assert_eq!(
            engine
                .count_prefix(&realm, USER_RECORD_KEY_PREFIX, 0)
                .expect("count"),
            2
        );
        assert_eq!(
            engine
                .count_prefix(&realm, USER_RECORD_KEY_PREFIX, 1)
                .expect("capped count"),
            1
        );
    }

    #[test]
    fn a_write_from_outside_to_a_counter_key_is_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let realm = RealmId::generate();
        engine.put(&realm, &user_key("a"), b"v").expect("put");
        let counter = counter_key(USER_RECORD_KEY_PREFIX);

        engine
            .put(&realm, &counter, &99_u64.to_le_bytes())
            .expect("put counter");
        assert_eq!(stored_count(&engine, &realm), 1);
        engine.delete(&realm, &counter).expect("delete counter");
        assert_eq!(stored_count(&engine, &realm), 1);
        engine
            .write_batch(&realm, &[(counter.clone(), vec![7; 8])], &[])
            .expect("write_batch counter");
        assert_eq!(stored_count(&engine, &realm), 1);
    }

    #[test]
    fn a_count_that_reaches_zero_leaves_no_key_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let realm = RealmId::generate();
        engine.put(&realm, &user_key("a"), b"v").expect("put");
        engine.delete(&realm, &user_key("a")).expect("delete");

        let every_key = engine
            .scan_keys(&realm, b"", &[0xFF; 256])
            .expect("scan every key");
        assert!(every_key.is_empty(), "left behind: {every_key:?}");
        assert_eq!(stored_count(&engine, &realm), 0);
    }

    #[test]
    fn each_realm_has_its_own_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let first = RealmId::generate();
        let second = RealmId::generate();
        engine.put(&first, &user_key("a"), b"v").expect("put");
        engine.put(&second, &user_key("a"), b"v").expect("put");
        engine.put(&second, &user_key("b"), b"v").expect("put");

        assert_eq!(stored_count(&engine, &first), 1);
        assert_eq!(stored_count(&engine, &second), 2);
    }

    #[test]
    fn a_new_counted_key_decrypts_no_filter_block_once_the_filters_are_cached() {
        const SSTS: u64 = 16;
        const NEW_KEYS: u64 = 50;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.set_memtable_flush_bytes(64 * 1024 * 1024);
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let realm = RealmId::generate();
        let mut next = 0_u64;
        for sst in 0..SSTS {
            for row in 0..20 {
                engine
                    .put(&realm, &user_key(&format!("{row:02}-{sst}")), b"v")
                    .expect("put");
                next += 1;
            }
            engine.flush_memtable().expect("flush");
        }
        engine
            .put(&realm, &user_key("10-warm-up"), b"v")
            .expect("put");

        let before = crate::storage::sst::block_decrypts();
        for i in 0..NEW_KEYS {
            engine
                .put(&realm, &user_key(&format!("10-new-{i}")), b"v")
                .expect("put");
        }
        let after = crate::storage::sst::block_decrypts();
        let [filters, indexes, data] = [0, 1, 2].map(|kind| after[kind] - before[kind]);

        assert_eq!(
            filters, 0,
            "{NEW_KEYS} new keys over {SSTS} SSTs decrypted {filters} filter blocks"
        );
        assert!(
            indexes + data < NEW_KEYS,
            "{NEW_KEYS} new keys read {indexes} index and {data} data blocks"
        );
        assert_eq!(walked_count(&engine, &realm), next + 1 + NEW_KEYS);
        assert_eq!(stored_count(&engine, &realm), next + 1 + NEW_KEYS);
    }

    #[derive(Debug, Clone)]
    enum Step {
        Put(u8),
        Delete(u8),
        Batch(Vec<u8>, Vec<u8>),
        Flush,
        Compact,
        Reopen,
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::prelude::*;
        let key = 0..24_u8;
        prop_oneof![
            4 => key.clone().prop_map(Step::Put),
            3 => key.clone().prop_map(Step::Delete),
            2 => (
                prop::collection::vec(key.clone(), 0..6),
                prop::collection::vec(key, 0..4)
            )
                .prop_map(|(puts, deletes)| Step::Batch(puts, deletes)),
            1 => Just(Step::Flush),
            1 => Just(Step::Compact),
            1 => Just(Step::Reopen),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        #[test]
        fn proptest_the_kept_count_matches_a_walk(
            steps in proptest::collection::vec(step(), 1..60),
        ) {
            let dir = tempfile::tempdir().expect("tempdir");
            let realm = RealmId::generate();
            let name = |k: u8| user_key(&format!("{:02}", k.wrapping_mul(7) % 24));
            let mut engine = open(dir.path());
            for step in steps {
                match step {
                    Step::Put(k) => engine.put(&realm, &name(k), b"v").expect("put"),
                    Step::Delete(k) => engine.delete(&realm, &name(k)).expect("delete"),
                    Step::Batch(puts, deletes) => {
                        let puts: Vec<_> =
                            puts.into_iter().map(|k| (name(k), b"v".to_vec())).collect();
                        let deletes: Vec<_> = deletes.into_iter().map(name).collect();
                        engine.write_batch(&realm, &puts, &deletes).expect("batch");
                    }
                    Step::Flush => engine.flush_memtable().expect("flush"),
                    Step::Compact => {
                        engine.compact_ssts(2).expect("compact");
                    }
                    Step::Reopen => {
                        drop(engine);
                        engine = open(dir.path());
                    }
                }
                proptest::prop_assert_eq!(
                    stored_count(&engine, &realm),
                    walked_count(&engine, &realm)
                );
            }
        }
    }

    #[test]
    fn counter_keys_sort_after_every_counted_prefix() {
        for prefix in COUNTED_KEY_PREFIXES {
            assert!(counted_prefix_of(&counter_key(prefix)).is_none());
            assert!(is_counter_key(&counter_key(prefix)));
            assert!(!is_counter_key(prefix));
            assert!(is_counted_prefix(prefix));
        }
    }

    #[test]
    fn a_replay_applies_a_batch_in_order_and_counts_for_itself() {
        use crate::core::Timestamp;
        use crate::storage::memtable::MemtableConfig;
        use crate::storage::wal::{encode_batch_payload, BatchEntry};

        let realm = RealmId::generate();
        let memtable = Memtable::new(MemtableConfig::default());
        let ssts = || Arc::new(Vec::new());
        let replay = |operation, key: Vec<u8>, value: Vec<u8>| {
            let entry = WalEntry {
                timestamp: Timestamp::from_micros(1),
                realm_id: realm.clone(),
                operation,
                key,
                value,
            };
            replay_counted(&memtable, &ssts, &entry).expect("replay");
        };
        let count = || {
            let counter = counter_key(USER_RECORD_KEY_PREFIX);
            let stored = current_value(&memtable, &ssts, &realm, &counter).expect("read");
            decode_count(stored.as_deref()).expect("decode")
        };
        let sub = |operation, name| BatchEntry {
            operation,
            key: user_key(name),
            value: b"v".to_vec(),
        };

        let batch = [
            sub(WalOperation::Put, "kept"),
            sub(WalOperation::Put, "deleted"),
            sub(WalOperation::Delete, "deleted"),
        ];
        let payload = encode_batch_payload(&batch).expect("encode");
        replay(WalOperation::Batch, Vec::new(), payload);
        let deleted = current_value(&memtable, &ssts, &realm, &user_key("deleted"));
        assert_eq!(deleted.expect("read"), None, "a deleted user came back");
        assert_eq!(count(), 1);

        let row = |operation| BatchEntry {
            operation,
            key: b"not counted".to_vec(),
            value: b"v".to_vec(),
        };
        let payload = encode_batch_payload(&[row(WalOperation::Put), row(WalOperation::Delete)]);
        replay(WalOperation::Batch, Vec::new(), payload.expect("encode"));
        let deleted = current_value(&memtable, &ssts, &realm, b"not counted");
        assert_eq!(deleted.expect("read"), None, "a deleted row came back");

        let counter = counter_key(USER_RECORD_KEY_PREFIX);
        replay(
            WalOperation::Put,
            counter.clone(),
            99u64.to_le_bytes().to_vec(),
        );
        assert_eq!(count(), 1, "a stored count in the log is not used");
        replay(WalOperation::Delete, counter, Vec::new());
        assert_eq!(count(), 1, "nor is its removal");
    }
}
