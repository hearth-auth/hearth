use super::{StorageDurabilityHandle, StorageEngine, StorageError};
use crate::core::RealmId;

pub(crate) const WRITE_PIPELINE_DEPTH: usize = 512;

enum Slot<T, E> {
    Done(Result<T, E>),
    Pending(StorageDurabilityHandle, T),
}

impl<T, E> Slot<T, E> {
    fn leads_commit(&self) -> bool {
        matches!(self, Slot::Pending(handle, _) if handle.leads_commit())
    }
}

pub(crate) struct WritePipeline<'s, T, E> {
    storage: &'s dyn StorageEngine,
    realm_id: &'s RealmId,
    map_err: fn(StorageError) -> E,
    slots: Vec<Slot<T, E>>,
    pending: usize,
    results: Vec<Result<T, E>>,
}

impl<'s, T, E> WritePipeline<'s, T, E> {
    pub(crate) fn new(
        storage: &'s dyn StorageEngine,
        realm_id: &'s RealmId,
        map_err: fn(StorageError) -> E,
    ) -> Self {
        Self {
            storage,
            realm_id,
            map_err,
            slots: Vec::new(),
            pending: 0,
            results: Vec::new(),
        }
    }

    pub(crate) fn push_result(&mut self, result: Result<T, E>) {
        if self.slots.is_empty() {
            self.results.push(result);
        } else {
            self.slots.push(Slot::Done(result));
        }
    }

    pub(crate) fn push_rows(&mut self, rows: &[(Vec<u8>, Vec<u8>)], value: T) {
        match self.storage.enqueue_batch(self.realm_id, rows) {
            Ok(handle) => self.push_pending(handle, value),
            Err(e) => self.push_result(Err((self.map_err)(e))),
        }
    }

    pub(crate) fn push_if_absent(&mut self, key: &[u8], value: &[u8], written: T, present: T) {
        match self
            .storage
            .enqueue_batch_if_absent(self.realm_id, key, value, &[])
        {
            Ok(Some(handle)) => self.push_pending(handle, written),
            Ok(None) => self.push_result(Ok(present)),
            Err(e) => self.push_result(Err((self.map_err)(e))),
        }
    }

    fn push_pending(&mut self, handle: StorageDurabilityHandle, value: T) {
        self.slots.push(Slot::Pending(handle, value));
        self.pending += 1;
    }

    pub(crate) fn is_full(&self) -> bool {
        self.pending >= WRITE_PIPELINE_DEPTH
    }

    pub(crate) fn settle(&mut self) {
        let slots = std::mem::take(&mut self.slots);
        self.pending = 0;
        let leader = slots.iter().position(Slot::leads_commit);
        let mut slots: Vec<Option<Slot<T, E>>> = slots.into_iter().map(Some).collect();
        let mut settled: Vec<Option<Result<T, E>>> = Vec::with_capacity(slots.len());
        settled.resize_with(slots.len(), || None);
        if let Some(i) = leader {
            if let (Some(slot), Some(out)) =
                (slots.get_mut(i).and_then(Option::take), settled.get_mut(i))
            {
                *out = Some(self.wait(slot));
            }
        }
        for (slot, out) in slots.into_iter().zip(settled.iter_mut()) {
            if let Some(slot) = slot {
                *out = Some(self.wait(slot));
            }
        }
        self.results.extend(settled.into_iter().flatten());
    }

    fn wait(&self, slot: Slot<T, E>) -> Result<T, E> {
        match slot {
            Slot::Done(result) => result,
            Slot::Pending(handle, value) => self
                .storage
                .await_batch_durable(handle)
                .map(|()| value)
                .map_err(self.map_err),
        }
    }

    pub(crate) fn finish(mut self) -> Vec<Result<T, E>> {
        self.settle();
        std::mem::take(&mut self.results)
    }
}

impl<T, E> Drop for WritePipeline<'_, T, E> {
    fn drop(&mut self) {
        if self.pending > 0 {
            self.settle();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::wal::SyncMode;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    fn durable_store() -> (tempfile::TempDir, EmbeddedStorageEngine) {
        let dir = tempfile::tempdir().expect("tmp");
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.wal_config.sync_mode = SyncMode::EveryWrite;
        let store = EmbeddedStorageEngine::open(config).expect("storage");
        (dir, store)
    }

    fn row(i: u32) -> (Vec<u8>, Vec<u8>) {
        (format!("k{i:05}").into_bytes(), i.to_le_bytes().to_vec())
    }

    #[test]
    fn records_share_fsyncs_and_keep_their_order() {
        let (_dir, store) = durable_store();
        let realm = RealmId::generate();
        let before = store.wal_sync_count();
        let mut pipeline: WritePipeline<'_, u32, StorageError> =
            WritePipeline::new(&store, &realm, |e| e);
        for i in 0..300 {
            if i % 10 == 3 {
                pipeline.push_result(Ok(i));
            } else {
                pipeline.push_rows(&[row(i)], i);
            }
            if pipeline.is_full() {
                pipeline.settle();
            }
        }
        let results = pipeline.finish();

        let order: Vec<u32> = results.into_iter().map(|r| r.expect("ok")).collect();
        assert_eq!(order, (0..300).collect::<Vec<_>>());
        for i in (0..300).filter(|i| i % 10 != 3) {
            let (key, value) = row(i);
            assert_eq!(store.get(&realm, &key).expect("get"), Some(value));
        }
        let syncs = store.wal_sync_count() - before;
        assert!(syncs <= 30, "{syncs} fsyncs for 270 records");
    }

    #[test]
    fn if_absent_writes_only_an_absent_key() {
        let (_dir, store) = durable_store();
        let realm = RealmId::generate();
        store.put(&realm, b"taken", b"old").expect("put");
        let mut pipeline: WritePipeline<'_, &str, StorageError> =
            WritePipeline::new(&store, &realm, |e| e);
        pipeline.push_if_absent(b"taken", b"new", "written", "present");
        pipeline.push_if_absent(b"free", b"new", "written", "present");
        pipeline.push_if_absent(b"free", b"newer", "written", "present");
        let results: Vec<&str> = pipeline
            .finish()
            .into_iter()
            .map(|r| r.expect("ok"))
            .collect();

        assert_eq!(results, ["present", "written", "present"]);
        assert_eq!(
            store.get(&realm, b"taken").expect("get"),
            Some(b"old".to_vec())
        );
        assert_eq!(
            store.get(&realm, b"free").expect("get"),
            Some(b"new".to_vec())
        );
    }

    #[test]
    fn a_dropped_pipeline_waits_for_its_records() {
        let (_dir, store) = durable_store();
        let realm = RealmId::generate();
        {
            let mut pipeline: WritePipeline<'_, u32, StorageError> =
                WritePipeline::new(&store, &realm, |e| e);
            for i in 0..10 {
                pipeline.push_rows(&[row(i)], i);
            }
        }
        store
            .put(&realm, b"after", b"1")
            .expect("a later write commits");
        let (key, value) = row(9);
        assert_eq!(store.get(&realm, &key).expect("get"), Some(value));
    }

    #[test]
    fn a_full_pipeline_says_so_and_a_dropped_one_has_synced_its_records() {
        let (_dir, store) = durable_store();
        let realm = RealmId::generate();
        let before = store.wal_sync_count();
        {
            let mut pipeline: WritePipeline<'_, usize, StorageError> =
                WritePipeline::new(&store, &realm, |e| e);
            for i in 0..WRITE_PIPELINE_DEPTH {
                assert!(!pipeline.is_full(), "full after {i} records");
                pipeline.push_rows(&[row(0)], i);
            }
            assert!(pipeline.is_full());
        }
        assert!(
            store.wal_sync_count() > before,
            "records of a dropped pipeline are not on the disk"
        );
    }

    #[test]
    fn a_pipeline_that_leads_from_a_later_record_settles_every_record() {
        let (_dir, store) = durable_store();
        let realm = RealmId::generate();
        let first = store.enqueue_batch(&realm, &[row(1)]).expect("first");
        assert!(first.leads_commit());
        let mut pipeline: WritePipeline<'_, u32, StorageError> =
            WritePipeline::new(&store, &realm, |e| e);
        pipeline.push_rows(&[row(2)], 2);
        drop(first);
        pipeline.push_rows(&[row(3)], 3);
        let leads: Vec<bool> = pipeline.slots.iter().map(Slot::leads_commit).collect();
        assert_eq!(leads, [false, true]);
        let settled: Vec<u32> = pipeline
            .finish()
            .into_iter()
            .map(|r| r.expect("ok"))
            .collect();
        assert_eq!(settled, [2, 3]);
    }
}
