use super::*;

async fn file_syncs_of_one_apply(entries: u64) -> u64 {
    let dir = tempdir().unwrap();
    let fs = crate::cluster::test_fs::TestFs::new();
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let fs_seam = Arc::clone(&fs) as Arc<dyn crate::storage::Fs>;
    let engine = EmbeddedStorageEngine::open_with_fs(config, fs_seam).unwrap();
    let mut sm = HearthStateMachine::new(Arc::new(engine)).unwrap();
    let realm = make_realm();
    let batch: Vec<_> = (1..=entries)
        .map(|i| make_put_entry(i, realm.clone(), format!("key-{i}").into_bytes(), vec![1]))
        .collect();
    let before = fs.file_syncs();
    let sent = batch.len();
    assert_eq!(sm.apply(batch).await.unwrap().len(), sent);
    fs.file_syncs() - before
}

#[test]
fn a_batch_ends_when_one_of_its_later_writes_leads_the_disk_sync() {
    let dir = tempdir().unwrap();
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let engine = EmbeddedStorageEngine::open(config).unwrap();
    let engine = Arc::new(engine) as Arc<dyn StorageEngine>;
    let realm = make_realm();
    let row = |n: u8| [(vec![n], vec![n])];
    let other_writer = engine.enqueue_write_batch(&realm, &row(0), &[]).unwrap();
    assert!(other_writer.leads_commit());

    let unsynced = Unsynced::new(Arc::clone(&engine));
    unsynced.write(&realm, &row(1), &[]).unwrap();
    drop(other_writer);
    unsynced.write(&realm, &row(2), &[]).unwrap();
    let leads: Vec<bool> = unsynced
        .written
        .lock_unpoisoned()
        .handles
        .iter()
        .map(StorageDurabilityHandle::leads_commit)
        .collect();
    assert_eq!(leads, [false, true]);

    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(unsynced.sync().is_ok()));
    assert_eq!(
        ended.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(true)
    );
}

#[tokio::test]
async fn a_batch_of_entries_is_applied_with_one_disk_sync() {
    let one = file_syncs_of_one_apply(1).await;
    assert_ne!(one, 0, "an applied entry is on disk before the answer");
    assert_eq!(file_syncs_of_one_apply(40).await, one);
}
