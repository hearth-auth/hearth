use super::compaction::{select_tier_run, AFTER_COMPACTION_PUBLISH};
use super::*;
use crate::core::RealmId;
use crate::storage::wal::SyncMode;
use crate::storage::Precondition;

mod basics;
mod compaction;
mod compaction_races;
mod conditional_writes;
mod dead_ranges;
mod dead_ranges_model;
mod failing_files;
mod flush;
mod hot_tier;
mod keys_and_config;
mod list_realms;
mod locks_after_a_panic;
mod prefix_counts;
mod reader_lists;
mod scans;
mod snapshots;
mod write_stalls;

fn setup_engine() -> (tempfile::TempDir, EmbeddedStorageEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::test_config(dir.path().to_path_buf());
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    (dir, engine)
}

fn count_sst_files(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count()
}

fn visited_keys(
    engine: &EmbeddedStorageEngine,
    realm: &RealmId,
    start: &[u8],
    end: &[u8],
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    engine
        .visit_keys(realm, start, end, &mut |key| {
            out.push(key.to_vec());
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit_keys");
    out
}

fn put_prefixed(engine: &EmbeddedStorageEngine, realm: &RealmId, prefix: &str, n: usize) {
    for i in 0..n {
        let key = format!("{prefix}:{i:05}");
        engine
            .put(realm, key.as_bytes(), b"v")
            .expect("put in put_prefixed");
    }
}
