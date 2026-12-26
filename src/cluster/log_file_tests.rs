use std::collections::BTreeSet;
use std::path::PathBuf;

use openraft::storage::RaftLogStorage;
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftLogReader, Vote};
use tempfile::{tempdir, TempDir};

use super::*;
use crate::cluster::log_store::HearthLogStore;
use crate::cluster::types::{HearthRaftConfig, RaftCommand};
use crate::core::RealmId;

const SECRET: &[u8] = b"a value no reader of the disk may see";

struct Node {
    dir: TempDir,
    files: SealedFiles,
}

impl Node {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let files = SealedFiles::for_tests(dir.path());
        Self { dir, files }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("raft.db")
    }

    fn copy(&self) -> PathBuf {
        self.dir.path().join("raft.db.sealing")
    }

    fn open(&self) -> HearthLogStore {
        HearthLogStore::open(&self.path(), &self.files).unwrap()
    }

    fn rows(&self) -> Vec<(u64, Vec<u8>)> {
        let db = Database::open(self.path()).unwrap();
        let read = db.begin_read().unwrap();
        let log = read.open_table(LOG_TABLE).unwrap();
        log.iter()
            .unwrap()
            .map(|row| {
                let (index, row) = row.unwrap();
                (index.value(), row.value().to_vec())
            })
            .collect()
    }

    fn data_keys(&self) -> Vec<u64> {
        let db = Database::open(self.path()).unwrap();
        let read = db.begin_read().unwrap();
        let keys = read.open_table(DATA_KEY_TABLE).unwrap();
        keys.iter()
            .unwrap()
            .map(|row| row.unwrap().0.value())
            .collect()
    }

    fn set_row(&self, index: u64, row: &[u8]) {
        let db = Database::open(self.path()).unwrap();
        let write = db.begin_write().unwrap();
        write
            .open_table(LOG_TABLE)
            .unwrap()
            .insert(index, row)
            .unwrap();
        write.commit().unwrap();
    }

    fn write_like_the_last_release(&self, entries: &[Entry<HearthRaftConfig>]) {
        let db = Database::create(self.path()).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut log = write.open_table(LOG_TABLE).unwrap();
            for entry in entries {
                let row = serde_json::to_vec(entry).unwrap();
                log.insert(entry.log_id.index, row.as_slice()).unwrap();
            }
            let mut meta = write.open_table(META_TABLE).unwrap();
            let vote = serde_json::to_vec(&Vote::<u64>::new(5, 42)).unwrap();
            meta.insert("vote", vote.as_slice()).unwrap();
            let purged = serde_json::to_vec(&log_id(1)).unwrap();
            meta.insert("last_purged", purged.as_slice()).unwrap();
            meta.insert("removed", [1].as_slice()).unwrap();
        }
        write.commit().unwrap();
    }

    fn holds_clear_text(&self) -> bool {
        let bytes = std::fs::read(self.path()).unwrap();
        let clear = serde_json::to_vec(&put(2)).unwrap();
        let value = serde_json::to_vec(&SECRET.to_vec()).unwrap();
        [&clear[clear.len() / 2..], &value[1..value.len() - 1]]
            .iter()
            .any(|part| bytes.windows(part.len()).any(|at| at == *part))
    }
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, 1), index)
}

fn put(index: u64) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(RaftCommand::Put {
            leader_timestamp: 0,
            realm: RealmId::new(uuid::Uuid::from_u128(7)),
            key: b"key".to_vec(),
            value: SECRET.to_vec(),
        }),
    }
}

async fn indexes(store: &mut HearthLogStore) -> Vec<u64> {
    let entries = store.try_get_log_entries(0..).await.unwrap();
    for entry in &entries {
        let expected = serde_json::to_vec(&put(entry.log_id.index)).unwrap();
        assert_eq!(serde_json::to_vec(entry).unwrap(), expected);
    }
    entries.iter().map(|entry| entry.log_id.index).collect()
}

#[tokio::test]
async fn an_appended_entry_is_not_readable_on_the_disk() {
    let node = Node::new();
    node.open().append_for_test(&[put(1), put(2)]);

    assert!(!node.holds_clear_text());
    assert_eq!(indexes(&mut node.open()).await, [1, 2]);
}

#[tokio::test]
async fn a_log_of_the_last_release_is_written_again_encrypted_at_the_start() {
    let node = Node::new();
    node.write_like_the_last_release(&[put(2), put(3)]);
    assert!(node.holds_clear_text(), "the premise: the old log is clear");
    std::fs::write(node.copy(), b"what a crash left of an earlier copy").unwrap();

    for start in ["first", "second"] {
        let mut store = node.open();
        assert_eq!(indexes(&mut store).await, [2, 3], "{start} start");
        assert_eq!(store.read_vote().await.unwrap(), Some(Vote::new(5, 42)));
        let state = store.get_log_state().await.unwrap();
        assert_eq!(state.last_purged_log_id, Some(log_id(1)));
        assert_eq!(state.last_log_id, Some(log_id(3)));
        assert!(store.removed_mark().is_set().unwrap());
        drop(store);
        assert!(!node.holds_clear_text(), "{start} start");
        assert!(!node.copy().exists(), "{start} start");
    }

    let node = Node::new();
    let entries: Vec<_> = (2..200).map(put).collect();
    node.write_like_the_last_release(&entries);
    let db = Database::open(node.path()).unwrap();
    let write = db.begin_write().unwrap();
    write
        .open_table(LOG_TABLE)
        .unwrap()
        .retain(|_, _| false)
        .unwrap();
    write.commit().unwrap();
    drop(db);
    assert!(node.holds_clear_text(), "the premise: a purge leaves bytes");
    let mut store = node.open();
    assert_eq!(store.read_vote().await.unwrap(), Some(Vote::new(5, 42)));
    drop(store);
    assert!(!node.holds_clear_text(), "a purged log");
}

#[tokio::test]
async fn a_start_killed_while_it_encrypts_an_old_log_loses_nothing() {
    let finished = Node::new();
    finished.write_like_the_last_release(&[put(2), put(3)]);
    let clear = std::fs::read(finished.path()).unwrap();
    drop(finished.open());
    let copy = std::fs::read(finished.path()).unwrap();
    for len in (0..=copy.len()).step_by(copy.len() / 64) {
        let node = Node::new();
        std::fs::write(node.path(), &clear).unwrap();
        std::fs::write(node.copy(), &copy[..len]).unwrap();

        let mut store = node.open();

        assert_eq!(indexes(&mut store).await, [2, 3], "{len}");
        let vote = store.read_vote().await.unwrap();
        assert_eq!(vote, Some(Vote::new(5, 42)), "{len}");
        drop(store);
        assert!(!node.holds_clear_text() && !node.copy().exists(), "{len}");
    }
}

#[tokio::test]
async fn a_log_that_cannot_be_copied_is_used_and_copied_at_a_later_start() {
    let node = Node::new();
    node.write_like_the_last_release(&[put(2)]);
    std::fs::create_dir(node.copy()).unwrap();

    let mut store = node.open();
    assert_eq!(indexes(&mut store).await, [2]);
    store.append_for_test(&[put(3)]);
    drop(store);
    assert_eq!(indexes(&mut node.open()).await, [2, 3]);
    let rows = node.rows();
    assert_eq!(rows[0].1[0], b'{', "the old entry is as it was");
    assert_ne!(rows[1].1[0], b'{', "a new entry is encrypted all the same");

    std::fs::remove_dir(node.copy()).unwrap();
    assert_eq!(indexes(&mut node.open()).await, [2, 3]);
    assert!(!node.holds_clear_text());
}

#[tokio::test]
async fn no_nonce_is_used_twice_with_one_key() {
    let node = Node::new();
    let mut prefixes = BTreeSet::new();
    let mut written = 0;
    for _ in 0..2 {
        let mut store = node.open();
        for _ in 0..3 {
            store.truncate(log_id(1)).await.unwrap();
            store.append_for_test(&[put(1), put(2)]);
            drop(store);
            for (_, row) in node.rows() {
                prefixes.insert(row[..17].to_vec());
                written += 1;
            }
            store = node.open();
        }
        for _ in 0..3 {
            store.truncate(log_id(1)).await.unwrap();
            store.append_for_test(&[put(1), put(2)]);
        }
        drop(store);
        for (_, row) in node.rows() {
            assert!(
                number_at(&row, 9) >= 4,
                "the counter started again after a truncation"
            );
            prefixes.insert(row[..17].to_vec());
            written += 1;
        }
    }
    assert_eq!(prefixes.len(), written);
}

fn number_at(row: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(row[at..at + 8].try_into().unwrap())
}

#[tokio::test]
async fn an_entry_that_was_moved_changed_or_put_in_clear_is_refused() {
    let clear = serde_json::to_vec(&put(2)).unwrap();
    let node = Node::new();
    node.open().append_for_test(&[put(1), put(2)]);
    let rows = node.rows();
    let mut changed = rows[1].1.clone();
    *changed.last_mut().unwrap() ^= 1;

    for row in [&rows[0].1, &changed, &clear, &rows[1].1[..10].to_vec()] {
        node.set_row(2, row);
        let error = node.open().try_get_log_entries(2..).await.unwrap_err();
        assert!(
            error.to_string().contains("log entry 2 is damaged"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn data_keys_that_no_entry_uses_are_dropped_at_the_first_append() {
    let node = Node::new();
    for index in 1..=3 {
        node.open().append_for_test(&[put(index)]);
    }
    assert_eq!(node.data_keys(), [1, 2, 3]);

    let before = std::fs::read(node.path()).unwrap();
    assert_eq!(indexes(&mut node.open()).await, [1, 2, 3]);
    assert_eq!(node.data_keys(), [1, 2, 3], "a start writes no data key");
    assert_eq!(before.len(), std::fs::read(node.path()).unwrap().len());

    node.open().purge(log_id(2)).await.unwrap();
    node.open().append_for_test(&[put(4)]);
    assert_eq!(indexes(&mut node.open()).await, [3, 4]);
    assert_eq!(node.data_keys(), [3, 4]);
}

#[test]
fn a_log_of_a_newer_version_is_refused() {
    let node = Node::new();
    drop(node.open());
    let db = Database::open(node.path()).unwrap();
    let write = db.begin_write().unwrap();
    write
        .open_table(META_TABLE)
        .unwrap()
        .insert(KEY_LOG_FORMAT, [2].as_slice())
        .unwrap();
    write.commit().unwrap();
    drop(db);

    let Err(error) = HearthLogStore::open(&node.path(), &node.files) else {
        panic!("a log of a newer version was opened");
    };
    assert!(error.to_string().contains("newer version"), "{error}");
}

#[cfg(unix)]
#[test]
fn only_the_owner_may_read_the_log() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |node: &Node| {
        let mode = std::fs::metadata(node.path()).unwrap().permissions().mode();
        mode & 0o777
    };
    let new = Node::new();
    drop(new.open());
    assert_eq!(mode(&new), 0o600);

    let old = Node::new();
    old.write_like_the_last_release(&[put(2)]);
    std::fs::set_permissions(old.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(old.open());
    assert_eq!(mode(&old), 0o600);
}

#[tokio::test]
async fn an_append_after_a_failed_one_makes_a_new_data_key() {
    let node = Node::new();
    let mut store = node.open();
    store.append_for_test(&[put(1)]);
    store.forget_data_key_for_test();
    store.append_for_test(&[put(2)]);
    assert_eq!(indexes(&mut store).await, [1, 2]);
    drop(store);
    assert_eq!(node.data_keys(), [1, 2]);
    assert_eq!(indexes(&mut node.open()).await, [1, 2]);
}

#[tokio::test]
async fn a_first_start_killed_while_it_creates_the_log_starts_again_as_new() {
    let whole = Node::new();
    drop(whole.open());
    let whole = std::fs::read(whole.path()).unwrap();
    let unfinished = |node: &Node| node.dir.path().join("raft.db.new");
    for len in (0..=whole.len()).step_by(whole.len() / 64) {
        let node = Node::new();
        std::fs::write(unfinished(&node), &whole[..len]).unwrap();

        let mut store = node.open();

        let state = store.get_log_state().await.unwrap();
        assert_eq!(
            (state.last_log_id, state.last_purged_log_id),
            (None, None),
            "{len}"
        );
        assert_eq!(store.read_vote().await.unwrap(), None, "{len}");
        assert!(!unfinished(&node).exists(), "{len}");
        store.append_for_test(&[put(1)]);
        drop(store);
        assert_eq!(indexes(&mut node.open()).await, [1], "{len}");
    }
}

#[test]
fn a_log_whose_key_file_is_lost_is_refused_and_left_as_it_is() {
    let node = Node::new();
    node.open().append_for_test(&[put(1)]);
    let before = node.rows();
    std::fs::remove_file(node.dir.path().join("hearth.keys")).unwrap();
    let new_keys = SealedFiles::for_tests(node.dir.path());

    let refused = HearthLogStore::open(&node.path(), &new_keys);

    let message = refused.err().map(|e| e.to_string()).unwrap_or_default();
    for part in ["raft.db", "hearth.keys", "new node ID", "members replace"] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert_eq!(node.rows(), before);
}
