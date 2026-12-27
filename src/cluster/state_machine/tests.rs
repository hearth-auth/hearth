use super::*;

use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
use tempfile::tempdir;
use uuid::Uuid;

use crate::cluster::types::RaftCommand;
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageError};
mod owed_rows;

fn make_realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

fn make_log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, 0), index)
}

fn make_put_entry(
    index: u64,
    realm: RealmId,
    key: Vec<u8>,
    value: Vec<u8>,
) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::Put {
            leader_timestamp: 0,
            realm,
            key,
            value,
        }),
    }
}

fn make_delete_entry(index: u64, realm: RealmId, key: Vec<u8>) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::Delete {
            leader_timestamp: 0,
            realm,
            key,
        }),
    }
}

fn make_batch_entry(
    index: u64,
    realm: RealmId,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::Batch {
            leader_timestamp: 0,
            realm,
            entries,
        }),
    }
}

fn make_write_batch_entry(
    index: u64,
    realm: RealmId,
    puts: Vec<(Vec<u8>, Vec<u8>)>,
    deletes: Vec<Vec<u8>>,
) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::WriteBatch {
            leader_timestamp: 0,
            realm,
            puts,
            deletes,
        }),
    }
}

fn open_sm(dir: &std::path::Path) -> HearthStateMachine {
    let config = StorageConfig::dev(dir.to_path_buf());
    let engine = EmbeddedStorageEngine::open(config).expect("open engine");
    HearthStateMachine::new(Arc::new(engine)).expect("state machine")
}

pub(super) async fn transfer(
    to: &mut HearthStateMachine,
    snap: Snapshot<HearthRaftConfig>,
) -> Snapshot<HearthRaftConfig> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    let mut from = snap.snapshot;
    from.seek(std::io::SeekFrom::Start(0)).await.unwrap();
    let mut received = to.begin_receiving_snapshot().await.unwrap();
    let mut buf = Vec::with_capacity(4 << 20);
    loop {
        buf.clear();
        while buf.len() < buf.capacity() {
            if from.read_buf(&mut buf).await.unwrap() == 0 {
                break;
            }
        }
        if buf.is_empty() {
            break;
        }
        received.write_all(&buf).await.unwrap();
    }
    received.shutdown().await.unwrap();
    Snapshot {
        meta: snap.meta,
        snapshot: received,
    }
}

async fn install_received(
    to: &mut HearthStateMachine,
    snap: Snapshot<HearthRaftConfig>,
) -> Result<(), openraft::StorageError<u64>> {
    to.install_snapshot(&snap.meta, snap.snapshot).await
}

pub(super) async fn install(
    to: &mut HearthStateMachine,
    snap: Snapshot<HearthRaftConfig>,
) -> Result<(), openraft::StorageError<u64>> {
    let snap = transfer(to, snap).await;
    to.install_snapshot(&snap.meta, snap.snapshot).await
}

pub(super) async fn snapshot_bytes(file: &mut SnapshotFile) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    file.seek(std::io::SeekFrom::Start(0)).await.unwrap();
    let mut out = Vec::new();
    file.read_to_end(&mut out).await.unwrap();
    out
}

pub(super) async fn snapshot_rows(file: &mut SnapshotFile) -> Vec<(RealmId, Vec<u8>, Vec<u8>)> {
    let bytes = snapshot_bytes(file).await;
    let mut stream = StreamReader::new(&bytes[..]).unwrap();
    let mut realm = None;
    let mut rows = Vec::new();
    while let Some(record) = stream.next_record().unwrap() {
        match record {
            Record::Realm(r) => realm = Some(r),
            Record::Row(k, v) => rows.push((realm.clone().unwrap(), k, v)),
        }
    }
    rows
}

#[tokio::test]
async fn an_apply_completes_a_contact_waiting_for_its_commit_index() {
    let dir = tempdir().unwrap();
    let gate = Arc::new(ReadGate::new(500));
    let mut sm = open_sm(dir.path()).with_read_gate(Arc::clone(&gate));
    let blank = |index: u64| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Blank,
    };
    let now = gate.now_ms();
    gate.record_contact_once_applied(now, Some(2));
    sm.apply([blank(1)]).await.unwrap();
    assert!(!gate.allows_at(now), "index 2 is not applied yet");
    sm.apply([blank(2)]).await.unwrap();
    assert!(gate.allows_at(now), "applied: the contact counts");
}

#[tokio::test]
async fn write_batch_command_applies_puts_and_deletes_together() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();

    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"old".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    sm.apply([make_write_batch_entry(
        2,
        realm.clone(),
        vec![(b"new".to_vec(), b"v2".to_vec())],
        vec![b"old".to_vec()],
    )])
    .await
    .unwrap();

    assert_eq!(sm.engine.get(&realm, b"new").unwrap(), Some(b"v2".to_vec()));
    assert_eq!(sm.engine.get(&realm, b"old").unwrap(), None);
}

#[derive(Default)]
struct SeenRows(std::sync::Mutex<Vec<(Vec<u8>, bool)>>);

impl crate::cluster::ReplicatedWriteObserver for SeenRows {
    fn on_replicated_put(&self, _: &RealmId, key: &[u8], _: &[u8]) {
        self.0.lock().unwrap().push((key.to_vec(), true));
    }
    fn on_replicated_delete(&self, _: &RealmId, key: &[u8]) {
        self.0.lock().unwrap().push((key.to_vec(), false));
    }
    fn on_replicated_reset(
        &self,
        _: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
    fn on_leadership_acquired(&self) {}
}

#[tokio::test]
async fn a_conditional_batch_is_decided_by_the_entries_before_it_in_the_log() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let seen = Arc::new(SeenRows::default());
    let observer: Arc<dyn crate::cluster::ReplicatedWriteObserver> = seen.clone();
    assert!(sm.observer.set(observer).is_ok());
    let realm = make_realm();
    let extend_if_live = |index: u64| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: vec![
                Precondition::unchanged(b"session".to_vec(), b"live".to_vec()),
                Precondition::absent(format!("claim:{index}").into_bytes()),
            ],
            puts: vec![
                (b"session".to_vec(), b"live".to_vec()),
                (format!("claim:{index}").into_bytes(), b"1".to_vec()),
            ],
            deletes: vec![b"old".to_vec()],
        }),
    };
    let put = |index, value: &[u8]| {
        make_put_entry(index, realm.clone(), b"session".to_vec(), value.to_vec())
    };

    let responses = sm
        .apply([
            put(1, b"live"),
            make_put_entry(2, realm.clone(), b"old".to_vec(), b"v".to_vec()),
            extend_if_live(3),
            put(4, b"revoked"),
            extend_if_live(5),
        ])
        .await
        .unwrap();

    assert!(responses[2].success, "both conditions held at entry 3");
    assert!(!responses[4].success, "entry 4 changed the session");
    let read = |key: &[u8]| sm.engine.get(&realm, key).unwrap();
    assert_eq!(read(b"session"), Some(b"revoked".to_vec()));
    assert_eq!(read(b"claim:3"), Some(b"1".to_vec()));
    assert_eq!(read(b"claim:5"), None);
    assert_eq!(read(b"old"), None);
    assert_eq!(
        *seen.0.lock().unwrap(),
        [
            (b"session".to_vec(), true),
            (b"old".to_vec(), true),
            (b"session".to_vec(), true),
            (b"claim:3".to_vec(), true),
            (b"old".to_vec(), false),
            (b"session".to_vec(), true),
        ],
        "a refused batch reaches no cache"
    );
    let (applied, _) = sm.applied_state().await.unwrap();
    assert_eq!(applied, Some(make_log_id(5)), "a refused batch is applied");
}

#[tokio::test]
async fn increment_command_returns_successive_values() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();
    let incr = |index: u64| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: b"ctr".to_vec(),
        }),
    };

    let responses = sm.apply([incr(1), incr(2)]).await.unwrap();
    let values: Vec<u64> = responses
        .iter()
        .map(|r| crate::storage::decode_u64_counter(Some(&r.payload)).unwrap())
        .collect();
    assert_eq!(values, vec![1, 2]);
    assert_eq!(
        sm.engine.get(&realm, b"ctr").unwrap(),
        Some(2_u64.to_le_bytes().to_vec())
    );
}

#[tokio::test]
async fn an_undecodable_counter_is_repaired_to_the_entry_index() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();
    let incr = |index: u64, key: &[u8]| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: key.to_vec(),
        }),
    };
    let value = |r: &HearthLogResponse| crate::storage::decode_u64_counter(Some(&r.payload));
    sm.engine.put(&realm, b"ctr", b"bad").unwrap();
    sm.engine.put(&realm, b"ok", &3_u64.to_le_bytes()).unwrap();
    sm.engine
        .put(&realm, &applied_index_key(b"ok"), b"bad")
        .unwrap();

    let responses = sm
        .apply([
            incr(10, b"ctr"),
            incr(11, b"ok"),
            make_put_entry(12, realm.clone(), b"k".to_vec(), b"v".to_vec()),
            incr(13, b"ctr"),
        ])
        .await
        .expect("a corrupted counter must not fail the state machine");
    assert!(responses[0].success, "the corrupted counter is repaired");
    assert_eq!(
        value(&responses[0]).unwrap(),
        10,
        "repaired to the entry's index"
    );
    assert!(responses[1].success, "a corrupted sidecar is repaired too");
    assert_eq!(value(&responses[1]).unwrap(), 11);
    assert_eq!(
        value(&responses[3]).unwrap(),
        11,
        "the repaired counter increments normally afterwards"
    );
    assert_eq!(
        crate::storage::decode_u64_counter(
            sm.engine
                .get(&realm, &applied_index_key(b"ctr"))
                .unwrap()
                .as_deref()
        )
        .unwrap(),
        13
    );
    assert_eq!(
        sm.engine.get(&realm, b"k").unwrap(),
        Some(b"v".to_vec()),
        "later entries still apply"
    );
}

#[tokio::test]
async fn a_replayed_increment_is_not_counted_twice() {
    let dir = tempdir().unwrap();
    let data = dir.path().join("data");
    let realm = make_realm();
    let incr = |index: u64| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: b"ctr".to_vec(),
        }),
    };

    let mut sm = open_sm(&data);
    sm.apply([incr(1), incr(2)]).await.unwrap();
    drop(sm);

    let mut sm = open_sm(&data);
    sm.apply([incr(1), incr(2)]).await.unwrap();
    let fresh = sm.apply([incr(3)]).await.unwrap();

    assert_eq!(
        crate::storage::decode_u64_counter(Some(&fresh[0].payload)).unwrap(),
        3,
        "the first new increment after a replay returns 3"
    );
    assert_eq!(
        crate::storage::decode_u64_counter(sm.engine.get(&realm, b"ctr").unwrap().as_deref())
            .unwrap(),
        3,
        "three increments were committed; replaying two of them must not add two more"
    );
}

#[tokio::test]
async fn put_command_stores_value() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();

    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"k".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();

    let got = sm.engine.get(&realm, b"k").unwrap();
    assert_eq!(got, Some(b"v".to_vec()));
}

#[tokio::test]
async fn delete_command_removes_value() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();

    sm.apply([
        make_put_entry(1, realm.clone(), b"k".to_vec(), b"v".to_vec()),
        make_delete_entry(2, realm.clone(), b"k".to_vec()),
    ])
    .await
    .unwrap();

    let got = sm.engine.get(&realm, b"k").unwrap();
    assert!(got.is_none());
}

#[tokio::test]
async fn batch_command_writes_all_pairs() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();
    let pairs = vec![
        (b"a".to_vec(), b"1".to_vec()),
        (b"b".to_vec(), b"2".to_vec()),
        (b"c".to_vec(), b"3".to_vec()),
    ];

    sm.apply([make_batch_entry(1, realm.clone(), pairs.clone())])
        .await
        .unwrap();

    for (k, v) in &pairs {
        let got = sm.engine.get(&realm, k).unwrap();
        assert_eq!(got.as_deref(), Some(v.as_slice()));
    }
}

#[tokio::test]
async fn last_applied_tracks_log_index() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();

    assert!(sm.applied_state().await.unwrap().0.is_none());

    sm.apply([
        make_put_entry(1, realm.clone(), b"x".to_vec(), b"y".to_vec()),
        make_put_entry(5, realm.clone(), b"a".to_vec(), b"b".to_vec()),
    ])
    .await
    .unwrap();

    let (last, _) = sm.applied_state().await.unwrap();
    assert_eq!(last.unwrap().index, 5);
}

#[tokio::test]
async fn snapshot_install_leaves_an_exact_user_count() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let realm = make_realm();
    let user = |name: &str| {
        let mut key = crate::core::USER_RECORD_KEY_PREFIX.to_vec();
        key.extend_from_slice(name.as_bytes());
        key
    };

    let snapshot = {
        let mut sm_a = open_sm(&dir_a.path().join("data"));
        sm_a.apply([make_batch_entry(
            1,
            realm.clone(),
            vec![
                (user("a"), b"1".to_vec()),
                (user("b"), b"1".to_vec()),
                (user("c"), b"1".to_vec()),
            ],
        )])
        .await
        .unwrap();
        let mut builder = sm_a.get_snapshot_builder().await;
        builder.build_snapshot().await.unwrap()
    };

    let mut sm_b = open_sm(&dir_b.path().join("data"));
    sm_b.apply([make_batch_entry(
        1,
        realm.clone(),
        vec![(user("a"), b"old".to_vec()), (user("z"), b"old".to_vec())],
    )])
    .await
    .unwrap();
    install(&mut sm_b, snapshot).await.unwrap();

    let prefix = crate::core::USER_RECORD_KEY_PREFIX;
    let walked = sm_b
        .engine
        .scan_keys(&realm, prefix, &crate::storage::prefix_scan_end(prefix))
        .unwrap()
        .len() as u64;
    assert_eq!(walked, 3);
    assert_eq!(sm_b.engine.count_prefix(&realm, prefix, 0).unwrap(), 3);
}

#[tokio::test]
async fn snapshot_roundtrip_identical_keyspace() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let data_dir_a = dir_a.path().join("data");
    let data_dir_b = dir_b.path().join("data");

    let snapshot = {
        let mut sm_a = open_sm(&data_dir_a);
        let realm = make_realm();

        sm_a.apply([
            make_put_entry(1, realm.clone(), b"foo".to_vec(), b"bar".to_vec()),
            make_put_entry(2, realm.clone(), b"hello".to_vec(), b"world".to_vec()),
            make_batch_entry(
                3,
                realm.clone(),
                vec![
                    (b"a".to_vec(), b"1".to_vec()),
                    (b"b".to_vec(), b"2".to_vec()),
                ],
            ),
        ])
        .await
        .unwrap();

        let mut builder = sm_a.get_snapshot_builder().await;
        builder.build_snapshot().await.unwrap()
    };

    let mut sm_b = open_sm(&data_dir_b);
    install(&mut sm_b, snapshot).await.unwrap();

    let installed_realms: Vec<_> = sm_b
        .engine
        .list_realms()
        .unwrap()
        .into_iter()
        .filter(|r| *r != meta_realm())
        .collect();
    assert_eq!(installed_realms.len(), 1);
    let realm_id = installed_realms[0].clone();

    let check_pairs: &[(&[u8], &[u8])] = &[
        (b"foo", b"bar"),
        (b"hello", b"world"),
        (b"a", b"1"),
        (b"b", b"2"),
    ];
    for (k, v) in check_pairs {
        let got = sm_b.engine.get(&realm_id, k).unwrap();
        assert_eq!(
            got.as_deref(),
            Some(*v),
            "key {k:?} mismatch after snapshot install"
        );
    }
}

#[tokio::test]
async fn get_current_snapshot_none_initially() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    assert!(sm.get_current_snapshot().await.unwrap().is_none());
}

#[tokio::test]
async fn get_current_snapshot_returns_after_build_and_install() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let mut sm = open_sm(&data_dir);
    let realm = make_realm();

    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"k".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();

    let mut builder = sm.get_snapshot_builder().await;
    let snap = builder.build_snapshot().await.unwrap();

    install(&mut sm, snap).await.unwrap();
    assert!(sm.get_current_snapshot().await.unwrap().is_some());
}

#[tokio::test]
async fn get_current_snapshot_returns_the_snapshot_this_node_built() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    sm.apply([make_put_entry(
        1,
        make_realm(),
        b"k".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();

    let built = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();

    let current = sm
        .get_current_snapshot()
        .await
        .unwrap()
        .expect("the snapshot this node built must be served to followers");
    assert_eq!(current.meta.snapshot_id, built.meta.snapshot_id);
    let (mut current, mut built) = (current.snapshot, built.snapshot);
    assert_eq!(
        snapshot_bytes(&mut current).await,
        snapshot_bytes(&mut built).await
    );
}

fn keys_of(sm: &HearthStateMachine, realm: &RealmId) -> Vec<Vec<u8>> {
    sm.engine
        .scan(realm, &[], &[0xFF; 256])
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .filter(|k| !is_state_machine_meta_key(k))
        .collect()
}

#[tokio::test]
async fn a_snapshot_holds_the_state_at_its_index_only() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"k1".to_vec(),
        b"v1".to_vec(),
    )])
    .await
    .unwrap();
    let mut builder = sm.get_snapshot_builder().await;
    sm.apply([make_put_entry(
        2,
        realm.clone(),
        b"k2".to_vec(),
        b"v2".to_vec(),
    )])
    .await
    .unwrap();
    let snap = builder.build_snapshot().await.unwrap();
    assert_eq!(snap.meta.last_log_id, Some(make_log_id(1)));

    let mut sm_b = open_sm(&dir.path().join("b"));
    install(&mut sm_b, snap).await.unwrap();
    assert_eq!(keys_of(&sm_b, &realm), vec![b"k1".to_vec()]);
}

#[tokio::test]
async fn a_snapshot_survives_a_restart() {
    let dir = tempdir().unwrap();
    let data = dir.path().join("data");
    let built = {
        let mut sm = open_sm(&data);
        sm.apply([make_put_entry(
            1,
            make_realm(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        let mut built = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        snapshot_bytes(&mut built.snapshot).await
    };
    let mut sm = open_sm(&data);
    let mut current = sm
        .get_current_snapshot()
        .await
        .unwrap()
        .expect("the snapshot is served again after a restart");
    assert_eq!(current.meta.last_log_id, Some(make_log_id(1)));
    assert_eq!(snapshot_bytes(&mut current.snapshot).await, built);
    let files: Vec<_> = std::fs::read_dir(data.join(super::super::snapshot_store::DIR_NAME))
        .unwrap()
        .collect();
    assert_eq!(files.len(), 1, "one snapshot file is kept");
}

#[tokio::test]
async fn an_installed_snapshot_survives_a_restart() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(&dir.path().join("a"));
    sm.apply([make_put_entry(
        4,
        make_realm(),
        b"k".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let follower = dir.path().join("b");
    {
        let mut sm_b = open_sm(&follower);
        install(&mut sm_b, snap).await.unwrap();
    }
    let mut sm_b = open_sm(&follower);
    let current = sm_b.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(current.meta.last_log_id, Some(make_log_id(4)));
}

fn put_if_absent_entry(index: u64, realm: RealmId, key: &[u8]) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::PutIfAbsent {
            leader_timestamp: 0,
            realm,
            key: key.to_vec(),
            value: b"claimed".to_vec(),
        }),
    }
}

#[tokio::test]
async fn a_conditional_write_after_the_snapshot_point_answers_alike() {
    let dir = tempdir().unwrap();
    let mut leader = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    leader
        .apply([make_put_entry(
            1,
            realm.clone(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
    let mut builder = leader.get_snapshot_builder().await;
    let on_leader = leader
        .apply([put_if_absent_entry(2, realm.clone(), b"claim")])
        .await
        .unwrap();
    let snap = builder.build_snapshot().await.unwrap();

    let mut follower = open_sm(&dir.path().join("b"));
    install(&mut follower, snap).await.unwrap();
    let on_follower = follower
        .apply([put_if_absent_entry(2, realm.clone(), b"claim")])
        .await
        .unwrap();
    assert!(on_leader[0].success, "the claim is new on the leader");
    assert_eq!(on_follower[0].success, on_leader[0].success);
}

#[tokio::test]
async fn snapshot_files_hold_no_plaintext() {
    const MARKER: &[u8] = b"PLAINTEXT-MARKER-5c1f";
    let dir = tempdir().unwrap();
    let mut sm = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"k".to_vec(),
        MARKER.repeat(64),
    )])
    .await
    .unwrap();
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let mut sm_b = open_sm(&dir.path().join("b"));
    install(&mut sm_b, snap).await.unwrap();

    for node in ["a", "b"] {
        let snaps = dir
            .path()
            .join(node)
            .join(super::super::snapshot_store::DIR_NAME);
        let files: Vec<_> = std::fs::read_dir(&snaps)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "{node}: one snapshot file");
        let name = files[0].file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("snap-"), "{node}: {name}");
        let raw = std::fs::read(&files[0]).unwrap();
        for needle in [MARKER, b"HRSNAP01".as_slice()] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle),
                "{node}: {} found in {name}",
                String::from_utf8_lossy(needle)
            );
        }
    }
}

#[tokio::test]
async fn a_corrupted_transfer_is_refused_and_can_be_sent_again() {
    use tokio::io::AsyncWriteExt;
    let dir = tempdir().unwrap();
    let mut leader = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    leader
        .apply([make_put_entry(
            1,
            realm.clone(),
            b"new".to_vec(),
            vec![3u8; 9000],
        )])
        .await
        .unwrap();
    let mut snap = leader
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let bytes = snapshot_bytes(&mut snap.snapshot).await;

    let follower_dir = dir.path().join("b");
    let mut follower = open_sm(&follower_dir);
    follower
        .apply([make_put_entry(
            1,
            realm.clone(),
            b"old".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
    let mut corrupt = bytes.clone();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0x40;
    let mut received = follower.begin_receiving_snapshot().await.unwrap();
    received.write_all(&corrupt).await.unwrap();
    assert!(
        received.shutdown().await.is_err(),
        "the changed byte is caught"
    );
    drop(received);
    assert_eq!(keys_of(&follower, &realm), vec![b"old".to_vec()]);
    let snaps = follower_dir.join(super::super::snapshot_store::DIR_NAME);
    assert!(
        crate::cluster::test_fs::eventually(|| std::fs::read_dir(&snaps).unwrap().count() == 0)
            .await,
        "the refused file is removed"
    );

    install(&mut follower, snap).await.unwrap();
    assert_eq!(keys_of(&follower, &realm), vec![b"new".to_vec()]);
}

#[tokio::test]
async fn a_failed_install_leaves_no_received_file() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"new".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();

    let follower = dir.path().join("b");
    let snaps = follower.join(super::super::snapshot_store::DIR_NAME);
    let mut sm_b = open_sm(&follower);
    let snap = transfer(&mut sm_b, snap).await;
    let recv: Vec<_> = std::fs::read_dir(&snaps)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(recv.len(), 1);
    let mut raw = std::fs::read(&recv[0]).unwrap();
    raw[100] ^= 1;
    std::fs::write(&recv[0], raw).unwrap();

    assert!(install_received(&mut sm_b, snap).await.is_err());
    assert_eq!(keys_of(&sm_b, &realm), Vec::<Vec<u8>>::new());
    assert!(
        crate::cluster::test_fs::eventually(|| std::fs::read_dir(&snaps).unwrap().count() == 0)
            .await,
        "the received file is removed"
    );
}

async fn leader_snapshot(
    dir: &std::path::Path,
    realm: &RealmId,
) -> (HearthStateMachine, Snapshot<HearthRaftConfig>) {
    let mut sm = open_sm(dir);
    let rows = (0..100u32)
        .map(|i| (format!("new-{i:03}").into_bytes(), b"v".to_vec()))
        .collect();
    sm.apply([make_batch_entry(1, realm.clone(), rows)])
        .await
        .unwrap();
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    (sm, snap)
}

#[tokio::test]
async fn a_restore_cut_short_is_finished_by_the_next_start() {
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let (_leader, snap) = leader_snapshot(&dir.path().join("a"), &realm).await;
    let meta = snap.meta.clone();

    let follower = dir.path().join("b");
    let fs = crate::cluster::test_fs::TestFs::new();
    let engine = Arc::new(
        EmbeddedStorageEngine::open_with_fs(
            StorageConfig::dev(follower.clone()),
            Arc::clone(&fs) as Arc<dyn crate::storage::Fs>,
        )
        .unwrap(),
    );
    let mut sm_b = HearthStateMachine::new(Arc::clone(&engine)).unwrap();
    let snap = transfer(&mut sm_b, snap).await;
    fs.set_space(256);
    assert!(install_received(&mut sm_b, snap).await.is_err());
    assert_ne!(fs.refused_writes(), 0, "the restore ran out of space");
    drop(sm_b);
    drop(engine);
    let marker = follower.join("SNAPSHOT_RESTORE_IN_PROGRESS");
    assert!(marker.exists(), "the store is torn");

    let engine = open_storage(
        StorageConfig::dev(follower.clone()),
        Arc::new(crate::storage::RealFs),
    )
    .expect("the start finishes the install");
    assert!(!marker.exists());
    let mut sm_b = HearthStateMachine::new(Arc::new(engine)).unwrap();
    assert_eq!(sm_b.applied_state().await.unwrap().0, meta.last_log_id);
    assert_eq!(keys_of(&sm_b, &realm).len(), 100);
    let current = sm_b.get_current_snapshot().await.unwrap();
    assert_eq!(
        current.map(|s| s.meta),
        Some(meta),
        "the received file is this node's snapshot now"
    );
}

#[tokio::test]
async fn a_start_behind_the_purged_log_finishes_the_install() {
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let (_leader, snap) = leader_snapshot(&dir.path().join("a"), &realm).await;
    let meta = snap.meta.clone();

    let follower = dir.path().join("b");
    let mut sm_b = open_sm(&follower);
    let received = transfer(&mut sm_b, snap).await;
    let (part, _) = received.snapshot.take_received().unwrap();
    drop(sm_b);
    assert!(part.exists());

    let engine = Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(follower)).unwrap());
    let mut sm_b =
        HearthStateMachine::open(engine, Arc::new(OnceLock::new()), meta.last_log_id).unwrap();
    assert_eq!(sm_b.applied_state().await.unwrap().0, meta.last_log_id);
    assert_eq!(keys_of(&sm_b, &realm).len(), 100);
    let current = sm_b.get_current_snapshot().await.unwrap();
    assert_eq!(current.map(|s| s.meta), Some(meta));
}

#[tokio::test]
async fn a_received_snapshot_with_another_meta_changes_nothing() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(&dir.path().join("a"));
    let realm = make_realm();
    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"new".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();

    let mut sm_b = open_sm(&dir.path().join("b"));
    sm_b.apply([make_put_entry(
        1,
        realm.clone(),
        b"old".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    let snap = transfer(&mut sm_b, snap).await;
    let mut other = snap.meta.clone();
    other.last_log_id = Some(make_log_id(99));
    assert!(sm_b.install_snapshot(&other, snap.snapshot).await.is_err());
    assert_eq!(keys_of(&sm_b, &realm), vec![b"old".to_vec()]);
}

#[tokio::test]
async fn an_install_across_many_batches_leaves_exactly_the_snapshot() {
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let rows = |prefix: &str, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> {
        (0..n)
            .map(|i| (format!("{prefix}{i:06}").into_bytes(), vec![7u8; 40]))
            .collect()
    };
    let mut sm = open_sm(&dir.path().join("a"));
    let mut expected: Vec<Vec<u8>> = Vec::new();
    for batch in rows("lead:", 3 * RESTORE_BATCH_ROWS + 5).chunks(1000) {
        sm.engine.put_batch(&realm, batch).unwrap();
        expected.extend(batch.iter().map(|(k, _)| k.clone()));
    }
    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"zz".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    expected.push(b"zz".to_vec());
    let snap = sm
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();

    let mut sm_b = open_sm(&dir.path().join("b"));
    for batch in rows("stale:", 2 * RESTORE_BATCH_ROWS + 9).chunks(1000) {
        sm_b.engine.put_batch(&realm, batch).unwrap();
    }
    install(&mut sm_b, snap).await.unwrap();
    assert_eq!(keys_of(&sm_b, &realm), expected);
}

#[tokio::test]
async fn snapshot_build_includes_realm_this_node_never_applied() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let realm = make_realm();

    let config = StorageConfig::dev(dir_a.path().join("data"));
    let leader_engine: Arc<EmbeddedStorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
    leader_engine.put(&realm, b"survives", b"restart").unwrap();

    let mut sm_a = HearthStateMachine::new(Arc::clone(&leader_engine)).expect("state machine");

    let mut builder = sm_a.get_snapshot_builder().await;
    let snapshot = builder.build_snapshot().await.unwrap();

    let mut sm_b = open_sm(dir_b.path().join("data").as_path());
    install(&mut sm_b, snapshot).await.unwrap();

    assert_eq!(
        sm_b.engine.get(&realm, b"survives").unwrap(),
        Some(b"restart".to_vec()),
        "a realm on the leader's disk must reach the follower; a build that \
             enumerates known_realms omits it and install then deletes it everywhere"
    );
}

#[tokio::test]
async fn snapshot_install_clears_ondisk_realms_absent_from_snapshot() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();

    let snap = {
        let dir_a = tempdir().unwrap();
        let mut sm_a = open_sm(dir_a.path().join("data").as_path());
        sm_a.apply([make_put_entry(
            1,
            realm.clone(),
            b"keep".to_vec(),
            b"keep_val".to_vec(),
        )])
        .await
        .unwrap();
        let mut builder = sm_a.get_snapshot_builder().await;
        builder.build_snapshot().await.unwrap()
    };

    let config = StorageConfig::dev(data_dir.clone());
    let inner: Arc<EmbeddedStorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
    inner.put(&realm, b"stale", b"stale_val").unwrap();

    let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
    assert_eq!(
        sm.last_applied, None,
        "precondition: fresh state machine has applied nothing"
    );
    assert_eq!(
        inner.get(&realm, b"stale").unwrap(),
        Some(b"stale_val".to_vec()),
        "precondition: the stale key is on disk before the install"
    );

    install(&mut sm, snap).await.unwrap();

    assert_eq!(
        inner.get(&realm, b"keep").unwrap(),
        Some(b"keep_val".to_vec()),
        "snapshot data must be present after install"
    );
    assert_eq!(
        inner.get(&realm, b"stale").unwrap(),
        None,
        "a key absent from the installed snapshot must not survive the install; \
             the follower has diverged from the leader"
    );
}

#[tokio::test]
async fn snapshot_install_clears_realm_never_applied_by_this_node() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm_stale = make_realm();
    let realm_snap = make_realm();

    let snap = {
        let dir_a = tempdir().unwrap();
        let mut sm_a = open_sm(dir_a.path().join("data").as_path());
        sm_a.apply([make_put_entry(
            1,
            realm_snap.clone(),
            b"snap_key".to_vec(),
            b"snap_val".to_vec(),
        )])
        .await
        .unwrap();
        let mut builder = sm_a.get_snapshot_builder().await;
        builder.build_snapshot().await.unwrap()
    };

    let config = StorageConfig::dev(data_dir.clone());
    let inner: Arc<EmbeddedStorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
    inner.put(&realm_stale, b"stale_key", b"stale_val").unwrap();

    let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
    assert_eq!(
        sm.last_applied, None,
        "precondition: no prior applies on this state machine"
    );

    install(&mut sm, snap).await.unwrap();

    assert_eq!(
        inner.get(&realm_stale, b"stale_key").unwrap(),
        None,
        "a realm never applied by this node must not survive snapshot install when \
             it is absent from the incoming snapshot"
    );
    assert_eq!(
        inner.get(&realm_snap, b"snap_key").unwrap(),
        Some(b"snap_val".to_vec()),
        "snapshot data must be present after install"
    );
}

#[tokio::test]
async fn snapshot_install_visible_through_original_arc() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let config = StorageConfig::dev(data_dir.clone());
    let inner: Arc<EmbeddedStorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));

    let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
    let realm = make_realm();

    let snap = {
        let dir_a = tempdir().unwrap();
        let mut sm_a = open_sm(dir_a.path().join("data").as_path());
        sm_a.apply([make_put_entry(
            1,
            realm.clone(),
            b"snap_key".to_vec(),
            b"snap_val".to_vec(),
        )])
        .await
        .unwrap();
        let mut builder = sm_a.get_snapshot_builder().await;
        builder.build_snapshot().await.unwrap()
    };

    install(&mut sm, snap).await.unwrap();

    let via_inner = inner.get(&realm, b"snap_key").unwrap();
    assert_eq!(
        via_inner,
        Some(b"snap_val".to_vec()),
        "reads through the original engine Arc must observe post-install snapshot data"
    );
}

#[tokio::test]
async fn data_dir_lock_held_after_snapshot_install() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let mut sm = open_sm(&data_dir);
    let realm = make_realm();

    sm.apply([make_put_entry(
        1,
        realm.clone(),
        b"k".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();

    let mut builder = sm.get_snapshot_builder().await;
    let snap = builder.build_snapshot().await.unwrap();

    install(&mut sm, snap).await.unwrap();

    let result = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone()));
    assert!(
        matches!(result, Err(StorageError::AlreadyLocked { .. })),
        "data_dir must remain exclusively locked after snapshot install; got: {result:?}"
    );
}

#[tokio::test]
async fn concurrent_reads_during_snapshot_build() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let mut sm = open_sm(&data_dir);
    let realm = make_realm();
    let pairs: Vec<_> = (0u8..20).map(|i| (vec![i], vec![i * 2])).collect();

    sm.apply([make_batch_entry(1, realm.clone(), pairs.clone())])
        .await
        .unwrap();

    let engine_for_reader = Arc::clone(&sm.engine);
    let realm_for_reader = realm.clone();

    let read_handle = tokio::spawn(async move {
        pairs
            .iter()
            .map(|(k, _)| engine_for_reader.get(&realm_for_reader, k).unwrap())
            .collect::<Vec<_>>()
    });

    let mut builder = sm.get_snapshot_builder().await;
    let snap = builder.build_snapshot().await.unwrap();

    let observed = read_handle.await.unwrap();
    for (i, got) in observed.iter().enumerate() {
        let expected = u8::try_from(i).expect("index fits u8") * 2;
        assert_eq!(
            got.as_deref(),
            Some([expected].as_slice()),
            "concurrent read of key {i} during snapshot build must return its committed value",
        );
    }

    let mut file = snap.snapshot;
    assert_eq!(snapshot_rows(&mut file).await.len(), 20);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn applied_revjti_put_reaches_follower_projection() {
    use crate::audit::{AuditEngine, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, Timestamp};
    use crate::identity::prelude::*;
    use crate::identity::{
        decode_claims_unverified, ClientCredentialsRequest, CreateRealmRequest, CredentialConfig,
        EmbeddedIdentityEngine, IdentityConfig, RegisterClientRequest,
    };
    use crate::rbac::prelude::*;

    let dir = tempdir().unwrap();
    let embedded =
        Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().join("data"))).unwrap());
    let storage: Arc<dyn StorageEngine> = Arc::clone(&embedded) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let mk_identity = || {
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config.clone(),
            audit as Arc<dyn AuditEngine>,
        )
        .expect("identity engine")
    };

    let leader = mk_identity();
    let realm = leader
        .create_realm(&CreateRealmRequest {
            name: "revjti-cluster-realm".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();
    crate::rbac::EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .reconcile_scopes(
        &realm_id,
        &[crate::rbac::ScopeSpec {
            name: "read".to_string(),
            permissions: Some(Vec::new()),
        }],
    )
    .expect("declare scope");
    let secret = "revjti-secret-abcdefgh!";
    let client = leader
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "M2M".to_string(),
                redirect_uris: vec![],
                client_secret: Some(secret.to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    let response = leader
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some(secret.to_string()),
                scope: Some("read".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("client credentials token");
    let token = response.access_token().to_string();
    let claims = decode_claims_unverified(&token).expect("decode");
    let jti = claims.jti.clone().expect("sessionless token carries jti");

    let follower = Arc::new(mk_identity());
    assert!(
        follower.validate_token(&realm_id, &token).is_ok(),
        "sanity: the follower must accept the token before revocation"
    );

    let observer_slot: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>> = Arc::new(OnceLock::new());
    let mut sm =
        HearthStateMachine::with_observer_slot(Arc::clone(&embedded), Arc::clone(&observer_slot))
            .expect("state machine");
    observer_slot
        .set(Arc::clone(&follower) as Arc<dyn ReplicatedWriteObserver>)
        .ok();
    let revjti_key = crate::identity::keys::encode_revoked_jti(&jti);
    sm.apply([make_put_entry(
        1,
        realm_id.clone(),
        revjti_key,
        claims.exp.to_le_bytes().to_vec(),
    )])
    .await
    .unwrap();

    let after = follower.validate_token(&realm_id, &token);
    assert!(
        after.is_err(),
        "a token revoked via a replicated write must be refused by the follower \
             without a restart (§4.16#5), got: {after:?}"
    );
}

#[tokio::test]
async fn a_conditional_entry_keeps_the_stored_count_right() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();
    let prefix = crate::core::COUNTED_KEY_PREFIXES[0];
    let row = |n: u8| ([prefix, &[n]].concat(), vec![n]);
    let forged = (
        [b"\xFFcount:", prefix].concat(),
        99u64.to_le_bytes().to_vec(),
    );
    let entry = |index, puts, deletes| Entry {
        log_id: make_log_id(index),
        payload: EntryPayload::Normal(RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: vec![Precondition::absent(b"other".to_vec())],
            puts,
            deletes,
        }),
    };

    let answers = sm
        .apply([
            entry(1, vec![row(1), row(2), row(3), forged], Vec::new()),
            entry(2, Vec::new(), vec![row(1).0]),
        ])
        .await
        .unwrap();

    assert!(answers.iter().all(|answer| answer.success));
    assert_eq!(sm.engine.count_prefix(&realm, prefix, 1_000).unwrap(), 2);
}

#[tokio::test]
async fn a_conditional_entry_applied_twice_gives_its_first_answer_twice() {
    let dir = tempdir().unwrap();
    let mut sm = open_sm(dir.path().join("data").as_path());
    let realm = make_realm();
    let claim = || Entry {
        log_id: make_log_id(5),
        payload: EntryPayload::Normal(RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: vec![Precondition::absent(b"name".to_vec())],
            puts: vec![(b"name".to_vec(), b"owner".to_vec())],
            deletes: Vec::new(),
        }),
    };

    for time in ["first", "second", "third"] {
        let answers = sm.apply([claim()]).await.unwrap();

        assert!(answers[0].success, "{time}");
        let marker = sm.engine.get(&realm, &conditional_marker_key(5)).unwrap();
        assert_eq!(marker, Some(Vec::new()), "{time}");
    }
}
