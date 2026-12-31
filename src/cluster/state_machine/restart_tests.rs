use std::collections::{BTreeMap, BTreeSet};

use openraft::storage::{RaftLogStorage, StorageHelper};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
use tempfile::tempdir;

use super::tests::install;
use super::*;
use crate::cluster::log_store::HearthLogStore;
use crate::storage::SealedFiles;
use crate::storage::{EmbeddedStorageEngine, StorageConfig};

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, 1), index)
}

fn put(index: u64, realm: &RealmId, key: &[u8], value: &[u8]) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(RaftCommand::Put {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: key.to_vec(),
            value: value.to_vec(),
        }),
    }
}

fn incr(index: u64, realm: &RealmId, key: &[u8]) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: key.to_vec(),
        }),
    }
}

fn retire(index: u64, node_id: u64) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(RaftCommand::RetireNode {
            leader_timestamp: 0,
            node_id,
        }),
    }
}

fn membership(index: u64) -> Entry<HearthRaftConfig> {
    let nodes = BTreeMap::from([(
        1_u64,
        HearthNode {
            addr: "node-1".to_string(),
        },
    )]);
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Membership(Membership::new(vec![BTreeSet::from([1_u64])], nodes)),
    }
}

fn engine(dir: &std::path::Path) -> Arc<EmbeddedStorageEngine> {
    Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(dir.join("data"))).unwrap())
}

async fn first_life(
    dir: &std::path::Path,
    entries: Vec<Entry<HearthRaftConfig>>,
    purge_to: Option<u64>,
) {
    let mut log = HearthLogStore::open(&dir.join("raft.db"), &SealedFiles::for_tests(dir)).unwrap();
    log.append_for_test(&entries);
    let last = entries.last().unwrap().log_id;
    log.save_committed(Some(last)).await.unwrap();
    let mut sm = HearthStateMachine::new(engine(dir)).unwrap();
    sm.apply(entries).await.unwrap();
    if let Some(index) = purge_to {
        log.purge(log_id(index)).await.unwrap();
    }
}

async fn restart(dir: &std::path::Path) -> (HearthStateMachine, Option<LogId<u64>>) {
    let mut log = HearthLogStore::open(&dir.join("raft.db"), &SealedFiles::for_tests(dir)).unwrap();
    let mut sm = HearthStateMachine::new(engine(dir)).unwrap();
    let state = StorageHelper::new(&mut log, &mut sm)
        .get_initial_state()
        .await
        .expect("a node must restart after its log was purged");
    (sm, state.committed)
}

#[tokio::test]
async fn a_node_restarts_after_its_log_was_purged() {
    let dir = tempdir().unwrap();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let mut entries = vec![membership(0)];
    for i in 1..10_u64 {
        entries.push(put(i, &realm, format!("k{i}").as_bytes(), b"v"));
    }
    first_life(dir.path(), entries, Some(5)).await;

    let (mut sm, applied) = restart(dir.path()).await;
    assert_eq!(
        applied.map(|l| l.index),
        Some(9),
        "resumes at the committed index"
    );
    let (last, stored_membership) = sm.applied_state().await.unwrap();
    assert_eq!(last, Some(log_id(9)));
    assert_eq!(
        stored_membership.log_id().map(|l| l.index),
        Some(0),
        "the applied membership survives the restart"
    );
    assert_eq!(sm.engine.get(&realm, b"k9").unwrap(), Some(b"v".to_vec()));
}

#[tokio::test]
async fn a_restart_does_not_replay_applied_entries() {
    let dir = tempdir().unwrap();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    first_life(
        dir.path(),
        vec![
            membership(0),
            put(1, &realm, b"epoch", &7_u64.to_le_bytes()),
            incr(2, &realm, b"epoch"),
            incr(3, &realm, b"epoch"),
        ],
        None,
    )
    .await;
    let (sm, applied) = restart(dir.path()).await;
    assert_eq!(applied.map(|l| l.index), Some(3));
    assert_eq!(
        crate::storage::decode_u64_counter(sm.engine.get(&realm, b"epoch").unwrap().as_deref())
            .unwrap(),
        9
    );
}

#[tokio::test]
async fn a_reapplied_put_on_a_counter_moves_its_sidecar() {
    let dir = tempdir().unwrap();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let mut sm = HearthStateMachine::new(engine(dir.path())).unwrap();
    let entries = || {
        vec![
            put(1, &realm, b"epoch", &7_u64.to_le_bytes()),
            incr(2, &realm, b"epoch"),
            incr(3, &realm, b"epoch"),
        ]
    };
    sm.apply(entries()).await.unwrap();
    sm.apply(entries()).await.unwrap();
    assert_eq!(
        crate::storage::decode_u64_counter(sm.engine.get(&realm, b"epoch").unwrap().as_deref())
            .unwrap(),
        9,
        "re-applying the same three entries converges on the same counter"
    );
}

#[tokio::test]
async fn a_snapshot_install_persists_the_applied_state() {
    let leader_dir = tempdir().unwrap();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let mut leader = HearthStateMachine::new(engine(leader_dir.path())).unwrap();
    leader
        .apply(vec![
            membership(0),
            put(1, &realm, b"k", b"v"),
            put(2, &realm, b"k2", b"v"),
        ])
        .await
        .unwrap();
    let snapshot = leader
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let mut snapshot = snapshot;
    let rows = super::tests::snapshot_rows(&mut snapshot.snapshot).await;
    assert!(
        rows.iter().all(|(_, k, _)| !is_state_machine_meta_key(k)),
        "the applied-state rows are node-local, not snapshot data"
    );

    let dir = tempdir().unwrap();
    {
        let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
        install(&mut follower, snapshot).await.unwrap();
    }
    let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
    let (last, stored_membership) = follower.applied_state().await.unwrap();
    assert_eq!(last, Some(log_id(2)));
    assert_eq!(stored_membership.log_id().map(|l| l.index), Some(0));
}

#[tokio::test]
async fn a_retired_node_id_survives_a_snapshot_install_and_a_restart() {
    let leader_dir = tempdir().unwrap();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let entries = vec![
        membership(0),
        retire(1, 4),
        put(2, &realm, b"k", b"v"),
        retire(3, 5),
        retire(4, 4),
    ];
    first_life(leader_dir.path(), entries, Some(4)).await;
    let (mut leader, applied) = restart(leader_dir.path()).await;
    assert_eq!(applied.map(|l| l.index), Some(4));
    assert_eq!(
        *leader.retired_nodes().load(),
        BTreeSet::from([4, 5]),
        "the set survives a restart; retiring 4 again changes nothing"
    );

    let mut snapshot = leader
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    let rows = super::tests::snapshot_rows(&mut snapshot.snapshot).await;
    assert!(
        rows.iter()
            .any(|(r, k, _)| *r == meta_realm() && k == SM_RETIRED_KEY),
        "the snapshot carries the set"
    );

    let dir = tempdir().unwrap();
    {
        let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
        let retired = follower.retired_nodes();
        assert!(retired.load().is_empty());
        install(&mut follower, snapshot).await.unwrap();
        assert_eq!(
            *retired.load(),
            BTreeSet::from([4, 5]),
            "the install replaces the set the engine holds"
        );
    }
    let follower = HearthStateMachine::new(engine(dir.path())).unwrap();
    assert_eq!(
        *follower.retired_nodes().load(),
        BTreeSet::from([4, 5]),
        "the installed set survives a restart"
    );
}

fn one_wal(dir: &std::path::Path) -> std::path::PathBuf {
    let files = std::fs::read_dir(dir.join("data")).unwrap();
    let mut wals: Vec<_> = files
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "wal"))
        .collect();
    assert_eq!(wals.len(), 1, "{wals:?}");
    wals.remove(0)
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for file in std::fs::read_dir(from).unwrap() {
        let file = file.unwrap();
        let target = to.join(file.file_name());
        if file.file_type().unwrap().is_dir() {
            copy_dir(&file.path(), &target);
        } else {
            std::fs::copy(file.path(), target).unwrap();
        }
    }
}

#[tokio::test]
async fn a_power_cut_inside_a_batch_loses_only_entries_that_are_applied_again() {
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let take_turn = |index, from: &[u8], to: &[u8]| Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: vec![Precondition::unchanged(b"turn".to_vec(), from.to_vec())],
            puts: vec![(b"turn".to_vec(), to.to_vec())],
            deletes: Vec::new(),
        }),
    };
    let entries = || {
        vec![
            membership(0),
            put(1, &realm, b"turn", b"a"),
            put(2, &realm, b"epoch", &7_u64.to_le_bytes()),
            take_turn(3, b"a", b"b"),
            incr(4, &realm, b"epoch"),
            take_turn(5, b"a", b"c"),
            incr(6, &realm, b"epoch"),
            take_turn(7, b"b", b"d"),
        ]
    };
    let whole = tempdir().unwrap();
    let mut sm = HearthStateMachine::new(engine(whole.path())).unwrap();
    let before = std::fs::metadata(one_wal(whole.path())).unwrap().len();
    let answers = format!("{:?}", sm.apply(entries()).await.unwrap());
    let after = std::fs::metadata(one_wal(whole.path())).unwrap().len();

    let mut resumed_at = BTreeSet::new();
    for cut in (before..=after).step_by(16) {
        let dir = tempdir().unwrap();
        copy_dir(&whole.path().join("data"), &dir.path().join("data"));
        let wal = std::fs::OpenOptions::new()
            .write(true)
            .open(one_wal(dir.path()));
        wal.unwrap().set_len(cut).unwrap();

        let mut sm = HearthStateMachine::new(engine(dir.path())).unwrap();
        let (applied, _) = sm.applied_state().await.unwrap();
        let next = applied.map_or(0, |id| id.index + 1);
        resumed_at.insert(next);
        let missing: Vec<_> = entries().split_off(usize::try_from(next).unwrap());
        let again = format!("{:?}", sm.apply(missing).await.unwrap());
        assert!(
            answers.ends_with(again.trim_start_matches('[')),
            "cut at {cut}: {again} is not the end of {answers}"
        );
        assert_eq!(sm.engine.get(&realm, b"turn").unwrap().unwrap(), b"d");
        let epoch = sm.engine.get(&realm, b"epoch").unwrap();
        let epoch = crate::storage::decode_u64_counter(epoch.as_deref()).unwrap();
        assert_eq!(epoch, 9, "cut at {cut}");
    }
    assert!(resumed_at.len() > 6, "cuts between entries: {resumed_at:?}");
}
