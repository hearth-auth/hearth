//! A node killed at any point of a Raft snapshot install restarts from its
//! data directory with no operator step (#982).
//!
//! Each case kills the installing node with [`FaultFs`] (from one change to
//! the disk on, nothing more reaches it) after a different number of
//! changes, from the install's first to past its last. It then restarts the node the
//! way `hearth serve` does in cluster mode
//! ([`hearth::cluster::state_machine::open_storage`]). The restarted node
//! must hold either its rows from before the install or exactly the
//! snapshot's rows, never a mix of the two (HEA-2132), with the applied
//! state that goes with them.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::io::SeekFrom;
use std::path::Path;
use std::sync::Arc;

use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Snapshot};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use hearth::cluster::state_machine::open_storage;
use hearth::cluster::types::RaftCommand;
use hearth::cluster::{HearthRaftConfig, HearthStateMachine};
use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, RealFs, StorageConfig, StorageEngine, StorageError};

use crate::{FaultFs, RESTORE_MARKER};

/// More rows than one restore batch (4,096), so both phases write several
/// batches in the shared realm.
const ROWS: u32 = 5_000;

/// The snapshot directory under the data directory.
const SNAPSHOT_DIR: &str = "raft-snapshots";

type Rows = BTreeSet<(RealmId, Vec<u8>, Vec<u8>)>;

/// The realm both nodes write, so a mix can happen inside one realm.
fn shared_realm() -> RealmId {
    RealmId::new(Uuid::from_u128(0xA))
}

fn batch(index: u64, realm: &RealmId, prefix: &str, rows: u32) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(RaftCommand::Batch {
            leader_timestamp: 0,
            realm: realm.clone(),
            entries: (0..rows)
                .map(|i| {
                    (
                        format!("{prefix}-{i:05}").into_bytes(),
                        format!("{prefix}-value-{i}").into_bytes(),
                    )
                })
                .collect(),
        }),
    }
}

/// Every data row of `engine`, without the state machine's own
/// applied-state rows (`\0raft:sm:*`), which every node writes for itself.
fn rows(engine: &dyn StorageEngine) -> Rows {
    let mut out = Rows::new();
    for realm in engine.list_realms().unwrap() {
        for entry in engine.scan(&realm, &[], &[0xFF; 256]).unwrap() {
            if !entry.key.starts_with(b"\0raft:sm:") {
                out.insert((realm.clone(), entry.key.clone(), entry.value.clone()));
            }
        }
    }
    out
}

/// The leader: a store with the shared realm and one of its own, and a
/// snapshot of it at index 11.
async fn leader(dir: &Path) -> (HearthStateMachine, Rows) {
    let engine =
        Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).unwrap());
    let mut sm = HearthStateMachine::new(Arc::clone(&engine)).unwrap();
    let own = RealmId::new(Uuid::from_u128(0xC));
    sm.apply([
        batch(10, &shared_realm(), "new", ROWS),
        batch(11, &own, "new-own", 10),
    ])
    .await
    .unwrap();
    sm.get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .unwrap();
    (sm, rows(engine.as_ref()))
}

/// The installing node, on `fs`: other rows in the shared realm, a realm
/// the snapshot does not hold, applied up to index 2.
async fn follower(
    dir: &Path,
    fs: &Arc<FaultFs>,
) -> (Arc<EmbeddedStorageEngine>, HearthStateMachine) {
    let engine = Arc::new(
        EmbeddedStorageEngine::open_with_fs(
            StorageConfig::dev(dir.to_path_buf()),
            Arc::clone(fs) as _,
        )
        .unwrap(),
    );
    let mut sm = HearthStateMachine::new(Arc::clone(&engine)).unwrap();
    let own = RealmId::new(Uuid::from_u128(0xB));
    sm.apply([
        batch(1, &shared_realm(), "old", ROWS),
        batch(2, &own, "old-own", 10),
    ])
    .await
    .unwrap();
    (engine, sm)
}

/// Sends the leader's current snapshot to `to` the way openraft does: into
/// the file `to` opens for receiving, then `shutdown`, which checks it.
async fn transfer(
    from: &mut HearthStateMachine,
    to: &mut HearthStateMachine,
) -> Snapshot<HearthRaftConfig> {
    let snap = from.get_current_snapshot().await.unwrap().unwrap();
    let mut source = snap.snapshot;
    source.seek(SeekFrom::Start(0)).await.unwrap();
    let mut received = to.begin_receiving_snapshot().await.unwrap();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = source.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        received.write_all(&buf[..n]).await.unwrap();
    }
    received.shutdown().await.unwrap();
    Snapshot {
        meta: snap.meta,
        snapshot: received,
    }
}

/// Kills the installing node after 0, 1, 2, … changes to the disk by the
/// install, until the install finishes before the kill. Every restart must succeed, from
/// the data directory alone, and serve the old rows or the snapshot's.
#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_node_killed_at_any_point_of_a_snapshot_install_restarts() {
    let leader_dir = tempfile::tempdir().unwrap();
    let (mut leader, snapshot_rows) = leader(leader_dir.path()).await;
    let mut torn = 0;
    for ops in 0u64.. {
        assert!(ops < 10_000, "the install never finished");
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let fs = Arc::new(FaultFs::new());
        let (engine, mut sm) = follower(&data, &fs).await;
        let old_rows = rows(engine.as_ref());
        let old_applied = sm.applied_state().await.unwrap().0;
        let received = transfer(&mut leader, &mut sm).await;
        let meta = received.meta.clone();

        fs.config.kill_after_ops(ops);
        let installed = sm.install_snapshot(&meta, received.snapshot).await;
        assert_eq!(
            installed.is_err(),
            fs.config.killed(),
            "after {ops} changes: the install fails exactly when the kill lands inside it"
        );
        // The process is gone: nothing of it may hold the data directory.
        drop(sm);
        drop(engine);
        if data.join(RESTORE_MARKER).exists() {
            torn += 1;
        }

        let engine = Arc::new(
            open_storage(StorageConfig::dev(data.clone()), Arc::new(RealFs)).unwrap_or_else(|e| {
                panic!("killed after {ops} changes of the install, the node does not start: {e}")
            }),
        );
        assert!(
            !data.join(RESTORE_MARKER).exists(),
            "after {ops} changes: a started node has no restore marker"
        );
        let got = rows(engine.as_ref());
        let mut sm = HearthStateMachine::new(Arc::clone(&engine)).unwrap();
        let (applied, membership) = sm.applied_state().await.unwrap();
        if got == snapshot_rows {
            assert_eq!(applied, meta.last_log_id, "after {ops} changes");
            assert_eq!(membership, meta.last_membership, "after {ops} changes");
            let current = sm.get_current_snapshot().await.unwrap();
            assert_eq!(
                current.map(|s| s.meta),
                Some(meta.clone()),
                "after {ops} changes: the node keeps the installed snapshot"
            );
        } else {
            assert!(
                got == old_rows,
                "killed after {ops} changes, the restarted node holds a mix: {} rows, {} of \
                 them from the snapshot",
                got.len(),
                got.intersection(&snapshot_rows).count()
            );
            assert_eq!(applied, old_applied, "after {ops} changes");
        }
        if installed.is_ok() {
            break;
        }
    }
    assert!(
        torn > 1,
        "no kill landed inside the restore window ({torn} left the marker)"
    );
}

/// When no file holds the marker's snapshot whole, nothing can finish the
/// install: the node must still refuse to start rather than serve the torn
/// store. After a `kill -9` the received file is on disk (the test above);
/// this is a disk that lost or damaged it.
#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_torn_install_without_its_snapshot_file_refuses_to_start() {
    let leader_dir = tempfile::tempdir().unwrap();
    let (mut leader, _) = leader(leader_dir.path()).await;
    for damage in ["removed", "corrupted"] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let fs = Arc::new(FaultFs::new());
        let (engine, mut sm) = follower(&data, &fs).await;
        let received = transfer(&mut leader, &mut sm).await;
        let meta = received.meta.clone();
        // Killed inside Phase 1: the store is torn.
        fs.config.kill_after_marker_ops(2);
        let installed = sm.install_snapshot(&meta, received.snapshot).await;
        assert!(
            matches!(installed, Err(openraft::StorageError::IO { .. })),
            "{damage}: the kill fails the install's writes: {installed:?}"
        );
        assert!(fs.config.killed());
        drop(sm);
        drop(engine);
        assert!(
            data.join(RESTORE_MARKER).exists(),
            "{damage}: the store is torn"
        );

        for entry in std::fs::read_dir(data.join(SNAPSHOT_DIR)).unwrap() {
            let path = entry.unwrap().path();
            if damage == "removed" {
                std::fs::remove_file(&path).unwrap();
            } else {
                let mut raw = std::fs::read(&path).unwrap();
                let last = raw.len() - 1;
                raw[last] ^= 1;
                std::fs::write(&path, raw).unwrap();
            }
        }

        let refused = open_storage(StorageConfig::dev(data.clone()), Arc::new(RealFs));
        match refused {
            Err(StorageError::TornSnapshotRestore { snapshot_id, .. }) => {
                assert_eq!(snapshot_id, meta.snapshot_id, "{damage}");
            }
            other => {
                panic!("{damage}: a torn store with no usable file must refuse to start: {other:?}")
            }
        }
        assert!(
            data.join(RESTORE_MARKER).exists(),
            "{damage}: the marker stays"
        );
        assert!(
            matches!(
                EmbeddedStorageEngine::open(StorageConfig::dev(data.clone())),
                Err(StorageError::TornSnapshotRestore { .. })
            ),
            "{damage}: a plain open refuses the torn store too"
        );
    }
}
