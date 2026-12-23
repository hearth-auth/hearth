use std::path::Path;
use std::sync::Arc;

use hearth::cluster::types::RaftCommand;
use hearth::cluster::{HearthRaftConfig, HearthStateMachine};
use hearth::core::RealmId;
use hearth::storage::{
    EmbeddedStorageEngine, Precondition, StorageConfig, StorageEngine, StorageError,
};
use openraft::storage::RaftStateMachine;
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};

use crate::FaultFs;

type Rows = (Option<u64>, Vec<String>);

fn config(dir: &Path) -> StorageConfig {
    let mut config = StorageConfig::production(dir.to_path_buf(), 8 * 1024, 64 << 20, 64);
    config.dev_mode = true;
    config
}

fn entry(realm: &RealmId, index: u64) -> Entry<HearthRaftConfig> {
    let owned = |n: u64| format!("idx:{n:04}").into_bytes();
    let previous = (index > 1).then(|| (index - 1).to_le_bytes().to_vec());
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 0), index),
        payload: EntryPayload::Normal(RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: vec![
                Precondition {
                    key: b"row".to_vec(),
                    expected: previous,
                },
                Precondition::absent(owned(index)),
            ],
            puts: vec![
                (b"row".to_vec(), index.to_le_bytes().to_vec()),
                (owned(index), vec![3; 100]),
            ],
            deletes: vec![owned(index - 1)],
        }),
    }
}

fn rows(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Rows {
    let row = engine.get(realm, b"row").expect("row");
    let index = engine.scan(realm, b"idx:", b"idx;").expect("index rows");
    (
        row.map(|v| u64::from_le_bytes(v.try_into().expect("eight bytes"))),
        index
            .into_iter()
            .map(|entry| String::from_utf8(entry.key).expect("utf-8 key"))
            .collect(),
    )
}

async fn restart_and_replay(dir: &Path, realm: &RealmId, last: u64) -> (Vec<u64>, Rows) {
    let engine = Arc::new(EmbeddedStorageEngine::open(config(dir)).expect("reopen"));
    let mut machine = HearthStateMachine::new(Arc::clone(&engine) as _).expect("state machine");
    let applied = machine.applied_state().await.expect("applied state").0;
    let mut refused = Vec::new();
    for index in applied.map_or(1, |id| id.index + 1)..=last {
        let answers = machine.apply([entry(realm, index)]).await.expect("replay");
        if !answers[0].success {
            refused.push(index);
        }
    }
    (refused, rows(&engine, realm))
}

fn agreed(last: u64) -> (Vec<u64>, Rows) {
    (Vec::new(), (Some(last), vec![format!("idx:{last:04}")]))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conditional_batch_is_answered_alike_after_a_kill_at_any_disk_operation() {
    const LAST: u64 = 70;
    let mut kills = 0;
    for operation in 0.. {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = Arc::new(FaultFs::new());
        let realm = RealmId::generate();
        {
            let engine = Arc::new(
                EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::clone(&fs) as _)
                    .expect("open"),
            );
            let mut machine = HearthStateMachine::new(engine).expect("state machine");
            fs.config.kill_after_ops(operation);
            for index in 1..=LAST {
                match machine.apply([entry(&realm, index)]).await {
                    Ok(answers) => assert!(answers[0].success),
                    Err(_) => break,
                }
            }
        }
        if !fs.config.killed() {
            break;
        }
        kills += 1;
        assert_eq!(
            restart_and_replay(dir.path(), &realm, LAST).await,
            agreed(LAST),
            "killed at disk operation {operation}"
        );
    }
    assert!(kills > 100, "only {kills} kill points were tried");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conditional_batch_is_answered_alike_after_a_failed_log_write_and_a_flush() {
    const LAST: u64 = 40;
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::new());
    let realm = RealmId::generate();
    {
        let engine = Arc::new(
            EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::clone(&fs) as _)
                .expect("open"),
        );
        let mut machine = HearthStateMachine::new(Arc::clone(&engine) as _).expect("machine");
        for index in 1..=9 {
            machine.apply([entry(&realm, index)]).await.expect("apply");
        }
        fs.config.arm_write_failure();
        assert!(
            machine.apply([entry(&realm, 10)]).await.is_err(),
            "the armed log write fails"
        );
        assert!(
            matches!(engine.flush_memtable(), Err(StorageError::Io(_))),
            "rows of a failed write never reach a store file"
        );
    }
    assert_eq!(
        restart_and_replay(dir.path(), &realm, LAST).await,
        agreed(LAST)
    );
}
