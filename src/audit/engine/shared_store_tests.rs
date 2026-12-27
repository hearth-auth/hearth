use std::sync::Arc;

use super::*;
use crate::cluster::{AuditChainWriter, AuditedWrite, ChainedAnswer};
use crate::core::SystemClock;
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, Precondition, StorageConfig, StorageError,
};

struct TwoNodes {
    _dir: tempfile::TempDir,
    storage: Arc<dyn StorageEngine>,
    first: Arc<EmbeddedAuditEngine>,
    second: Arc<EmbeddedAuditEngine>,
    realm: RealmId,
}

impl TwoNodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let storage: Arc<dyn StorageEngine> = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        );
        let engine = || {
            Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::new(SystemClock) as Arc<dyn Clock>,
            ))
        };
        Self {
            first: engine(),
            second: engine(),
            _dir: dir,
            storage,
            realm: RealmId::generate(),
        }
    }

    fn event(&self, resource: &str) -> CreateAuditEvent {
        CreateAuditEvent {
            realm_id: self.realm.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: resource.to_string(),
            metadata: None,
        }
    }

    fn append(&self, engine: &EmbeddedAuditEngine, resource: &str) {
        engine.append(&self.event(resource)).expect("append");
    }

    fn assert_one_chain_of(&self, events: u64) {
        for engine in [&self.first, &self.second] {
            assert_eq!(engine.count_events(&self.realm).expect("count"), events);
            assert!(engine
                .verify_integrity(&self.realm, None, None)
                .expect("verify"));
        }
    }
}

#[test]
fn two_nodes_that_append_in_turn_write_one_chain() {
    let nodes = TwoNodes::new();
    for n in 0..5 {
        nodes.append(&nodes.first, &format!("first-{n}"));
        nodes.append(&nodes.second, &format!("second-{n}"));
    }
    nodes.assert_one_chain_of(10);
}

#[test]
fn a_node_prunes_a_chain_that_another_node_extended_and_pruned() {
    let nodes = TwoNodes::new();
    for n in 0..4 {
        nodes.append(&nodes.first, &format!("first-{n}"));
    }
    nodes.append(&nodes.second, "second");
    let pruned = nodes.first.prune_oldest(&nodes.realm, 2).expect("prune");
    assert_eq!(pruned, 2);
    let pruned = nodes.second.prune_oldest(&nodes.realm, 1).expect("prune");
    assert_eq!(pruned, 1);
    nodes.append(&nodes.first, "after");
    nodes.assert_one_chain_of(3);
}

#[test]
fn an_import_goes_on_the_chain_that_another_node_extends() {
    let nodes = TwoNodes::new();
    let archived: Vec<AuditEvent> = (0..IMPORT_CHUNK * 3)
        .map(|n| AuditEvent {
            id: AuditEventId::generate(),
            realm_id: nodes.realm.clone(),
            actor: "archived".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: format!("archived-{n}"),
            timestamp: Timestamp::from_micros(1),
            metadata: None,
            integrity_hash: String::new(),
        })
        .collect();
    let mut taken = 0;
    let mut events = archived.iter().cloned().inspect(|_| {
        taken += 1;
        if taken % IMPORT_CHUNK == 1 {
            nodes.append(&nodes.second, "meanwhile");
        }
    });
    let outcome = nodes
        .first
        .import_event_stream(&nodes.realm, &mut events)
        .expect("import");
    let imported = u64::try_from(archived.len()).expect("count");
    assert_eq!(outcome.imported, imported);
    assert_eq!(outcome.duplicates, 0);
    nodes.assert_one_chain_of(imported + 3);
}

fn until_not_busy<T>(mut write: impl FnMut() -> Result<T, AuditError>) -> T {
    loop {
        match write().map_err(AuditError::into_storage) {
            Ok(written) => return written,
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::LeaderBusy,
                ..
            }) => std::thread::yield_now(),
            Err(e) => panic!("write: {e}"),
        }
    }
}

#[test]
fn nodes_that_append_and_prune_at_once_keep_one_chain_and_a_refused_write_leaves_nothing() {
    let nodes = TwoNodes::new();
    for n in 0..20 {
        nodes.append(&nodes.first, &format!("old-{n}"));
    }
    std::thread::scope(|scope| {
        for engine in [&nodes.first, &nodes.second] {
            let nodes = &nodes;
            scope.spawn(move || {
                for n in 0..50 {
                    until_not_busy(|| engine.append(&nodes.event(&format!("new-{n}"))));
                }
            });
        }
        scope.spawn(|| {
            for _ in 0..10 {
                let pruned = until_not_busy(|| nodes.second.prune_oldest(&nodes.realm, 1));
                assert_eq!(pruned, 1);
            }
        });
    });
    nodes.assert_one_chain_of(110);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_for_another_node_keeps_the_event_and_checks_the_condition() {
    let nodes = TwoNodes::new();
    let mut request = nodes.event("forwarded");
    request.metadata = Some(crate::audit::AuditMetadata::of(&"note"));
    let write = AuditedWrite {
        realm: nodes.realm.clone(),
        event: append::ForwardedEvent::of(&NewEvent::of(&request))
            .and_then(|event| append::encode(&append::LeaderWork::Event(event)))
            .expect("encode"),
        conditions: vec![Precondition::absent(b"claimed".to_vec())],
        puts: vec![(b"claimed".to_vec(), b"1".to_vec())],
        deletes: Vec::new(),
        ends_access: false,
    };
    let stored = Arc::clone(&nodes.first)
        .write(write.clone(), Arc::new(|| true))
        .await
        .expect("write");
    let ChainedAnswer::Written(stored) = stored else {
        panic!("not written");
    };
    let stored = decode_event(&stored).expect("event");
    assert_eq!(stored.resource_id, "forwarded");
    assert_eq!(stored.metadata, Some("note".into()));
    let row = nodes.storage.get(&nodes.realm, b"claimed").expect("row");
    assert_eq!(row.as_deref(), Some(b"1".as_slice()));

    let again = Arc::clone(&nodes.first)
        .write(write.clone(), Arc::new(|| true))
        .await
        .expect("second write");
    assert!(
        matches!(again, ChainedAnswer::ConditionUnmet),
        "the condition no longer holds"
    );
    nodes.assert_one_chain_of(1);

    for event in [
        write.event.clone(),
        append::encode(&append::LeaderWork::Prune(Vec::new().into())).expect("encode"),
    ] {
        let late = AuditedWrite {
            event,
            conditions: Vec::new(),
            ..write.clone()
        };
        let late = Arc::clone(&nodes.first).write(late, Arc::new(|| false));
        assert!(
            matches!(late.await.expect("answered"), ChainedAnswer::TooLate),
            "its sender gave up"
        );
    }
    nodes.assert_one_chain_of(1);
}
