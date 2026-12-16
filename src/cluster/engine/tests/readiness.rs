use super::*;

#[test]
fn leader_gap_requires_a_leader_and_a_leader_requires_a_recent_quorum() {
    assert_eq!(leader_gap(2, Some(1), None, 3), None);
    assert_eq!(leader_gap(2, None, None, 3), Some("no_leader"));
    assert_eq!(leader_gap(1, Some(1), Some(0), 3), None);
    assert_eq!(
        leader_gap(1, Some(1), Some(ELECTION_TIMEOUT_MAX_MS), 3),
        None
    );
    assert_eq!(
        leader_gap(1, Some(1), Some(ELECTION_TIMEOUT_MAX_MS + 1), 3),
        Some("no_quorum")
    );
    assert_eq!(leader_gap(1, Some(1), None, 3), Some("no_quorum"));
    assert_eq!(leader_gap(1, Some(1), None, 1), None);
}

#[test]
fn a_node_waits_as_a_learner_until_it_is_a_voter() {
    use std::collections::{BTreeMap, BTreeSet};

    let membership = |voters: &[u64], learners: &[u64]| {
        let nodes = voters
            .iter()
            .chain(learners)
            .map(|id| (*id, HearthNode::default()))
            .collect::<BTreeMap<_, _>>();
        Membership::new(vec![voters.iter().copied().collect::<BTreeSet<_>>()], nodes)
    };
    assert!(waits_as_learner(4, &membership(&[1, 2, 3], &[4]), false));
    assert!(waits_as_learner(4, &membership(&[1, 2, 3], &[4]), true));
    assert!(
        waits_as_learner(4, &membership(&[], &[]), true),
        "a joining node before a member adds it"
    );
    assert!(
        waits_as_learner(4, &membership(&[1, 2, 3], &[]), true),
        "a joining node catching up through memberships without it"
    );
    assert!(
        !waits_as_learner(2, &membership(&[], &[]), false),
        "a pristine voter of a cold cluster"
    );
    assert!(!waits_as_learner(4, &membership(&[1, 2, 3, 4], &[]), true));
    assert!(!waits_as_learner(1, &membership(&[1, 2, 3], &[]), false));
}

#[test]
fn a_purged_log_without_persisted_applied_state_is_refused_with_instructions() {
    assert!(refuse_restart_without_applied_state(None).is_ok());
    let err =
        refuse_restart_without_applied_state(Some(LogId::new(CommittedLeaderId::new(1, 1), 5_000)))
            .expect_err("refused");
    let msg = err.to_string();
    assert!(msg.contains("5000"), "{msg}");
    assert!(
        !msg.contains("start it empty") && !msg.contains("Re-seed"),
        "the refusal must not tell the operator to start the node empty: {msg}"
    );
    assert!(
        msg.contains("raft.db") && msg.contains("vote") && msg.contains("G9"),
        "the refusal must say why the node must not start empty: {msg}"
    );
    assert!(
        msg.contains("no node") && msg.contains("backup") && msg.contains("upgrading guide"),
        "the refusal must give the procedure for when no node can start: {msg}"
    );
    assert!(
        msg.contains("hearth backup restore") && msg.contains("before"),
        "the refusal must name the offline restore, before the first start: {msg}"
    );
    assert!(
        !msg.contains("start a fresh cluster with empty data directories and restore"),
        "restoring into a started cluster loses every realm's id and keys: {msg}"
    );
    assert!(msg.contains("older build"), "{msg}");
}
#[test]
fn serves_reads_follows_the_read_gate_only_on_a_cluster_node() {
    let dir = tempdir().unwrap();
    let local = open_engine(dir.path());
    let ok = |s: &dyn StorageEngine| s.serves_reads().map_err(|e| e.to_string());
    assert_eq!(ok(local.as_ref()), Ok(()));
    let single =
        ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&local))));
    assert_eq!(ok(&single), Ok(()));

    let gate = Arc::new(ReadGate::new(60_000));
    let clustered = ClusterStorageAdapter::new(Arc::new(ClusterEngine::with_read_gate(
        local,
        Arc::clone(&gate),
    )));
    let refused = clustered.serves_reads().unwrap_err();
    assert!(
        matches!(
            refused,
            crate::storage::StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NotInContact,
                ..
            }
        ),
        "{refused:?}"
    );
    gate.record_contact_at(gate.now_ms());
    assert_eq!(ok(&clustered), Ok(()));
}

#[test]
fn a_closed_read_gate_makes_the_node_not_ready() {
    let dir = tempdir().unwrap();
    let gate = Arc::new(ReadGate::new(60_000));
    let engine = ClusterEngine::with_read_gate(open_engine(dir.path()), Arc::clone(&gate));
    assert_eq!(engine.not_ready_reason(), Some("not_in_contact"));
    gate.record_contact_at(gate.now_ms());
    assert_eq!(engine.not_ready_reason(), None);
    gate.set_lag_hold(true);
    assert_eq!(engine.not_ready_reason(), Some("replication_lag"));
    gate.begin_install();
    assert_eq!(engine.not_ready_reason(), Some("installing_snapshot"));
}

#[test]
fn a_closed_read_gate_refuses_reads_as_not_in_contact() {
    let dir = tempdir().unwrap();
    let gate = Arc::new(ReadGate::new(60_000));
    let engine = Arc::new(ClusterEngine::with_read_gate(
        open_engine(dir.path()),
        Arc::clone(&gate),
    ));
    let adapter = ClusterStorageAdapter::new(Arc::clone(&engine));
    let realm = make_realm();

    let refused = adapter.get(&realm, b"k").unwrap_err();
    assert!(
        matches!(
            refused,
            crate::storage::StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NotInContact,
                ..
            }
        ),
        "{refused:?}"
    );

    gate.record_contact_at(gate.now_ms());
    assert_eq!(adapter.get(&realm, b"k").unwrap(), None);

    gate.close();
    assert!(adapter.get(&realm, b"k").is_err_and(|e| matches!(
        e,
        crate::storage::StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NotInContact,
            ..
        }
    )));

    gate.begin_install();
    assert!(adapter.get(&realm, b"k").is_err_and(|e| matches!(
        e,
        crate::storage::StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::InstallingSnapshot,
            ..
        }
    )));
}
