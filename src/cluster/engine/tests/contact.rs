use super::*;

#[test]
fn an_apply_lag_above_the_threshold_closes_the_gate() {
    let gate = ReadGate::new(500);
    gate.record_contact_at(1_000);

    let tick = |lag_ms| MonitorTick {
        lag_ms,
        contact: LeaderContact::NotLeader,
        quorum_ack_ago_ms: None,
        reported_after_ms: None,
        now_ms: 1_001,
    };

    let lagging = compute_lag_ms(&make_metrics(Some(101), Some(0)));
    assert!(apply_monitor_tick(&gate, &tick(lagging), 500), "lagging");
    assert!(!gate.allows_at(1_001));

    let caught_up = compute_lag_ms(&make_metrics(Some(100), Some(0)));
    assert!(
        !apply_monitor_tick(&gate, &tick(caught_up), 500),
        "not lagging"
    );
    assert!(gate.allows_at(1_001), "the contact was kept");
}

#[test]
fn a_leader_acked_within_the_threshold_extends_the_deadline() {
    let gate = ReadGate::new(500);
    let tick = MonitorTick {
        lag_ms: 0,
        contact: LeaderContact::AckedAgo { ms: 100 },
        quorum_ack_ago_ms: Some(100),
        reported_after_ms: Some(1_000),
        now_ms: 1_050,
    };
    assert!(!apply_monitor_tick(&gate, &tick, 500));
    assert!(gate.allows_at(1_399));
    assert!(!gate.allows_at(1_400));
}

#[test]
fn an_undated_leader_report_moves_no_deadline() {
    let gate = ReadGate::new(500);
    let tick = MonitorTick {
        lag_ms: 0,
        contact: LeaderContact::AckedAgo { ms: 0 },
        quorum_ack_ago_ms: Some(0),
        reported_after_ms: None,
        now_ms: 1_000,
    };
    apply_monitor_tick(&gate, &tick, 500);
    assert!(!gate.allows_at(1_000));
}

#[test]
fn a_leader_out_of_contact_lets_its_deadline_run_out_and_a_sole_voter_never_does() {
    let gate = ReadGate::new(500);
    gate.record_contact_at(1_000);
    let out = MonitorTick {
        lag_ms: 0,
        contact: LeaderContact::OutOfContact,
        quorum_ack_ago_ms: None,
        reported_after_ms: Some(1_400),
        now_ms: 1_450,
    };
    apply_monitor_tick(&gate, &out, 500);
    assert!(!gate.allows_at(1_500));

    let sole = MonitorTick {
        lag_ms: 0,
        contact: LeaderContact::SoleVoter,
        quorum_ack_ago_ms: None,
        reported_after_ms: None,
        now_ms: 2_000,
    };
    apply_monitor_tick(&gate, &sole, 500);
    assert!(gate.allows_at(2_000));
}

#[test]
fn an_accepted_append_entries_is_contact_and_a_refused_one_is_not() {
    use openraft::raft::AppendEntriesResponse as R;

    let gate = ReadGate::new(500);
    gate.note_applied(7);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    let age = Some(100);
    note_append_entries(&gate, Some(1_000), age, reach, &R::Conflict);
    note_append_entries(
        &gate,
        Some(1_000),
        age,
        reach,
        &R::HigherVote(Vote::new(9, 9)),
    );
    assert!(!gate.allows_at(1_000), "refused requests are no contact");

    note_append_entries(&gate, Some(1_000), age, reach, &R::Success);
    assert!(gate.allows_at(1_499));
    assert!(!gate.allows_at(1_500), "dated from its echoed stamp");

    note_append_entries(
        &gate,
        Some(2_000),
        age,
        reach,
        &R::PartialSuccess(Some(log_id(7))),
    );
    assert!(gate.allows_at(2_499));
}

fn append_request(
    prev: Option<u64>,
    entries: &[u64],
    commit: Option<u64>,
) -> AppendEntriesRequest<HearthRaftConfig> {
    AppendEntriesRequest {
        vote: Vote::new_committed(1, 1),
        prev_log_id: prev.map(log_id),
        entries: entries
            .iter()
            .map(|&i| openraft::Entry {
                log_id: log_id(i),
                payload: EntryPayload::Blank,
            })
            .collect(),
        leader_commit: commit.map(log_id),
    }
}

#[test]
fn an_accepted_append_entries_counts_only_when_it_reaches_the_leader_commit() {
    use openraft::raft::AppendEntriesResponse as R;
    let ok = |prev, entries: &[u64], commit, resp: &R<u64>| {
        accepted_through_commit(LogReach::of(&append_request(prev, entries, commit)), resp)
    };
    assert!(
        ok(Some(10), &[], Some(10), &R::Success),
        "a heartbeat at the commit"
    );
    assert!(ok(Some(10), &[11, 12], Some(11), &R::Success));
    assert!(ok(None, &[], None, &R::Success), "nothing committed yet");
    assert!(
        !ok(Some(10), &[], Some(11), &R::Success),
        "a heartbeat behind the commit"
    );
    assert!(
        !ok(Some(10), &[11, 12], Some(20), &R::Success),
        "a batch short of the commit"
    );
    assert!(!ok(None, &[], Some(1), &R::Success));
    assert!(
        ok(
            Some(10),
            &[11, 12],
            Some(11),
            &R::PartialSuccess(Some(log_id(11)))
        ),
        "accepted through the commit"
    );
    assert!(
        !ok(
            Some(10),
            &[11, 12],
            Some(12),
            &R::PartialSuccess(Some(log_id(11)))
        ),
        "accepted short of the commit"
    );
    assert!(!ok(Some(10), &[], Some(10), &R::Conflict));
    assert!(!ok(
        Some(10),
        &[],
        Some(10),
        &R::HigherVote(Vote::new(9, 9))
    ));
}

#[test]
fn an_append_entries_counts_once_its_commit_index_is_applied() {
    use openraft::raft::AppendEntriesResponse as R;
    let gate = ReadGate::new(500);
    gate.note_applied(5);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    note_append_entries(&gate, Some(1_000), Some(100), reach, &R::Success);
    assert!(!gate.allows_at(1_000), "index 7 is not applied yet");
    gate.note_applied(7);
    assert!(gate.allows_at(1_000));
    assert!(!gate.allows_at(1_500), "dated from the echoed stamp");
}

#[test]
fn an_append_entries_delivered_long_after_it_was_sent_is_no_contact() {
    use openraft::raft::AppendEntriesResponse as R;
    let gate = ReadGate::new(1_000);
    gate.note_applied(7);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    let contact_ms = gate.echoed_ms_at(Some(gate.stamp_at(0)), 6_400);
    note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
    assert!(
        !gate.allows_at(6_450),
        "a request 6.4 s on the wire carries a commit index 6.4 s old"
    );
}

#[test]
fn an_append_entries_without_a_valid_echo_is_no_contact() {
    use openraft::raft::AppendEntriesResponse as R;
    let gate = ReadGate::new(1_000);
    gate.note_applied(7);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    note_append_entries(&gate, None, Some(100), reach, &R::Success);
    assert!(!gate.allows_at(1_000));
    let earlier_process = ReadGate::new(1_000).stamp_at(900);
    let contact_ms = gate.echoed_ms_at(Some(earlier_process), 1_000);
    note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
    assert!(!gate.allows_at(1_000));
}

fn first_refusal_of_an_idle_follower(lost: &[u64]) -> Option<u64> {
    use openraft::raft::AppendEntriesResponse as R;
    let gate = ReadGate::new(ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS);
    gate.note_applied(7);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    let tick = ClusterConfig::RAFT_TICK_INTERVAL_MS;
    let slack = 100;
    let first = 10_000;
    let mut echoed = first - tick;
    for beat in 0..40 {
        let arrival = first + beat * tick;
        let contact_ms = gate.echoed_ms_at(Some(gate.stamp_at(echoed)), arrival);
        note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
        if !lost.contains(&beat) {
            echoed = arrival;
        }
        let next_contact = arrival + tick + slack;
        if let Some(now) = (arrival..next_contact).find(|&now| !gate.allows_at(now)) {
            return Some(now);
        }
    }
    None
}

#[test]
fn idle_heartbeats_keep_a_follower_in_contact_at_the_default_threshold() {
    assert_eq!(first_refusal_of_an_idle_follower(&[]), None);
}

#[test]
fn an_idle_follower_stays_in_contact_through_one_lost_heartbeat_answer() {
    assert_eq!(
        first_refusal_of_an_idle_follower(&[10]),
        None,
        "refused a read after the answer to heartbeat 10 was lost"
    );
}

#[test]
fn an_append_entries_from_a_leader_without_a_recent_quorum_is_no_contact() {
    use openraft::raft::AppendEntriesResponse as R;
    let gate = ReadGate::new(500);
    gate.note_applied(7);
    let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
    note_append_entries(
        &gate,
        Some(1_000),
        Some(MAX_LEADER_ACK_AGE_MS),
        reach,
        &R::Success,
    );
    assert!(!gate.allows_at(1_000), "an acknowledgement too old");
    note_append_entries(&gate, Some(1_000), None, reach, &R::Success);
    assert!(!gate.allows_at(1_000), "no acknowledgement on record");
    note_append_entries(
        &gate,
        Some(1_000),
        Some(MAX_LEADER_ACK_AGE_MS - 1),
        reach,
        &R::Success,
    );
    assert!(gate.allows_at(1_000), "an acknowledgement within the lease");
    assert_eq!(MAX_LEADER_ACK_AGE_MS, 2_000);
}

#[test]
fn a_leader_records_its_quorum_ack_and_a_follower_forgets_it() {
    let gate = ReadGate::new(500);
    let tick = |contact, quorum_ack_ago_ms, reported_after| MonitorTick {
        lag_ms: 0,
        contact,
        quorum_ack_ago_ms,
        reported_after_ms: Some(reported_after),
        now_ms: reported_after + 50,
    };
    apply_monitor_tick(
        &gate,
        &tick(LeaderContact::AckedAgo { ms: 100 }, Some(100), 9_950),
        500,
    );
    assert_eq!(gate.quorum_ack_age_at(10_000), Some(150));
    apply_monitor_tick(
        &gate,
        &tick(LeaderContact::OutOfContact, Some(900), 10_950),
        500,
    );
    assert_eq!(gate.quorum_ack_age_at(11_000), Some(950));
    apply_monitor_tick(&gate, &tick(LeaderContact::NotLeader, None, 11_950), 500);
    assert_eq!(gate.quorum_ack_age_at(12_000), None);
}

#[test]
fn start_up_reads_skip_the_contact_check_until_the_guard_drops() {
    let dir = tempdir().unwrap();
    let gate = Arc::new(ReadGate::new(60_000));
    let engine = Arc::new(ClusterEngine::with_read_gate(
        open_engine(dir.path()),
        Arc::clone(&gate),
    ));
    let adapter = ClusterStorageAdapter::new(Arc::clone(&engine));
    let realm = make_realm();

    let guard = engine.start_up_reads();
    assert_eq!(adapter.get(&realm, b"k").unwrap(), None);
    drop(guard);
    assert!(adapter.get(&realm, b"k").is_err());
}
