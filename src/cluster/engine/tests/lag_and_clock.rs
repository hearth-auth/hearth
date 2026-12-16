use super::*;

#[test]
fn reads_allowed_when_lag_at_or_below_threshold() {
    assert!(reads_allowed_for_lag(0, 500));
    assert!(reads_allowed_for_lag(500, 500));
}

#[test]
fn reads_fenced_when_lag_exceeds_threshold() {
    assert!(
        !reads_allowed_for_lag(501, 500),
        "reads must be fenced once replication lag exceeds the threshold"
    );
    assert!(!reads_allowed_for_lag(10_000, 500));
}

#[test]
fn lag_monitor_decision_fences_reads_for_lagged_metrics() {
    let m = make_metrics(Some(120), Some(20));
    let lag = compute_lag_ms(&m);
    assert_eq!(lag, 500);
    assert!(
        !reads_allowed_for_lag(lag, 200),
        "500 ms lag > 200 ms → fenced"
    );
    assert!(
        reads_allowed_for_lag(lag, 600),
        "500 ms lag ≤ 600 ms → open"
    );
}

#[test]
fn lag_zero_when_caught_up() {
    let m = make_metrics(Some(7), Some(7));
    assert_eq!(compute_lag_ms(&m), 0);
}

#[test]
fn lag_zero_when_no_log() {
    let m = make_metrics(None, None);
    assert_eq!(compute_lag_ms(&m), 0);
}

#[test]
fn lag_proportional_to_pending_entries() {
    let m = make_metrics(Some(20), Some(10));
    assert_eq!(compute_lag_ms(&m), 50);
}

#[test]
fn lag_zero_when_applied_ahead_of_log() {
    let m = make_metrics(Some(5), Some(10));
    assert_eq!(compute_lag_ms(&m), 0);
}

#[test]
fn leader_timestamp_reads_the_storage_clock() {
    let dir = tempdir().expect("tempdir");
    let clock = Arc::new(crate::core::FakeClock::new(
        crate::core::Timestamp::from_micros(1_234_567_000_000),
    ));
    let config = StorageConfig {
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        ..StorageConfig::dev(dir.path().to_path_buf())
    };
    let engine = ClusterEngine::single_node(Arc::new(
        EmbeddedStorageEngine::open(config).expect("open engine"),
    ));
    assert_eq!(engine.leader_timestamp_now(), 1_234_567_000_000);
    clock.advance(5_000_000);
    assert_eq!(engine.leader_timestamp_now(), 1_234_572_000_000);
}

#[test]
fn check_clock_skew_returns_none_on_unparseable_payload() {
    assert_eq!(check_clock_skew(b"not cbor", 0), None);
    assert_eq!(check_clock_skew(b"{}", 0), None);
    assert_eq!(check_clock_skew(b"", 0), None);
}

fn append_with(
    entries: &[(u64, i64)],
    leader_commit: Option<u64>,
) -> AppendEntriesRequest<HearthRaftConfig> {
    let log_id = |index| LogId::new(CommittedLeaderId::new(1, 1), index);
    AppendEntriesRequest {
        vote: Vote::new_committed(1, 1),
        prev_log_id: None,
        entries: entries
            .iter()
            .map(|&(index, leader_timestamp)| openraft::Entry {
                log_id: log_id(index),
                payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                    leader_timestamp,
                    realm: RealmId::new(Uuid::nil()),
                    key: b"ctr".to_vec(),
                }),
            })
            .collect(),
        leader_commit: leader_commit.map(log_id),
    }
}

const NOW: i64 = 1_800_000_000_000_000;
const SEC: i64 = 1_000_000;

#[test]
fn a_catch_up_of_committed_entries_gives_no_clock_sample() {
    let req = append_with(&[(1, NOW - 300 * SEC), (2, NOW - 200 * SEC)], Some(2));
    assert_eq!(min_in_flight_age(&req, NOW), None);
}

#[test]
fn the_freshest_in_flight_entry_gives_the_clock_sample() {
    let req = append_with(
        &[(3, NOW - 300 * SEC), (4, NOW - 5 * SEC), (5, NOW - 10_000)],
        Some(3),
    );
    assert_eq!(min_in_flight_age(&req, NOW), Some(10_000));
}

#[test]
fn entries_without_a_timestamp_give_no_clock_sample() {
    assert_eq!(min_in_flight_age(&append_with(&[(1, 0)], None), NOW), None);
    assert_eq!(min_in_flight_age(&append_with(&[], None), NOW), None);
}

#[test]
fn a_late_entry_does_not_warn_when_a_fresh_one_arrives_in_the_window() {
    let m = ClockOffsetMonitor::default();
    assert_eq!(m.observe(2_234_000, NOW), None);
    assert_eq!(m.observe(12_000, NOW + SEC), None);
    assert_eq!(m.observe(2_234_000, NOW + 31 * SEC), None);
}

#[test]
fn a_follower_clock_ahead_warns_once_per_window() {
    let m = ClockOffsetMonitor::default();
    assert_eq!(m.observe(2_100_000, NOW), None);
    assert_eq!(m.observe(2_000_000, NOW + 10 * SEC), None);
    assert_eq!(
        m.observe(2_050_000, NOW + 30 * SEC),
        Some(ClockOffset::FollowerAhead { ms: 2_000 })
    );
    assert_eq!(m.observe(2_000_000, NOW + 31 * SEC), None, "a new window");
}

#[test]
fn a_leader_clock_ahead_warns() {
    let m = ClockOffsetMonitor::default();
    assert_eq!(m.observe(-1_400_000, NOW), None);
    assert_eq!(
        m.observe(-1_500_000, NOW + 30 * SEC),
        Some(ClockOffset::LeaderAhead { ms: 1_500 })
    );
}

#[test]
fn an_offset_within_one_second_does_not_warn() {
    for age in [-1_000_000, -400_000, 0, 900_000, 1_000_000] {
        let m = ClockOffsetMonitor::default();
        assert_eq!(m.observe(age, NOW), None);
        assert_eq!(m.observe(age, NOW + 30 * SEC), None, "age {age} µs");
    }
}
