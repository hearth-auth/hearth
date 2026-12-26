use crate::core::LockUnpoisoned;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rand_core::{OsRng, RngCore};

use crate::cluster::types::{FollowerStamp, ForwardDeadline};

const INSTALL_HOLD: u64 = 1 << 63;
const LAG_HOLD: u64 = 1 << 62;
const HOLDS: u64 = INSTALL_HOLD | LAG_HOLD;
const START_UP: u64 = 1 << 61;
const DEADLINE: u64 = START_UP - 1;
const NO_ACK: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    ReplicationLag,
    NotInContact,
    InstallingSnapshot,
}

#[derive(Debug)]
pub(crate) struct ReadGate {
    word: AtomicU64,
    threshold_ms: u64,
    origin: Instant,
    epoch: u64,
    quorum_ack_ms: AtomicU64,
    applied: Mutex<Applied>,
}

#[derive(Debug, Default)]
struct Applied {
    index: Option<u64>,
    oldest: Option<(u64, u64)>,
    latest: Option<(u64, u64)>,
}

impl Applied {
    fn drop_waiting(&mut self) {
        self.oldest = None;
        self.latest = None;
    }
}

impl ReadGate {
    pub(crate) fn new(threshold_ms: u64) -> Self {
        Self {
            word: AtomicU64::new(0),
            threshold_ms,
            origin: Instant::now(),
            epoch: OsRng.next_u64(),
            quorum_ack_ms: AtomicU64::new(NO_ACK),
            applied: Mutex::new(Applied::default()),
        }
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.ms_at(Instant::now())
    }

    pub(crate) fn ms_at(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.origin).as_millis())
            .unwrap_or(DEADLINE)
            .min(DEADLINE)
    }

    pub(crate) fn stamp(&self) -> FollowerStamp {
        self.stamp_at(self.now_ms())
    }

    pub(crate) fn stamp_at(&self, ms: u64) -> FollowerStamp {
        FollowerStamp {
            process_epoch: self.epoch,
            monotonic_ms: ms,
        }
    }

    pub(crate) fn echoed_ms_at(&self, echo: Option<FollowerStamp>, now_ms: u64) -> Option<u64> {
        echo.filter(|e| e.process_epoch == self.epoch && e.monotonic_ms <= now_ms)
            .map(|e| e.monotonic_ms)
    }

    pub(crate) fn in_time(&self, deadline: Option<ForwardDeadline>) -> bool {
        self.in_time_at(deadline, self.now_ms())
    }

    pub(crate) fn in_time_at(&self, deadline: Option<ForwardDeadline>, now_ms: u64) -> bool {
        deadline.is_some_and(|d| {
            self.echoed_ms_at(Some(d.leader_stamp), now_ms)
                .is_some_and(|stamped| now_ms - stamped < d.good_for_ms)
        })
    }

    pub(crate) fn record_contact_once_applied(&self, at_ms: u64, leader_commit: Option<u64>) {
        let mut applied = self.applied.lock_unpoisoned();
        match leader_commit {
            Some(commit) if applied.index.is_none_or(|index| index < commit) => {
                if applied.oldest.is_none() {
                    applied.oldest = Some((at_ms, commit));
                } else {
                    applied.latest = Some((at_ms, commit));
                }
            }
            _ => self.record_contact_at(at_ms),
        }
    }

    pub(crate) fn note_applied(&self, index: u64) {
        let mut guard = self.applied.lock_unpoisoned();
        let applied = &mut *guard;
        applied.index = applied.index.max(Some(index));
        for slot in [&mut applied.oldest, &mut applied.latest] {
            if let Some((at_ms, _)) = slot.take_if(|&mut (_, commit)| index >= commit) {
                self.record_contact_at(at_ms);
            }
        }
        if applied.oldest.is_none() {
            applied.oldest = applied.latest.take();
        }
    }

    pub(crate) fn record_quorum_ack_at(&self, at_ms: u64) {
        let at_ms = at_ms.min(DEADLINE);
        let mut current = self.quorum_ack_ms.load(Ordering::Acquire);
        while current == NO_ACK || at_ms > current {
            match self.quorum_ack_ms.compare_exchange_weak(
                current,
                at_ms,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn clear_quorum_ack(&self) {
        self.quorum_ack_ms.store(NO_ACK, Ordering::Release);
    }

    pub(crate) fn quorum_ack_age_ms(&self) -> Option<u64> {
        self.quorum_ack_age_at(self.now_ms())
    }

    pub(crate) fn quorum_ack_age_at(&self, now_ms: u64) -> Option<u64> {
        let at = self.quorum_ack_ms.load(Ordering::Acquire);
        (at != NO_ACK).then(|| now_ms.saturating_sub(at))
    }

    pub(crate) fn allows(&self) -> bool {
        self.allows_at(self.now_ms())
    }

    pub(crate) fn allows_at(&self, now_ms: u64) -> bool {
        let word = self.word.load(Ordering::Acquire);
        word & HOLDS == 0 && (word & START_UP != 0 || now_ms < word & DEADLINE)
    }

    pub(crate) fn refusal_at(&self, now_ms: u64) -> Option<Refusal> {
        let word = self.word.load(Ordering::Acquire);
        if word & INSTALL_HOLD != 0 {
            Some(Refusal::InstallingSnapshot)
        } else if word & LAG_HOLD != 0 {
            Some(Refusal::ReplicationLag)
        } else if word & START_UP == 0 && now_ms >= word & DEADLINE {
            Some(Refusal::NotInContact)
        } else {
            None
        }
    }

    pub(crate) fn record_contact_at(&self, at_ms: u64) {
        let deadline_ms = at_ms.saturating_add(self.threshold_ms).min(DEADLINE);
        let mut word = self.word.load(Ordering::Acquire);
        while word & INSTALL_HOLD == 0 && deadline_ms > word & DEADLINE {
            match self.word.compare_exchange_weak(
                word,
                (word & !DEADLINE) | deadline_ms,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => word = actual,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn close(&self) {
        self.word.fetch_and(!DEADLINE, Ordering::AcqRel);
    }

    pub(crate) fn begin_install(&self) {
        let mut applied = self.applied.lock_unpoisoned();
        applied.drop_waiting();
        self.word.fetch_or(INSTALL_HOLD, Ordering::AcqRel);
        self.word.fetch_and(!DEADLINE, Ordering::AcqRel);
    }

    pub(crate) fn end_install(&self) {
        let mut applied = self.applied.lock_unpoisoned();
        applied.drop_waiting();
        self.word
            .fetch_and(!(INSTALL_HOLD | DEADLINE), Ordering::AcqRel);
    }

    pub(crate) fn set_lag_hold(&self, held: bool) {
        if held {
            self.word.fetch_or(LAG_HOLD, Ordering::AcqRel);
        } else {
            self.word.fetch_and(!LAG_HOLD, Ordering::AcqRel);
        }
    }

    pub(crate) fn begin_start_up(&self) {
        self.word.fetch_or(START_UP, Ordering::AcqRel);
    }

    pub(crate) fn end_start_up(&self) {
        self.word.fetch_and(!START_UP, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaderContact {
    NotLeader,
    SoleVoter,
    AckedAgo { ms: u64 },
    OutOfContact,
}

pub(crate) fn leader_contact(
    id: u64,
    current_leader: Option<u64>,
    millis_since_quorum_ack: Option<u64>,
    voters: usize,
    threshold_ms: u64,
) -> LeaderContact {
    if current_leader != Some(id) {
        return LeaderContact::NotLeader;
    }
    if voters <= 1 {
        return LeaderContact::SoleVoter;
    }
    match millis_since_quorum_ack {
        Some(ms) if ms < threshold_ms => LeaderContact::AckedAgo { ms },
        _ => LeaderContact::OutOfContact,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 500;

    #[test]
    fn an_instant_converts_to_deadline_clock_milliseconds() {
        let gate = ReadGate::new(T);
        let at = gate.origin + std::time::Duration::from_millis(1_250);
        assert_eq!(gate.ms_at(at), 1_250);
        let before_the_gate = gate.origin.checked_sub(std::time::Duration::from_millis(5));
        if let Some(before) = before_the_gate {
            assert_eq!(gate.ms_at(before), 0);
        }
    }

    #[test]
    fn a_forwarded_call_is_in_time_until_its_sender_gives_up() {
        let gate = ReadGate::new(T);
        let sent = |leader_stamp| {
            Some(ForwardDeadline {
                leader_stamp,
                good_for_ms: 12_000,
            })
        };
        let at_1000 = sent(gate.stamp_at(1_000));
        assert!(gate.in_time_at(at_1000, 1_000));
        assert!(gate.in_time_at(at_1000, 2_375), "a busy second is fine");
        assert!(gate.in_time_at(at_1000, 12_999));
        assert!(!gate.in_time_at(at_1000, 13_000));
        assert!(
            !gate.in_time_at(at_1000, 999),
            "a stamp from the future is not this gate's"
        );
        assert!(!gate.in_time_at(None, 1_000));
        let earlier_process = sent(ReadGate::new(T).stamp_at(1_000));
        assert!(!gate.in_time_at(earlier_process, 1_000));
    }

    #[test]
    fn a_new_gate_is_closed() {
        let gate = ReadGate::new(T);
        assert!(!gate.allows_at(0));
        assert_eq!(gate.refusal_at(0), Some(Refusal::NotInContact));
    }

    #[test]
    fn a_contact_opens_the_gate_until_its_deadline() {
        let gate = ReadGate::new(T);
        gate.record_contact_at(1_000);
        assert!(gate.allows_at(1_000));
        assert_eq!(gate.refusal_at(1_000), None);
        assert!(
            gate.allows_at(1_000 + T - 1),
            "open just before the deadline"
        );
        assert!(!gate.allows_at(1_000 + T), "closed at the deadline");
        assert!(!gate.allows_at(1_000 + T + 1), "closed after the deadline");
        assert_eq!(gate.refusal_at(1_000 + T), Some(Refusal::NotInContact));
    }

    #[test]
    fn an_older_contact_never_moves_the_deadline_back() {
        let gate = ReadGate::new(T);
        gate.record_contact_at(2_000);
        gate.record_contact_at(1_000);
        assert!(gate.allows_at(2_000 + T - 1));
    }

    #[test]
    fn closing_refuses_at_once_until_the_next_contact() {
        let gate = ReadGate::new(T);
        gate.record_contact_at(1_000);
        gate.close();
        assert!(
            !gate.allows_at(1_001),
            "closed at once, before the deadline"
        );
        assert_eq!(gate.refusal_at(1_001), Some(Refusal::NotInContact));
        gate.record_contact_at(1_002);
        assert!(gate.allows_at(1_003), "a later contact opens it");
    }

    #[test]
    fn the_live_clock_starts_closed_and_opens_on_a_contact() {
        let gate = ReadGate::new(T);
        assert!(!gate.allows());
        gate.record_contact_at(gate.now_ms());
        assert!(gate.allows());
    }

    #[test]
    fn start_up_skips_the_contact_check_until_it_ends() {
        let gate = ReadGate::new(T);
        gate.begin_start_up();
        assert!(gate.allows_at(1_000), "no contact needed at start-up");
        assert_eq!(gate.refusal_at(1_000), None);
        gate.record_contact_at(1_000);
        gate.end_start_up();
        assert!(gate.allows_at(1_000 + T - 1), "the contact was kept");
        assert!(!gate.allows_at(1_000 + T), "contact is needed again");
    }

    #[test]
    fn the_lag_hold_closes_the_gate_and_keeps_the_contact() {
        let gate = ReadGate::new(T);
        gate.record_contact_at(1_000);
        gate.set_lag_hold(true);
        assert!(
            !gate.allows_at(1_001),
            "closed at once, before the deadline"
        );
        assert_eq!(gate.refusal_at(1_001), Some(Refusal::ReplicationLag));
        gate.record_contact_at(1_100);
        assert!(!gate.allows_at(1_101), "a contact does not lift the hold");
        gate.set_lag_hold(false);
        assert!(gate.allows_at(1_101), "the node is still in contact");
        assert!(!gate.allows_at(1_100 + T));
    }

    #[test]
    fn start_up_does_not_skip_the_lag_hold() {
        let gate = ReadGate::new(T);
        gate.begin_start_up();
        gate.set_lag_hold(true);
        assert_eq!(gate.refusal_at(0), Some(Refusal::ReplicationLag));
        gate.set_lag_hold(false);
        assert!(gate.allows_at(0), "still starting up");
    }

    #[test]
    fn closing_keeps_the_lag_hold() {
        let gate = ReadGate::new(T);
        gate.set_lag_hold(true);
        gate.close();
        gate.record_contact_at(1_000);
        assert_eq!(gate.refusal_at(1_001), Some(Refusal::ReplicationLag));
    }

    #[test]
    fn a_leader_acked_within_the_threshold_is_in_contact() {
        assert_eq!(
            leader_contact(1, Some(1), Some(T - 1), 3, T),
            LeaderContact::AckedAgo { ms: T - 1 }
        );
    }

    #[test]
    fn a_leader_not_acked_within_the_threshold_is_out_of_contact() {
        assert_eq!(
            leader_contact(1, Some(1), Some(T), 3, T),
            LeaderContact::OutOfContact
        );
        assert_eq!(
            leader_contact(1, Some(1), Some(10 * T), 3, T),
            LeaderContact::OutOfContact
        );
        assert_eq!(
            leader_contact(1, Some(1), None, 3, T),
            LeaderContact::OutOfContact,
            "a leader no quorum ever acknowledged"
        );
    }

    #[test]
    fn a_sole_voter_is_never_out_of_contact() {
        assert_eq!(
            leader_contact(1, Some(1), None, 1, T),
            LeaderContact::SoleVoter
        );
        assert_eq!(
            leader_contact(1, Some(1), Some(10 * T), 1, T),
            LeaderContact::SoleVoter
        );
    }

    #[test]
    fn a_follower_gets_no_contact_from_its_own_metrics() {
        assert_eq!(
            leader_contact(2, Some(1), Some(0), 3, T),
            LeaderContact::NotLeader
        );
        assert_eq!(
            leader_contact(2, None, None, 3, T),
            LeaderContact::NotLeader
        );
    }

    #[test]
    fn a_contact_waits_until_its_leader_commit_is_applied() {
        let gate = ReadGate::new(T);
        gate.note_applied(10);
        gate.record_contact_once_applied(1_000, Some(12));
        assert!(!gate.allows_at(1_000), "index 12 is not applied yet");
        gate.note_applied(11);
        assert!(!gate.allows_at(1_000));
        gate.note_applied(12);
        assert!(
            gate.allows_at(1_000),
            "the contact counts once 12 is applied"
        );
        assert!(
            !gate.allows_at(1_000 + T),
            "dated from its contact time, not from the apply"
        );
    }

    #[test]
    fn a_contact_whose_commit_is_applied_counts_at_once() {
        let gate = ReadGate::new(T);
        gate.note_applied(12);
        gate.record_contact_once_applied(1_000, Some(12));
        assert!(gate.allows_at(1_000));
        let fresh = ReadGate::new(T);
        fresh.record_contact_once_applied(1_000, None);
        assert!(fresh.allows_at(1_000), "nothing committed yet");
    }

    #[test]
    fn a_later_contact_does_not_replace_the_oldest_waiting_one() {
        let gate = ReadGate::new(T);
        gate.record_contact_once_applied(1_000, Some(12));
        gate.record_contact_once_applied(1_100, Some(13));
        gate.record_contact_once_applied(1_200, Some(14));
        gate.note_applied(12);
        assert!(gate.allows_at(1_000 + T - 1), "the oldest contact counts");
        assert!(
            !gate.allows_at(1_000 + T),
            "dated from its own contact time"
        );
        gate.note_applied(13);
        assert!(
            !gate.allows_at(1_000 + T),
            "the contact needing 13 was replaced by the latest"
        );
        gate.note_applied(14);
        assert!(
            gate.allows_at(1_200 + T - 1),
            "dated from the latest contact time"
        );
    }

    #[test]
    fn one_apply_completes_both_waiting_contacts() {
        let gate = ReadGate::new(T);
        gate.record_contact_once_applied(1_000, Some(12));
        gate.record_contact_once_applied(1_200, Some(14));
        gate.note_applied(14);
        assert!(gate.allows_at(1_200 + T - 1), "the later deadline wins");
        gate.record_contact_once_applied(2_000, Some(16));
        gate.note_applied(16);
        assert!(gate.allows_at(2_000 + T - 1), "no contact was left waiting");
    }

    #[test]
    fn contacts_that_always_arrive_before_the_previous_commit_is_applied_still_count() {
        let gate = ReadGate::new(T);
        gate.note_applied(10);
        for round in 0..100_u64 {
            let at_ms = 1_000 + round * 50;
            gate.record_contact_once_applied(at_ms, Some(12 + round));
            gate.note_applied(11 + round);
            if round == 0 {
                assert!(!gate.allows_at(at_ms + 1), "index 12 is not applied yet");
                continue;
            }
            assert!(
                gate.allows_at(at_ms + 1),
                "round {round}: applies keep up within one request, so the \
                 follower is in contact"
            );
        }
    }

    #[test]
    fn a_new_gate_has_no_quorum_ack() {
        assert_eq!(ReadGate::new(T).quorum_ack_age_ms(), None);
    }

    #[test]
    fn the_quorum_ack_age_counts_from_the_latest_ack() {
        let gate = ReadGate::new(T);
        gate.record_quorum_ack_at(700);
        gate.record_quorum_ack_at(100);
        assert_eq!(
            gate.quorum_ack_age_at(1_000),
            Some(300),
            "the older ack is ignored"
        );
        gate.clear_quorum_ack();
        assert_eq!(gate.quorum_ack_age_at(1_000), None);
    }

    #[test]
    fn closing_keeps_the_start_up_bit() {
        let gate = ReadGate::new(T);
        gate.begin_start_up();
        gate.close();
        assert!(gate.allows_at(1_000), "still starting up");
        gate.end_start_up();
        assert!(!gate.allows_at(1_000));
    }

    #[test]
    fn an_install_closes_the_gate_and_refuses_with_its_own_reason() {
        let gate = ReadGate::new(T);
        gate.record_contact_at(1_000);
        gate.begin_install();
        assert!(!gate.allows_at(1_000));
        assert_eq!(gate.refusal_at(1_000), Some(Refusal::InstallingSnapshot));
        gate.begin_start_up();
        assert!(
            !gate.allows_at(1_000),
            "start-up skips contact, not the install"
        );
    }

    #[test]
    fn only_a_contact_after_the_install_reopens_the_gate() {
        let gate = ReadGate::new(T);
        gate.begin_install();
        gate.record_contact_at(1_000);
        gate.record_contact_once_applied(1_000, None);
        assert!(!gate.allows_at(1_000));
        gate.end_install();
        assert!(
            !gate.allows_at(1_000),
            "a contact during the install does not count"
        );
        assert_eq!(gate.refusal_at(1_000), Some(Refusal::NotInContact));
        gate.record_contact_at(1_100);
        assert!(gate.allows_at(1_100));
    }

    #[test]
    fn an_install_drops_the_contact_waiting_for_its_apply() {
        let gate = ReadGate::new(T);
        gate.note_applied(3);
        gate.record_contact_once_applied(1_000, Some(9));
        gate.begin_install();
        gate.note_applied(9);
        gate.end_install();
        assert!(!gate.allows_at(1_000));
        gate.note_applied(10);
        assert!(!gate.allows_at(1_000), "the waiting contact is gone");

        gate.record_contact_once_applied(1_000, Some(12));
        gate.begin_install();
        gate.end_install();
        gate.note_applied(12);
        assert!(!gate.allows_at(1_000), "applied after the install");
    }

    #[test]
    fn an_install_drops_both_waiting_contacts() {
        let gate = ReadGate::new(T);
        gate.note_applied(3);
        gate.record_contact_once_applied(1_000, Some(9));
        gate.record_contact_once_applied(1_050, Some(12));
        gate.begin_install();
        gate.record_contact_once_applied(1_080, Some(14));
        gate.note_applied(14);
        gate.end_install();
        assert!(!gate.allows_at(1_100));
        gate.note_applied(20);
        assert!(
            !gate.allows_at(1_100),
            "no contact from before or during the install is left waiting"
        );
    }

    #[test]
    fn an_echo_of_this_gate_counts_from_its_own_time() {
        let gate = ReadGate::new(1_000);
        let stamp = gate.stamp_at(1_200);
        assert_eq!(gate.echoed_ms_at(Some(stamp), 1_500), Some(1_200));
        assert_eq!(gate.echoed_ms_at(Some(stamp), 1_200), Some(1_200));
        assert_eq!(gate.echoed_ms_at(None, 1_500), None, "no echo, no contact");
    }

    #[test]
    fn an_echo_from_the_future_is_no_contact() {
        let gate = ReadGate::new(1_000);
        assert_eq!(gate.echoed_ms_at(Some(gate.stamp_at(1_501)), 1_500), None);
    }

    #[test]
    fn an_echo_from_an_earlier_process_is_no_contact() {
        let before = ReadGate::new(1_000);
        let after = ReadGate::new(1_000);
        assert_ne!(
            before.stamp_at(0).process_epoch,
            after.stamp_at(0).process_epoch
        );
        assert_eq!(after.echoed_ms_at(Some(before.stamp_at(100)), 200), None);
    }

    #[test]
    fn the_live_stamp_reads_the_gate_clock() {
        let gate = ReadGate::new(1_000);
        let stamp = gate.stamp();
        assert!(gate.echoed_ms_at(Some(stamp), gate.now_ms()).is_some());
    }
}
