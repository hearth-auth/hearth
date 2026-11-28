//! The read gate: whether this cluster node may serve a read now
//! (`cluster-consistency` R2, V2).
//!
//! A node serves a read only while it is **in contact**: a follower accepted
//! an `AppendEntries` from the current leader that echoes a stamp of the
//! follower's own clock taken within `cluster.read_lag_threshold_ms`, or a
//! leader had a quorum acknowledgement within the threshold. The lag hold
//! closes the gate whatever the contact: applied entries lag received ones
//! beyond the threshold.
//!
//! While `serve` starts, the start-up bit skips the contact check (not the
//! holds): start-up reads build caches and serve no client, so a node that
//! cannot reach a quorum still starts, and then answers `503`. See
//! [`ReadGate::begin_start_up`].
//!
//! A snapshot install closes the gate before it deletes any key and holds it
//! closed until a contact after the install ([`ReadGate::begin_install`]).
//!
//! The whole state is one [`AtomicU64`], so the read side is one `Acquire`
//! load and two compares: no allocation, no lock, no yield. Every writer runs
//! off the hot path (the peer server, the lag monitor, the state machine).
//!
//! Word layout:
//!
//! | Bits | Meaning |
//! |---|---|
//! | 63 | Install hold: a snapshot install is running, or failed. |
//! | 62 | Lag hold: applied entries lag received ones beyond the threshold. |
//! | 61 | Start-up: the contact check is skipped. |
//! | 0–60 | Deadline, in milliseconds since the gate was made. |
//!
//! The deadline uses a monotonic clock, so a wall-clock step cannot extend it
//! (C1).
//!
//! On a leader the gate also records when a quorum last acknowledged it.
//! Each `AppendEntries` it sends carries the age of that acknowledgement, and
//! a follower counts the request as contact only while the age is below the
//! leader lease less 1 s: a deposed leader cut off with a follower would
//! otherwise keep it serving the deposed leader's frozen state.
//!
//! A follower's contact waits until it has applied the leader's commit index
//! of the request ([`ReadGate::record_contact_once_applied`]), then counts
//! from the follower's own time that the request echoes, not from its
//! arrival. The applied index and the waiting contacts (at most two) sit
//! under a mutex that only the writers take, never a read.
//!
//! The echo: each answer to an `AppendEntries` carries a
//! [`FollowerStamp`] of this gate's clock ([`ReadGate::stamp`]), and the
//! leader echoes the latest one it received in its next request. It built
//! that request, and read the commit index the request carries, after it
//! received the stamp, so every write it had acknowledged before the
//! stamp's time is in that commit index. A request held on the wire (in a
//! TCP buffer through a partition, #957) echoes an old stamp, so its contact
//! has expired when it arrives. No clock is compared across nodes: the
//! stamp is this node's own clock, tagged with a random per-process epoch so
//! that an echo from an earlier process of this node never counts
//! ([`ReadGate::echoed_ms_at`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use rand_core::{OsRng, RngCore};

use crate::cluster::types::FollowerStamp;

/// Bit set while a snapshot install runs (and after one fails).
const INSTALL_HOLD: u64 = 1 << 63;
/// Bit set while the apply-lag check fails.
const LAG_HOLD: u64 = 1 << 62;
/// The bits that close the gate whatever the contact.
const HOLDS: u64 = INSTALL_HOLD | LAG_HOLD;
/// Bit set while `serve` starts: the contact check is skipped.
const START_UP: u64 = 1 << 61;
/// The deadline bits.
const DEADLINE: u64 = START_UP - 1;
/// `quorum_ack_ms` value: no quorum acknowledgement on record.
const NO_ACK: u64 = u64::MAX;

/// Why the gate refuses a read now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Applied entries lag received ones beyond the threshold.
    ReplicationLag,
    /// No contact with the leader (or, on a leader, with a quorum) within
    /// the threshold.
    NotInContact,
    /// This node is installing a snapshot.
    InstallingSnapshot,
}

/// Whether this node may serve a read now. See the module docs.
#[derive(Debug)]
pub(crate) struct ReadGate {
    word: AtomicU64,
    /// How long one contact keeps the gate open.
    threshold_ms: u64,
    /// The zero of the deadline clock.
    origin: Instant,
    /// Random per gate, so per process: tags this gate's
    /// [`FollowerStamp`]s (see [`Self::echoed_ms_at`]).
    epoch: u64,
    /// When a quorum last acknowledged this node as leader, in deadline-clock
    /// milliseconds, or [`NO_ACK`]. Off the hot path.
    quorum_ack_ms: AtomicU64,
    /// The state machine's applied index and the contact waiting for it.
    /// Off the hot path: only the peer server and the state machine take it.
    applied: Mutex<Applied>,
}

/// See [`ReadGate::record_contact_once_applied`].
#[derive(Debug, Default)]
struct Applied {
    /// The last index the state machine applied, if any.
    index: Option<u64>,
    /// The oldest contact waiting for its leader's commit index:
    /// `(at_ms, commit)`. Kept until it completes, so that later contacts,
    /// each needing a later commit, cannot starve it.
    oldest: Option<(u64, u64)>,
    /// The latest contact waiting behind [`Self::oldest`]; a later one
    /// replaces it.
    latest: Option<(u64, u64)>,
}

impl Applied {
    /// Drops both waiting contacts (an install replaces the state they
    /// described).
    fn drop_waiting(&mut self) {
        self.oldest = None;
        self.latest = None;
    }
}

impl ReadGate {
    /// A closed gate: no contact yet, no hold.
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

    /// Milliseconds since the gate was made, on the monotonic clock.
    pub(crate) fn now_ms(&self) -> u64 {
        self.ms_at(Instant::now())
    }

    /// `at` in the gate's milliseconds: 0 for an instant before the gate
    /// was made.
    pub(crate) fn ms_at(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.origin).as_millis())
            .unwrap_or(DEADLINE)
            .min(DEADLINE)
    }

    /// This gate's clock now, as a follower sends it with each answer to an
    /// `AppendEntries`.
    pub(crate) fn stamp(&self) -> FollowerStamp {
        self.stamp_at(self.now_ms())
    }

    /// [`Self::stamp`] at `ms`.
    pub(crate) fn stamp_at(&self, ms: u64) -> FollowerStamp {
        FollowerStamp {
            process_epoch: self.epoch,
            monotonic_ms: ms,
        }
    }

    /// The time a request echoing `echo` that arrives at `now_ms` counts
    /// contact from: the echoed time. `None` (no contact) when the request
    /// echoes nothing, a stamp of another process (this node restarted
    /// since: its clock has another zero), or a time after `now_ms`, which
    /// no stamp of this gate can be.
    pub(crate) fn echoed_ms_at(&self, echo: Option<FollowerStamp>, now_ms: u64) -> Option<u64> {
        echo.filter(|e| e.process_epoch == self.epoch && e.monotonic_ms <= now_ms)
            .map(|e| e.monotonic_ms)
    }

    /// Records a follower's contact at `at_ms` from a request whose leader
    /// had committed through `leader_commit`, once this node has applied
    /// that index.
    ///
    /// A follower that holds the committed entries but has not applied them
    /// serves state older than the contact claims, and the lag hold does
    /// not cover a gap under the threshold. Until the apply, the contact
    /// waits. It then counts from `at_ms` (the request's echoed stamp), not
    /// from the apply.
    ///
    /// Two contacts wait at most: the oldest, kept until its commit is
    /// applied, and the latest, which a later one replaces. Under sustained
    /// writes each request can arrive before the previous commit is applied;
    /// a single slot replaced by every request would then never complete.
    pub(crate) fn record_contact_once_applied(&self, at_ms: u64, leader_commit: Option<u64>) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// Records that the state machine applied through `index`, which may
    /// complete the waiting contacts.
    pub(crate) fn note_applied(&self, index: u64) {
        let mut guard = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// Records that a quorum acknowledged this node as leader at `at_ms`.
    /// Never moves the record back.
    pub(crate) fn record_quorum_ack_at(&self, at_ms: u64) {
        let at_ms = at_ms.min(DEADLINE);
        // Rust 1.99 renamed `fetch_update` to `try_update`; the MSRV (1.88)
        // has only the old name.
        #[allow(deprecated)]
        let _ = self
            .quorum_ack_ms
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current == NO_ACK || at_ms > current).then_some(at_ms)
            });
    }

    /// Forgets the quorum acknowledgement: this node is not the leader. A
    /// node that leads again starts with none, so its first heartbeats of a
    /// new term carry no age from an old one.
    pub(crate) fn clear_quorum_ack(&self) {
        self.quorum_ack_ms.store(NO_ACK, Ordering::Release);
    }

    /// Milliseconds since a quorum last acknowledged this node as leader, or
    /// `None` with none on record. Sent with every `AppendEntries`.
    pub(crate) fn quorum_ack_age_ms(&self) -> Option<u64> {
        self.quorum_ack_age_at(self.now_ms())
    }

    /// [`Self::quorum_ack_age_ms`] at `now_ms`.
    pub(crate) fn quorum_ack_age_at(&self, now_ms: u64) -> Option<u64> {
        let at = self.quorum_ack_ms.load(Ordering::Acquire);
        (at != NO_ACK).then(|| now_ms.saturating_sub(at))
    }

    /// Whether a read may be served now. The hot-path check.
    pub(crate) fn allows(&self) -> bool {
        self.allows_at(self.now_ms())
    }

    /// Whether a read may be served at `now_ms`.
    pub(crate) fn allows_at(&self, now_ms: u64) -> bool {
        let word = self.word.load(Ordering::Acquire);
        word & HOLDS == 0 && (word & START_UP != 0 || now_ms < word & DEADLINE)
    }

    /// Why a read at `now_ms` is refused, or `None` when it is allowed.
    /// Off the hot path: called only to describe a refusal.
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

    /// Records a contact at `at_ms`: the gate stays open until
    /// `at_ms + threshold`. Never moves the deadline back. Ignored while a
    /// snapshot install runs: only a contact after it counts.
    pub(crate) fn record_contact_at(&self, at_ms: u64) {
        let deadline_ms = at_ms.saturating_add(self.threshold_ms).min(DEADLINE);
        // The closure returns `None` only when the deadline is already
        // later, which leaves the word as it is. Rust 1.99 renamed
        // `fetch_update` to `try_update`; the MSRV (1.88) has only the old
        // name.
        #[allow(deprecated)]
        let _ = self
            .word
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                (word & INSTALL_HOLD == 0 && deadline_ms > word & DEADLINE)
                    .then_some((word & !DEADLINE) | deadline_ms)
            });
    }

    /// Closes the gate at once: forgets the last contact. The next contact
    /// opens it again. Test-only.
    #[cfg(test)]
    pub(crate) fn close(&self) {
        self.word.fetch_and(!DEADLINE, Ordering::AcqRel);
    }

    /// Closes the gate for a snapshot install, before its first delete
    /// (`cluster-consistency` R3). Drops the contacts waiting for their apply:
    /// they described the state the install replaces. Until
    /// [`Self::end_install`], no contact opens the gate; a failed install
    /// never calls it, so the gate stays closed.
    pub(crate) fn begin_install(&self) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        applied.drop_waiting();
        // The hold first: from it on, every read is refused and no contact
        // moves the deadline, which is then cleared.
        self.word.fetch_or(INSTALL_HOLD, Ordering::AcqRel);
        self.word.fetch_and(!DEADLINE, Ordering::AcqRel);
    }

    /// Ends the install hold once the install and the cache rebuild have
    /// finished. The gate stays closed: the next contact opens it. Contacts
    /// that waited for an index during the install are dropped too.
    pub(crate) fn end_install(&self) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        applied.drop_waiting();
        self.word
            .fetch_and(!(INSTALL_HOLD | DEADLINE), Ordering::AcqRel);
    }

    /// Sets or clears the lag hold. The deadline is kept: when the lag
    /// clears, a node still in contact serves reads again at once.
    pub(crate) fn set_lag_hold(&self, held: bool) {
        if held {
            self.word.fetch_or(LAG_HOLD, Ordering::AcqRel);
        } else {
            self.word.fetch_and(!LAG_HOLD, Ordering::AcqRel);
        }
    }

    /// Sets the start-up bit: reads skip the contact check until
    /// [`Self::end_start_up`]. The lag hold still applies.
    pub(crate) fn begin_start_up(&self) {
        self.word.fetch_or(START_UP, Ordering::AcqRel);
    }

    /// Clears the start-up bit: from now on a read needs contact.
    pub(crate) fn end_start_up(&self) {
        self.word.fetch_and(!START_UP, Ordering::AcqRel);
    }
}

/// How a node's own Raft metrics show its contact as a leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaderContact {
    /// This node does not lead. Its contact comes from `AppendEntries`.
    NotLeader,
    /// This node is the only voter: it is its own quorum, always in contact.
    SoleVoter,
    /// A quorum acknowledged this leader `ms` milliseconds before the
    /// metrics were reported, within the threshold.
    AckedAgo { ms: u64 },
    /// No quorum acknowledged this leader within the threshold.
    OutOfContact,
}

/// The [`LeaderContact`] of node `id` from its Raft metrics.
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

    /// Finding 4 on #955: the peer server dates an `AppendEntries` from its
    /// arrival, an instant taken before the gate converts it.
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

    /// Task 1.7: a follower that holds the leader's committed entries but
    /// has not applied them serves state older than the contact claims.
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

    /// Review finding 3 on #947: under sustained writes each `AppendEntries`
    /// arrives before the previous one's `leader_commit` is applied. Every
    /// apply then reaches the commit of a contact that a later one already
    /// replaced, so no contact may ever complete.
    #[test]
    fn contacts_that_always_arrive_before_the_previous_commit_is_applied_still_count() {
        let gate = ReadGate::new(T);
        gate.note_applied(10);
        // Every 50 ms an AppendEntries arrives with a commit index one
        // ahead; the apply of the previous commit lands just after it.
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

    /// Task 3.1: an install closes the gate at once, whatever the contact,
    /// and even while `serve` starts up.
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

    /// Task 3.2: no contact opens the gate while the install runs, and the
    /// end of the install does not open it either: the next contact does.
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

    /// Task 3.2: an install drops the contact waiting for its apply (1.7),
    /// even when the installed snapshot reaches that commit index.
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
    }

    /// Task 3.2 with the two waiting slots: an install drops the oldest and
    /// the latest waiting contact, and any contact that waits during it.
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

    /// #957: a follower dates a contact from its own clock, echoed by the
    /// leader. A stamp of this gate counts at its own time.
    #[test]
    fn an_echo_of_this_gate_counts_from_its_own_time() {
        let gate = ReadGate::new(1_000);
        let stamp = gate.stamp_at(1_200);
        assert_eq!(gate.echoed_ms_at(Some(stamp), 1_500), Some(1_200));
        assert_eq!(gate.echoed_ms_at(Some(stamp), 1_200), Some(1_200));
        assert_eq!(gate.echoed_ms_at(None, 1_500), None, "no echo, no contact");
    }

    /// An echo ahead of this gate's clock is no stamp of it: refused, not
    /// clamped.
    #[test]
    fn an_echo_from_the_future_is_no_contact() {
        let gate = ReadGate::new(1_000);
        assert_eq!(gate.echoed_ms_at(Some(gate.stamp_at(1_501)), 1_500), None);
    }

    /// A restarted follower's clock starts again at zero, so a stamp of the
    /// previous process could look recent. Its epoch differs: no contact.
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

    /// The live stamp reads the gate's own clock.
    #[test]
    fn the_live_stamp_reads_the_gate_clock() {
        let gate = ReadGate::new(1_000);
        let stamp = gate.stamp();
        assert!(gate.echoed_ms_at(Some(stamp), gate.now_ms()).is_some());
    }
}
