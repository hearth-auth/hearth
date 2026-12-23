use tokio::sync::watch;
use tokio::time::{timeout_at, Instant};

use crate::cluster::types::FollowerStamp;

#[derive(Debug, Default)]
pub(crate) struct LeaderStamps {
    newest: watch::Sender<Option<(u64, FollowerStamp)>>,
}

impl LeaderStamps {
    pub(crate) fn note(&self, leader: u64, stamp: FollowerStamp) {
        self.newest.send_if_modified(|held| {
            let newer = held.is_none_or(|(from, held)| {
                from != leader
                    || held.process_epoch != stamp.process_epoch
                    || held.monotonic_ms < stamp.monotonic_ms
            });
            if newer {
                *held = Some((leader, stamp));
            }
            newer
        });
    }

    pub(crate) async fn next(
        &self,
        leader: u64,
        refused: Option<FollowerStamp>,
        deadline: Instant,
    ) -> Option<FollowerStamp> {
        let mut stamps = self.newest.subscribe();
        let mut waited = false;
        loop {
            let newest = *stamps.borrow_and_update();
            match newest {
                Some((from, stamp)) if from == leader && Some(stamp) != refused => {
                    return Some(stamp);
                }
                Some((from, _)) if from != leader && waited => return None,
                _ => {}
            }
            if !matches!(timeout_at(deadline, stamps.changed()).await, Ok(Ok(()))) {
                return None;
            }
            waited = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn stamp(process_epoch: u64, monotonic_ms: u64) -> FollowerStamp {
        FollowerStamp {
            process_epoch,
            monotonic_ms,
        }
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(50)
    }

    #[tokio::test(start_paused = true)]
    async fn the_newest_stamp_of_the_named_leader_is_given() {
        let stamps = LeaderStamps::default();
        assert_eq!(stamps.next(1, None, soon()).await, None, "none yet");
        stamps.note(1, stamp(7, 20));
        stamps.note(1, stamp(7, 10));
        assert_eq!(
            stamps.next(1, None, soon()).await,
            Some(stamp(7, 20)),
            "an older request that arrives later takes nothing back"
        );
        stamps.note(1, stamp(8, 5));
        assert_eq!(
            stamps.next(1, None, soon()).await,
            Some(stamp(8, 5)),
            "a restarted leader's clock begins again"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_stamp_is_not_given_again() {
        let stamps = LeaderStamps::default();
        stamps.note(1, stamp(7, 20));
        let refused = Some(stamp(7, 20));
        assert_eq!(stamps.next(1, refused, soon()).await, None);
        let (next, ()) = tokio::join!(stamps.next(1, refused, soon()), async {
            stamps.note(1, stamp(7, 21));
        });
        assert_eq!(next, Some(stamp(7, 21)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_for_one_leader_ends_when_another_leads() {
        let stamps = LeaderStamps::default();
        stamps.note(1, stamp(7, 20));
        let started = Instant::now();
        let deadline = started + Duration::from_secs(10);
        let (next, ()) = tokio::join!(stamps.next(2, None, deadline), async {
            stamps.note(3, stamp(9, 1));
        });
        assert_eq!((next, started.elapsed()), (None, Duration::ZERO));
    }
}
