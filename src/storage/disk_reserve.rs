use std::cell::Cell;
use std::io;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use crate::core::Clock;

use super::error::StorageError;
use super::fs::Fs;

const CHECK_INTERVAL_MICROS: u64 = 1_000_000;
const LARGEST_SHARE_OF_THE_VOLUME: u64 = 20;
const NEVER_CHECKED: i64 = i64::MIN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub available: u64,
    pub total: u64,
}

impl DiskSpace {
    pub fn of(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            available: fs2::available_space(dir)?,
            total: fs2::total_space(dir)?,
        })
    }
}

pub(crate) struct DiskReserve {
    bytes: u64,
    checked_at: AtomicI64,
    full: AtomicBool,
    quarter_used: AtomicBool,
    merge_had_no_room: AtomicBool,
}

impl DiskReserve {
    pub(crate) fn new(bytes: u64) -> Self {
        Self {
            bytes,
            checked_at: AtomicI64::new(NEVER_CHECKED),
            full: AtomicBool::new(false),
            quarter_used: AtomicBool::new(false),
            merge_had_no_room: AtomicBool::new(false),
        }
    }

    pub(crate) fn note_merge(&self, had_room: bool, input_bytes: u64) {
        if self.merge_had_no_room.swap(!had_room, Ordering::AcqRel) || had_room {
            return;
        }
        tracing::warn!(
            input_bytes,
            "SST files were not merged: the volume of the data directory has too little free space \
             for the copy. Give the volume more space. This is said once; every compaction tries \
             again, and hearth_storage_compactions_total counts it as an error"
        );
    }

    pub(crate) fn refuse_if_full(
        &self,
        fs: &dyn Fs,
        dir: &Path,
        clock: &dyn Clock,
    ) -> Result<(), StorageError> {
        if self.is_full(fs, dir, clock) {
            return Err(StorageError::DiskFull);
        }
        Ok(())
    }

    pub(crate) fn is_full(&self, fs: &dyn Fs, dir: &Path, clock: &dyn Clock) -> bool {
        let now = clock.now().as_micros();
        let last = self.checked_at.load(Ordering::Acquire);
        let due = last.abs_diff(now) >= CHECK_INTERVAL_MICROS;
        if due
            && self
                .checked_at
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            match fs.disk_space(dir) {
                Ok(space) => self.note(space),
                Err(e) => tracing::warn!(error = %e, "could not read the free disk space"),
            }
        }
        self.full.load(Ordering::Acquire)
    }

    pub(crate) fn is_a_quarter_used(&self, fs: &dyn Fs, dir: &Path, clock: &dyn Clock) -> bool {
        self.is_full(fs, dir, clock) && self.quarter_used.load(Ordering::Acquire)
    }

    pub(crate) fn has_room_for_a_merge(
        &self,
        input_bytes: u64,
        fs: &dyn Fs,
        dir: &Path,
    ) -> io::Result<bool> {
        let space = fs.disk_space(dir)?;
        let reserve = self.on(space);
        let is_full = space.available < reserve;
        let needed = if is_full { 0 } else { input_bytes };
        Ok(space.available >= needed.saturating_add(reserve / 2))
    }

    fn on(&self, space: DiskSpace) -> u64 {
        self.bytes.min(space.total / LARGEST_SHARE_OF_THE_VOLUME)
    }

    fn note(&self, space: DiskSpace) {
        let reserve = self.on(space);
        self.quarter_used
            .store(space.available < reserve / 4 * 3, Ordering::Release);
        let full = space.available < reserve;
        if self.full.swap(full, Ordering::AcqRel) == full {
            return;
        }
        crate::metrics::metrics()
            .storage_disk_full
            .set(i64::from(full));
        if full {
            tracing::error!(
                available_bytes = space.available,
                reserve_bytes = reserve,
                "the volume of the data directory is almost full: writes that store data are \
                 refused until space is free again; no restart is needed"
            );
        } else {
            tracing::info!(
                available_bytes = space.available,
                reserve_bytes = reserve,
                "the volume of the data directory has free space again: writes are accepted"
            );
        }
    }
}

thread_local! {
    static ENDING_ACCESS: Cell<u32> = const { Cell::new(0) };
}

#[must_use]
pub struct EndingAccess(PhantomData<*const ()>);

pub fn ending_access() -> EndingAccess {
    ENDING_ACCESS.with(|depth| depth.set(depth.get() + 1));
    EndingAccess(PhantomData)
}

pub(crate) fn takes_away<T: PartialEq>(new: Option<&Vec<T>>, held: &[T]) -> bool {
    new.is_some_and(|new| new.len() < held.len() && new.iter().all(|one| held.contains(one)))
}

impl Drop for EndingAccess {
    fn drop(&mut self) {
        ENDING_ACCESS.with(|depth| depth.set(depth.get() - 1));
    }
}

pub(crate) fn with_ending_access<T>(ends_access: bool, work: impl FnOnce() -> T) -> T {
    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            ENDING_ACCESS.with(|depth| depth.set(self.0));
        }
    }
    let _restore = Restore(ENDING_ACCESS.with(|depth| depth.replace(u32::from(ends_access))));
    work()
}

pub(crate) fn is_ending_access() -> bool {
    ENDING_ACCESS.with(Cell::get) > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn full_with(bytes: u64, available: u64, total: u64) -> bool {
        let reserve = DiskReserve::new(bytes);
        reserve.note(DiskSpace { available, total });
        reserve.full.load(Ordering::Acquire)
    }

    #[test]
    fn the_reserve_is_never_more_than_a_twentieth_of_the_volume() {
        assert!(full_with(68, 67, 100 * GIB));
        assert!(!full_with(68, 68, 100 * GIB));
        assert!(!full_with(GIB, GIB / 20, GIB));
        assert!(full_with(GIB, GIB / 20 - 1, GIB));
    }

    #[test]
    fn a_call_that_ends_access_inside_another_does_not_close_the_outer_one() {
        assert!(!is_ending_access());
        let outer = ending_access();
        drop(ending_access());
        assert!(is_ending_access());
        assert!(!with_ending_access(false, is_ending_access));
        assert!(is_ending_access());
        drop(outer);
        assert!(!is_ending_access());
    }

    #[test]
    fn what_ends_access_keeps_three_quarters_of_the_reserve() {
        let fs = crate::cluster::test_fs::TestFs::new();
        let clock = crate::core::FakeClock::new(crate::core::Timestamp::from_micros(0));
        let reserve = DiskReserve::new(400);
        let dir = Path::new("/");
        let metric = || crate::metrics::metrics().storage_disk_full.get();
        for (available, full, quarter_used) in [
            (400, false, false),
            (399, true, false),
            (300, true, false),
            (299, true, true),
            (400, false, false),
        ] {
            fs.set_space(available);
            clock.advance(1_000_000);
            assert_eq!(
                (
                    reserve.is_full(&*fs, dir, &clock),
                    reserve.is_a_quarter_used(&*fs, dir, &clock),
                    metric(),
                ),
                (full, quarter_used, i64::from(full)),
                "{available} bytes free"
            );
        }

        fs.set_space(0);
        clock.advance(999_999);
        assert!(!reserve.is_full(&*fs, dir, &clock), "one look a second");
        clock.advance(1);
        assert!(reserve.is_full(&*fs, dir, &clock));
    }

    #[test]
    fn only_a_shorter_list_without_new_entries_takes_away() {
        for (new, held, expected) in [
            (Some(vec![1]), vec![1, 2], true),
            (Some(vec![]), vec![1], true),
            (Some(vec![3]), vec![1, 2], false),
            (Some(vec![1, 2]), vec![1, 2], false),
            (Some(vec![1, 2, 2]), vec![1, 2], false),
            (None, vec![1, 2], false),
        ] {
            assert_eq!(
                takes_away(new.as_ref(), &held),
                expected,
                "{new:?} over {held:?}"
            );
        }
    }
}
