use std::io::{self, Write};

pub(crate) const SYNC_WINDOW: u64 = 1024 * 1024;

pub(crate) trait SyncData {
    fn sync_data(&self) -> io::Result<()>;

    fn check_room(&self, _incoming: u64) -> io::Result<()> {
        Ok(())
    }
}

impl SyncData for std::fs::File {
    fn sync_data(&self) -> io::Result<()> {
        std::fs::File::sync_data(self)
    }

    fn check_room(&self, incoming: u64) -> io::Result<()> {
        super::room::check_room(incoming)
    }
}

pub(crate) struct SyncedWriter<F> {
    inner: F,
    window: u64,
    unsynced: u64,
    keep_room: bool,
}

impl SyncedWriter<std::fs::File> {
    pub(crate) fn for_file(file: std::fs::File, keep_room: bool) -> io::Result<Self> {
        Ok(Self {
            keep_room,
            ..Self::for_file_with_window(file, SYNC_WINDOW)?
        })
    }

    fn for_file_with_window(file: std::fs::File, window: u64) -> io::Result<Self> {
        let window = if file.metadata()?.is_file() {
            window.max(1)
        } else {
            u64::MAX
        };
        Ok(Self {
            inner: file,
            window,
            unsynced: 0,
            keep_room: false,
        })
    }
}

impl<F: Write + SyncData> SyncedWriter<F> {
    #[cfg(test)]
    pub(crate) fn with_window(inner: F, window: u64) -> Self {
        Self {
            inner,
            window: window.max(1),
            unsynced: 0,
            keep_room: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn unsynced(&self) -> u64 {
        self.unsynced
    }

    #[cfg(test)]
    pub(crate) fn get_ref(&self) -> &F {
        &self.inner
    }

    pub(crate) fn into_inner(self) -> F {
        self.inner
    }
}

impl<F: Write + SyncData> Write for SyncedWriter<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.keep_room && self.unsynced == 0 {
            self.inner.check_room(self.window)?;
        }
        let room = self.window - self.unsynced;
        let take = usize::try_from(room).map_or(buf.len(), |room| buf.len().min(room));
        let n = self.inner.write(&buf[..take])?;
        self.unsynced += n as u64;
        if self.unsynced >= self.window {
            self.inner.flush()?;
            self.inner.sync_data()?;
            self.unsynced = 0;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct Recording {
        data: Vec<u8>,
        since_sync: Cell<u64>,
        syncs: RefCell<Vec<u64>>,
    }

    impl Write for Recording {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.data.extend_from_slice(buf);
            self.since_sync
                .set(self.since_sync.get() + buf.len() as u64);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncData for Recording {
        fn sync_data(&self) -> io::Result<()> {
            self.syncs.borrow_mut().push(self.since_sync.replace(0));
            Ok(())
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0u8..251).cycle().take(len).collect()
    }

    #[test]
    fn no_more_than_one_window_is_written_without_a_sync() {
        let data = pattern(10_000);
        let mut w = SyncedWriter::with_window(Recording::default(), 1_000);
        for piece in data.chunks(1_337) {
            w.write_all(piece).expect("write");
            assert!(w.unsynced() < 1_000, "unsynced {} >= window", w.unsynced());
        }
        let inner = w.into_inner();
        assert_eq!(
            inner.data, data,
            "the bytes are written unchanged, in order"
        );
        let syncs = inner.syncs.borrow();
        assert_eq!(
            *syncs,
            vec![1_000; 10],
            "one sync after each whole window of 1,000 bytes"
        );
    }

    #[test]
    fn a_write_smaller_than_the_window_is_not_synced_alone() {
        let mut w = SyncedWriter::with_window(Recording::default(), 1_000);
        w.write_all(&pattern(999)).expect("write");
        assert_eq!(w.unsynced(), 999);
        assert!(
            w.get_ref().syncs.borrow().is_empty(),
            "no sync before the window is full"
        );
        w.write_all(&pattern(1)).expect("write");
        assert_eq!(w.unsynced(), 0);
        assert_eq!(*w.get_ref().syncs.borrow(), vec![1_000]);
    }

    #[test]
    fn a_failed_sync_fails_the_write() {
        struct FailingSync(Vec<u8>);
        impl Write for FailingSync {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl SyncData for FailingSync {
            fn sync_data(&self) -> io::Result<()> {
                Err(io::Error::other("device gone"))
            }
        }
        let mut w = SyncedWriter::with_window(FailingSync(Vec::new()), 10);
        let err = w.write_all(&pattern(25)).expect_err("the sync fails");
        assert_eq!(err.to_string(), "device gone");
    }

    #[test]
    fn a_real_file_gets_every_byte() {
        let file = tempfile::tempfile().expect("tempfile");
        let data = pattern(3 * 4096 + 17);
        let mut w = SyncedWriter::with_window(file, 4096);
        w.write_all(&data).expect("write");
        let mut file = w.into_inner();
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(0)).expect("seek");
        let mut back = Vec::new();
        file.read_to_end(&mut back).expect("read");
        assert_eq!(back, data);
    }

    #[test]
    fn a_pipe_is_written_without_a_sync() {
        use std::io::Read;
        let (mut rx, tx) = std::io::pipe().expect("pipe");
        let tx = std::fs::File::from(std::os::fd::OwnedFd::from(tx));
        let data = pattern(3 * 4096 + 17);
        let reader = std::thread::spawn(move || {
            let mut back = Vec::new();
            rx.read_to_end(&mut back).expect("read the pipe");
            back
        });
        let mut w = SyncedWriter::for_file_with_window(tx, 4096).expect("wrap the pipe");
        w.write_all(&data).expect("a pipe takes every byte");
        drop(w);
        assert_eq!(reader.join().expect("reader"), data);
    }

    #[test]
    fn a_regular_file_is_synced() {
        let file = tempfile::tempfile().expect("tempfile");
        let mut w = SyncedWriter::for_file_with_window(file, 4096).expect("wrap");
        w.write_all(&pattern(4096 + 10)).expect("write");
        assert_eq!(w.unsynced(), 10, "the first window was synced");
    }
}
