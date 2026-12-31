use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use crate::storage::{DiskSpace, Fs, FsFile, RealFs};

pub(crate) struct TestFs {
    space: Arc<AtomicU64>,
    full: Arc<AtomicU64>,
    file_syncs: Arc<AtomicU64>,
    pub(crate) removed: Mutex<Vec<(PathBuf, ThreadId)>>,
    pub(crate) synced_dirs: Mutex<Vec<PathBuf>>,
    broken: Mutex<Option<PathBuf>>,
}

impl TestFs {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            space: Arc::new(AtomicU64::new(u64::MAX)),
            full: Arc::new(AtomicU64::new(0)),
            file_syncs: Arc::new(AtomicU64::new(0)),
            removed: Mutex::new(Vec::new()),
            synced_dirs: Mutex::new(Vec::new()),
            broken: Mutex::new(None),
        })
    }

    pub(crate) fn set_space(&self, bytes: u64) {
        self.space.store(bytes, Ordering::SeqCst);
    }

    pub(crate) fn break_path(&self, path: &Path) {
        *self.broken.lock().unwrap() = Some(path.to_path_buf());
    }

    pub(crate) fn mend(&self) {
        *self.broken.lock().unwrap() = None;
    }

    fn refuse_if_broken(&self, path: &Path) -> io::Result<()> {
        if self.broken.lock().unwrap().as_deref() == Some(path) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }

    pub(crate) fn file_syncs(&self) -> u64 {
        self.file_syncs.load(Ordering::SeqCst)
    }

    pub(crate) fn refused_writes(&self) -> u64 {
        self.full.load(Ordering::SeqCst)
    }

    pub(crate) fn removers_of(&self, path: &Path) -> Vec<ThreadId> {
        self.removed
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, t)| *t)
            .collect()
    }
}

struct TestFile {
    inner: Box<dyn FsFile>,
    space: Arc<AtomicU64>,
    full: Arc<AtomicU64>,
    syncs: Arc<AtomicU64>,
}

impl FsFile for TestFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let len = buf.len() as u64;
        let mut left = self.space.load(Ordering::SeqCst);
        let fits = loop {
            let Some(after) = left.checked_sub(len) else {
                break false;
            };
            match self
                .space
                .compare_exchange(left, after, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break true,
                Err(now) => left = now,
            }
        };
        if !fits {
            self.full.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "test: disk full",
            ));
        }
        self.inner.write_all(buf)
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }

    fn sync_all(&self) -> io::Result<()> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        self.inner.sync_all()
    }

    fn sync_data(&self) -> io::Result<()> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        self.inner.sync_data()
    }

    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        self.inner.set_len(size)
    }
}

impl TestFs {
    fn wrap(&self, inner: Box<dyn FsFile>) -> Box<dyn FsFile> {
        Box::new(TestFile {
            inner,
            space: Arc::clone(&self.space),
            full: Arc::clone(&self.full),
            syncs: Arc::clone(&self.file_syncs),
        })
    }
}

impl Fs for TestFs {
    fn disk_space(&self, _dir: &Path) -> io::Result<DiskSpace> {
        Ok(DiskSpace {
            available: self.space.load(Ordering::SeqCst),
            total: u64::MAX,
        })
    }

    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.wrap(RealFs.open_append(path)?))
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.refuse_if_broken(path)?;
        Ok(self.wrap(RealFs.create(path)?))
    }

    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.wrap(RealFs.open_read(path)?))
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.refuse_if_broken(path)?;
        RealFs.read(path)
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        RealFs.write(path, data)
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        RealFs.create_dir_all(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        RealFs.read_dir(path)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.removed
            .lock()
            .unwrap()
            .push((path.to_path_buf(), std::thread::current().id()));
        RealFs.remove_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealFs.rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.synced_dirs.lock().unwrap().push(dir.to_path_buf());
        RealFs.sync_dir(dir)
    }
}

pub(crate) async fn eventually(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..500 {
        if done() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    done()
}
