use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use openraft::LogId;
use tracing::{info, warn};

use crate::cluster::snapshot_file::remove_file_off_runtime;
use crate::cluster::snapshot_stream::{self, Meta, StreamReader};
use crate::storage::{SealedFiles, SEALED_CHUNK_LEN};

pub use crate::storage::RAFT_SNAPSHOT_DIR as DIR_NAME;

const PART_SUFFIX: &str = ".part";
const RECV_PREFIX: &str = "recv-";
const SNAP_PREFIX: &str = "snap-";
const SNAP_SUFFIX: &str = ".snap";

fn is_kept_name(name: &str) -> bool {
    name.starts_with(SNAP_PREFIX) && name.ends_with(SNAP_SUFFIX)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Part {
    Build,
    Receive,
}

#[derive(Clone)]
pub(crate) struct SnapshotStore {
    files: SealedFiles,
    dir: PathBuf,
}

pub(crate) struct StoredSnapshot {
    pub(crate) meta: Meta,
    path: PathBuf,
    store: SnapshotStore,
    retired: AtomicBool,
}

impl StoredSnapshot {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }
}

impl Drop for StoredSnapshot {
    fn drop(&mut self) {
        if self.retired.load(Ordering::Acquire) {
            remove_file_off_runtime(self.store.files.fs(), self.path.clone());
        }
    }
}

impl SnapshotStore {
    pub(crate) fn open(files: SealedFiles, data_dir: &Path) -> io::Result<Self> {
        let dir = data_dir.join(DIR_NAME);
        files.fs().create_dir_all(&dir)?;
        files.fs().sync_dir(data_dir)?;
        Ok(Self { files, dir })
    }

    pub(crate) fn files(&self) -> &SealedFiles {
        &self.files
    }

    pub(crate) fn new_part(&self, part: Part) -> PathBuf {
        let prefix = match part {
            Part::Build => "build-",
            Part::Receive => RECV_PREFIX,
        };
        self.dir
            .join(format!("{prefix}{}{PART_SUFFIX}", uuid::Uuid::new_v4()))
    }

    pub(crate) fn keep(&self, part: &Path, meta: Meta) -> io::Result<Arc<StoredSnapshot>> {
        if part
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_kept_name)
        {
            return Ok(Arc::new(self.stored(meta, part.to_path_buf())));
        }
        let path = self.dir.join(format!(
            "{SNAP_PREFIX}{}{SNAP_SUFFIX}",
            uuid::Uuid::new_v4()
        ));
        self.files.fs().rename(part, &path)?;
        self.files.fs().sync_dir(&self.dir)?;
        Ok(Arc::new(self.stored(meta, path)))
    }

    fn stored(&self, meta: Meta, path: PathBuf) -> StoredSnapshot {
        StoredSnapshot {
            meta,
            path,
            store: self.clone(),
            retired: AtomicBool::new(false),
        }
    }

    pub(crate) fn discard(&self, path: &Path) {
        match self.files.fs().remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warn!(path = %path.display(), error = %e, "could not remove a snapshot file"),
        }
    }

    pub(crate) fn recover(
        &self,
        applied: Option<LogId<u64>>,
    ) -> io::Result<Option<StoredSnapshot>> {
        let mut candidates = Vec::new();
        for path in self.files.fs().read_dir(&self.dir)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(PART_SUFFIX) {
                info!(file = name, "removing an unfinished snapshot file");
                self.discard(&path);
            } else if is_kept_name(name) {
                match self.read_meta(&path) {
                    Ok(meta) if meta.last_log_id <= applied => candidates.push((meta, path)),
                    Ok(_) => {
                        info!(
                            file = name,
                            "removing a snapshot ahead of the applied state"
                        );
                        self.discard(&path);
                    }
                    Err(e) => {
                        warn!(file = name, error = %e, "removing a snapshot file that does not check");
                        self.discard(&path);
                    }
                }
            }
        }
        candidates.sort_by_key(|c| std::cmp::Reverse(c.0.last_log_id));
        let mut kept = None;
        for (meta, path) in candidates {
            if kept.is_some() {
                self.discard(&path);
                continue;
            }
            match self.verify(&path) {
                Ok(summary) if summary.meta == meta => {
                    if let Err(error) = self.move_to_the_new_key(&path) {
                        warn!(
                            path = %path.display(),
                            %error,
                            "this snapshot could not be written again under the new storage key \
                             and still needs the old one"
                        );
                    }
                    kept = Some(self.stored(meta, path));
                }
                Ok(_) => {
                    warn!(path = %path.display(), "removing a snapshot file whose META changed");
                    self.discard(&path);
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "removing a snapshot file that does not check");
                    self.discard(&path);
                }
            }
        }
        Ok(kept)
    }

    fn move_to_the_new_key(&self, path: &Path) -> io::Result<()> {
        if !self
            .files
            .is_under_an_old_key(path)
            .map_err(io::Error::other)?
        {
            return Ok(());
        }
        let part = self.new_part(Part::Build);
        let copied = self.copy_sealed(path, &part);
        if copied.is_err() {
            self.discard(&part);
        }
        copied?;
        self.files.fs().rename(&part, path)?;
        self.files.fs().sync_dir(&self.dir)
    }

    fn copy_sealed(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut reader = self.files.open(from).map_err(io::Error::other)?;
        let mut writer = self.files.create(to).map_err(io::Error::other)?;
        io::copy(&mut reader, &mut writer)?;
        writer.finish().map(drop)
    }

    pub(crate) fn find(
        &self,
        wanted: impl Fn(&Meta) -> bool,
    ) -> io::Result<Option<(PathBuf, Meta)>> {
        for path in self.files.fs().read_dir(&self.dir)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let received = name.starts_with(RECV_PREFIX) && name.ends_with(PART_SUFFIX);
            if !received && !is_kept_name(name) {
                continue;
            }
            let meta = match self.read_meta(&path) {
                Ok(meta) => meta,
                Err(e) => {
                    warn!(file = name, error = %e, "a snapshot file does not check");
                    continue;
                }
            };
            if !wanted(&meta) {
                continue;
            }
            match self.verify(&path) {
                Ok(summary) if summary.meta == meta => return Ok(Some((path, meta))),
                Ok(_) => warn!(file = name, "a snapshot file's META changed"),
                Err(e) => warn!(file = name, error = %e, "a snapshot file does not check"),
            }
        }
        Ok(None)
    }

    fn read_meta(&self, path: &Path) -> io::Result<Meta> {
        let reader = self.files.open(path).map_err(io::Error::other)?;
        Ok(
            StreamReader::new(BufReader::with_capacity(SEALED_CHUNK_LEN, reader))?
                .meta()
                .clone(),
        )
    }

    pub(crate) fn verify(&self, path: &Path) -> io::Result<snapshot_stream::Summary> {
        let reader = self.files.open(path).map_err(io::Error::other)?;
        snapshot_stream::verify(BufReader::with_capacity(SEALED_CHUNK_LEN, reader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::snapshot_stream::StreamWriter;
    use crate::cluster::test_fs::{eventually, TestFs};
    use crate::storage::Fs;
    use openraft::{CommittedLeaderId, SnapshotMeta, StoredMembership};
    use std::io::Write as _;

    fn log_id(index: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(1, 1), index)
    }

    fn meta(index: u64) -> Meta {
        SnapshotMeta {
            last_log_id: Some(log_id(index)),
            last_membership: StoredMembership::default(),
            snapshot_id: format!("snap-{index}"),
        }
    }

    fn store(dir: &Path) -> SnapshotStore {
        SnapshotStore::open(SealedFiles::for_tests(dir), dir).unwrap()
    }

    fn write_snap(store: &SnapshotStore, index: u64) -> Arc<StoredSnapshot> {
        let part = store.new_part(Part::Build);
        let writer = store.files().create(&part).unwrap();
        let stream = StreamWriter::new(writer, &meta(index)).unwrap();
        stream.finish().unwrap().finish().unwrap();
        store.keep(&part, meta(index)).unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(dir.join(DIR_NAME))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_kept_snapshot_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let kept = write_snap(&s, 10);
        drop(kept);
        let again = store(dir.path())
            .recover(Some(log_id(10)))
            .unwrap()
            .unwrap();
        assert_eq!(again.meta, meta(10));
    }

    #[test]
    fn recovery_keeps_the_newest_good_snapshot_at_or_below_applied() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        for i in [5, 10, 20] {
            drop(write_snap(&s, i));
        }
        std::fs::write(s.new_part(Part::Receive), b"partial").unwrap();
        let bad = write_snap(&s, 15);
        let bad_path = bad.path().to_path_buf();
        drop(bad);
        let mut raw = std::fs::read(&bad_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        std::fs::write(&bad_path, raw).unwrap();

        let kept = s.recover(Some(log_id(17))).unwrap().unwrap();
        assert_eq!(kept.meta, meta(10));
        let left = names(dir.path());
        assert_eq!(left.len(), 1, "one snapshot file stays: {left:?}");
        assert!(left[0].starts_with(SNAP_PREFIX) && left[0].ends_with(SNAP_SUFFIX));
        assert_eq!(dir.path().join(DIR_NAME).join(&left[0]), kept.path());
    }

    #[test]
    fn recovery_with_no_applied_state_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        drop(write_snap(&s, 3));
        assert!(s.recover(None).unwrap().is_none());
        assert_eq!(names(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn a_retired_snapshot_is_removed_when_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let snap = write_snap(&s, 1);
        let path = snap.path().to_path_buf();
        let holder = Arc::clone(&snap);
        snap.retire();
        drop(snap);
        assert!(path.exists(), "a holder keeps the file");
        drop(holder);
        assert!(!path.exists(), "the last holder's drop removes it");
    }

    #[test]
    fn opening_the_store_syncs_its_directory_into_the_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let fs = TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        SnapshotStore::open(files, &data).unwrap();
        assert!(
            fs.synced_dirs.lock().unwrap().contains(&data),
            "the data directory is synced after creating {DIR_NAME}/"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_retired_snapshot_is_removed_off_the_runtime_thread() {
        let dir = tempfile::tempdir().unwrap();
        let fs = TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let s = SnapshotStore::open(files, dir.path()).unwrap();
        let snap = write_snap(&s, 1);
        let path = snap.path().to_path_buf();
        snap.retire();
        drop(snap);
        assert!(eventually(|| !path.exists()).await, "the file is removed");
        let me = std::thread::current().id();
        let removers = fs.removers_of(&path);
        assert_ne!(removers.len(), 0, "the file was removed through the fs");
        assert!(
            removers.iter().all(|t| *t != me),
            "removed on the runtime thread"
        );
    }

    fn write_received(store: &SnapshotStore, index: u64) -> PathBuf {
        let part = store.new_part(Part::Receive);
        let writer = store.files().create(&part).unwrap();
        let stream = StreamWriter::new(writer, &meta(index)).unwrap();
        stream.finish().unwrap().finish().unwrap();
        part
    }

    #[test]
    fn find_returns_a_whole_file_by_its_meta() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let kept = write_snap(&s, 10);
        let kept_path = kept.path().to_path_buf();
        drop(kept);
        let received = write_received(&s, 20);
        let damaged = write_received(&s, 30);
        let mut raw = std::fs::read(&damaged).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        std::fs::write(&damaged, raw).unwrap();

        let (path, found) = s.find(|m| m.snapshot_id == "snap-20").unwrap().unwrap();
        assert_eq!((path, found), (received, meta(20)));
        let (path, found) = s
            .find(|m| m.last_log_id == Some(log_id(10)))
            .unwrap()
            .unwrap();
        assert_eq!((path, found), (kept_path, meta(10)));
        assert!(
            s.find(|m| m.snapshot_id == "snap-30").unwrap().is_none(),
            "a file that does not check is not used"
        );
        assert!(s.find(|m| m.snapshot_id == "snap-40").unwrap().is_none());
        assert_eq!(names(dir.path()).len(), 3, "finding removes nothing");
    }

    #[test]
    fn a_file_without_a_snapshot_stream_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let path = dir.path().join(DIR_NAME).join("snap-x.snap");
        let mut w = s.files().create(&path).unwrap();
        w.write_all(b"not a snapshot stream").unwrap();
        w.finish().unwrap();
        assert!(s.recover(Some(log_id(100))).unwrap().is_none());
        assert_eq!(names(dir.path()), Vec::<String>::new());
    }
}
