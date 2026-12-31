use std::io;
use std::ops::Deref;
use std::path::Path;

use super::disk_reserve::DiskSpace;

pub enum FileBacking {
    Heap(Vec<u8>),
    #[cfg(unix)]
    Mmap(memmap2::Mmap),
}

impl Deref for FileBacking {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            FileBacking::Heap(v) => v,
            #[cfg(unix)]
            FileBacking::Mmap(m) => m,
        }
    }
}

pub trait FsFile: Send + Sync {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()>;

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize>;

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let _ = buf;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this file type has no partial read",
        ))
    }

    fn sync_all(&self) -> io::Result<()>;

    fn sync_data(&self) -> io::Result<()> {
        self.sync_all()
    }

    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64>;

    fn set_len(&self, size: u64) -> io::Result<()>;
}

pub trait Fs: Send + Sync {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>>;

    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>>;

    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>>;

    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;

    fn read_prefix(&self, path: &Path, len: usize) -> io::Result<Vec<u8>> {
        let mut data = self.read(path)?;
        data.truncate(len);
        Ok(data)
    }

    fn map_readonly(&self, path: &Path) -> io::Result<FileBacking> {
        Ok(FileBacking::Heap(self.read(path)?))
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()>;

    fn create_dir_all(&self, path: &Path) -> io::Result<()>;

    fn read_dir(&self, path: &Path) -> io::Result<Vec<std::path::PathBuf>>;

    fn remove_file(&self, path: &Path) -> io::Result<()>;

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    fn sync_dir(&self, dir: &Path) -> io::Result<()>;

    fn disk_space(&self, dir: &Path) -> io::Result<DiskSpace> {
        DiskSpace::of(dir)
    }
}

#[derive(Debug, Clone)]
pub struct RealFs;

pub struct RealFsFile(std::fs::File);

impl FsFile for RealFsFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut self.0, buf)
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        io::Read::read_to_end(&mut self.0, buf)
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut self.0, buf)
    }

    fn sync_all(&self) -> io::Result<()> {
        self.0.sync_all()
    }

    fn sync_data(&self) -> io::Result<()> {
        self.0.sync_data()
    }

    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        io::Seek::seek(&mut self.0, pos)
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        self.0.set_len(size)
    }
}

impl Fs for RealFs {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        Ok(Box::new(RealFsFile(file)))
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let file = std::fs::File::create(path)?;
        Ok(Box::new(RealFsFile(file)))
    }

    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let file = std::fs::File::open(path)?;
        Ok(Box::new(RealFsFile(file)))
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    fn read_prefix(&self, path: &Path, len: usize) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let file = std::fs::File::open(path)?;
        let mut buf = Vec::with_capacity(len);
        file.take(len as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }

    #[cfg(unix)]
    fn map_readonly(&self, path: &Path) -> io::Result<FileBacking> {
        let file = std::fs::File::open(path)?;
        // SAFETY: `Mmap::map` is unsafe because the mapping's bytes may change
        // if another process truncates or writes the file concurrently. The
        // invariant Hearth upholds is about the *inode*, not the path: an SST
        // inode is written once — to a temp file, fsync'd, then published by an
        // atomic rename — and no writer ever mutates it afterwards.
        //
        // A path can be reused: the name may point at a different inode later.
        // `rename(2)` and `unlink(2)` change the directory entry and do not
        // write through to the inode this mapping holds. That inode stays
        // alive, with its pages intact, until the last reference — this mapping
        // among them — is dropped.
        //
        // The one shape this argument does NOT cover is a truncation of the live
        // inode. Nothing in the storage engine truncates an SST; a `set_len` on
        // a published SST would make every existing mapping fault with SIGBUS.
        //
        // The WAL is written in place, so its mapping is short-lived: only the
        // open of the store maps it, before any writer exists, and drops the
        // mapping before the file is truncated or appended to. The directory
        // lock keeps every other Hearth process out.
        let mmap = unsafe { memmap2::Mmap::map(&file)? };
        Ok(FileBacking::Mmap(mmap))
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        std::fs::write(path, data)
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<std::path::PathBuf>> {
        whole_listing(std::fs::read_dir(path)?.map(|entry| Ok(entry?.path())))
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    #[cfg(unix)]
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let handle = std::fs::File::open(dir)?;
        handle.sync_all()
    }

    #[cfg(not(unix))]
    fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
        Ok(())
    }
}

fn whole_listing(
    entries: impl Iterator<Item = io::Result<std::path::PathBuf>>,
) -> io::Result<Vec<std::path::PathBuf>> {
    entries.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_the_data_directory_itself_is_closed_to_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("tempdir");
        let mode = |path: &Path| {
            let metadata = std::fs::metadata(path).expect("metadata");
            metadata.permissions().mode() & 0o777
        };
        let usual = root.path().join("usual");
        std::fs::create_dir(&usual).expect("a directory with the usual mode");
        RealFs
            .create_dir_all(&root.path().join("new/data"))
            .expect("create");
        assert_eq!(mode(&root.path().join("new/data")), 0o700);
        assert_eq!(mode(&root.path().join("new")), mode(&usual));
    }

    #[test]
    fn a_failed_directory_entry_fails_the_whole_listing() {
        let entries = [
            Ok(std::path::PathBuf::from("000002.sst")),
            Err(io::Error::from_raw_os_error(5)),
            Ok(std::path::PathBuf::from("000001.sst")),
        ];
        let err = whole_listing(entries.into_iter()).expect_err("a short list must not pass");
        assert_eq!(err.raw_os_error(), Some(5));
    }

    #[test]
    fn a_complete_listing_has_every_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["a", "b", "c"] {
            std::fs::write(dir.path().join(name), "x").expect("write");
        }
        let mut names = RealFs.read_dir(dir.path()).expect("read_dir");
        names.sort();
        assert_eq!(names, ["a", "b", "c"].map(|n| dir.path().join(n)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_sync_asks_the_kernel_and_returns_its_answer() {
        let cannot_sync = Path::new("/dev/null");
        let appended = RealFs.open_append(cannot_sync).expect("open");
        let created = RealFs.create(cannot_sync).expect("create");
        for (name, answer) in [
            ("sync_all", appended.sync_all()),
            ("sync_data", appended.sync_data()),
            ("sync_all of a new file", created.sync_all()),
            ("sync_dir", RealFs.sync_dir(cannot_sync)),
        ] {
            assert_eq!(
                answer.map_err(|e| e.raw_os_error()),
                Err(Some(libc::EINVAL)),
                "{name}: the kernel refuses to sync this device, so an Ok was never asked for"
            );
        }
    }
}
