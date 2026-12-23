use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use super::encryption::EncryptionHeader;
use super::error::StorageError;
use super::fs::Fs;

pub(crate) const MANIFEST_FILE: &str = "MANIFEST";

const UPGRADE_FILE: &str = "MANIFEST.upgrade";

const HEADER: &str = "hearth-manifest 1";

const UNCOUNTED: &str = "uncounted";

const ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId([u8; ID_LEN]);

impl FileId {
    pub(crate) fn of(header: &EncryptionHeader) -> Self {
        let digest = Sha256::digest(header.to_bytes());
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&digest[..ID_LEN]);
        Self(id)
    }

    fn parse(text: &str) -> Option<Self> {
        let bytes = hex::decode(text).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListedSst {
    pub(crate) number: u64,
    pub(crate) id: FileId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) id: FileId,
    pub(crate) first: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Listing {
    pub(crate) uncounted: bool,
    pub(crate) flushed: u64,
    pub(crate) wal: Option<Segment>,
    pub(crate) next_wal: Option<Segment>,
    pub(crate) ssts: Vec<ListedSst>,
    pub(crate) retired: Vec<u64>,
}

impl Listing {
    fn render(&self) -> String {
        let mut text = String::new();
        let mut line = |content: String| {
            let crc = crc32fast::hash(content.as_bytes());
            let _ = writeln!(text, "{content} {crc:08x}");
        };
        line(HEADER.to_string());
        if self.uncounted {
            line(UNCOUNTED.to_string());
        }
        line(format!("flushed {}", self.flushed));
        for (name, segment) in [("wal", self.wal), ("next-wal", self.next_wal)] {
            if let Some(Segment { id, first }) = segment {
                line(format!("{name} {first} {id}"));
            }
        }
        for ListedSst { number, id } in &self.ssts {
            line(format!("sst {number} {id}"));
        }
        for number in &self.retired {
            line(format!("retired {number}"));
        }
        line("end".to_string());
        text
    }

    fn parse(text: &str) -> Result<Self, String> {
        let mut listing = Self::default();
        let mut ended = false;
        for (index, line) in text.lines().enumerate() {
            let damaged = || format!("line {} is damaged", index + 1);
            let (content, crc) = line.rsplit_once(' ').ok_or_else(damaged)?;
            if ended || crc != format!("{:08x}", crc32fast::hash(content.as_bytes())) {
                return Err(damaged());
            }
            if index == 0 {
                if content != HEADER {
                    return Err(format!("it starts with {content:?}, not {HEADER:?}"));
                }
                continue;
            }
            let words: Vec<&str> = content.split(' ').collect();
            let number = |text: &str| text.parse::<u64>().map_err(|_| damaged());
            let id = |text: &str| FileId::parse(text).ok_or_else(damaged);
            let segment = |first: &str, segment_id: &str| {
                Ok::<_, String>(Some(Segment {
                    id: id(segment_id)?,
                    first: number(first)?,
                }))
            };
            match words[..] {
                [UNCOUNTED] => listing.uncounted = true,
                ["flushed", lsn] => listing.flushed = number(lsn)?,
                ["wal", first, id] => listing.wal = segment(first, id)?,
                ["next-wal", first, id] => listing.next_wal = segment(first, id)?,
                ["sst", sst, sst_id] => listing.ssts.push(ListedSst {
                    number: number(sst)?,
                    id: id(sst_id)?,
                }),
                ["retired", sst] => listing.retired.push(number(sst)?),
                ["end"] => ended = true,
                _ => return Err(damaged()),
            }
        }
        if ended {
            Ok(listing)
        } else {
            Err("it has no end line".to_string())
        }
    }
}

pub(crate) struct Manifest {
    data_dir: PathBuf,
    fs: Arc<dyn Fs>,
    listing: Listing,
}

impl Manifest {
    pub(crate) fn load(data_dir: &Path, fs: Arc<dyn Fs>) -> Result<Self, StorageError> {
        let path = data_dir.join(MANIFEST_FILE);
        let read = match fs.read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::finish_upgrade(data_dir, &*fs).and_then(|()| fs.read(&path))
            }
            read => read,
        };
        let listing = match read {
            Ok(bytes) => Listing::parse(&String::from_utf8_lossy(&bytes))
                .map_err(|reason| format!("the MANIFEST file cannot be used: {reason}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err("the MANIFEST file is missing".to_string())
            }
            Err(e) => return Err(StorageError::Io(e)),
        };
        Ok(Self {
            listing: listing.map_err(|reason| mismatch(data_dir, reason))?,
            data_dir: data_dir.to_path_buf(),
            fs,
        })
    }

    fn finish_upgrade(data_dir: &Path, fs: &dyn Fs) -> std::io::Result<()> {
        fs.rename(&data_dir.join(UPGRADE_FILE), &data_dir.join(MANIFEST_FILE))?;
        fs.sync_dir(data_dir)
    }

    pub(crate) fn write(
        data_dir: &Path,
        fs: &dyn Fs,
        listing: &Listing,
    ) -> Result<(), StorageError> {
        Self::write_as(MANIFEST_FILE, data_dir, fs, listing)
    }

    pub(crate) fn write_for_upgrade(
        data_dir: &Path,
        fs: &dyn Fs,
        listing: &Listing,
    ) -> Result<(), StorageError> {
        Self::write_as(UPGRADE_FILE, data_dir, fs, listing)
    }

    fn write_as(
        name: &str,
        data_dir: &Path,
        fs: &dyn Fs,
        listing: &Listing,
    ) -> Result<(), StorageError> {
        let tmp = data_dir.join(format!("{MANIFEST_FILE}.new"));
        let mut file = fs.create(&tmp)?;
        file.write_all(listing.render().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs.rename(&tmp, &data_dir.join(name))?;
        fs.sync_dir(data_dir)?;
        Ok(())
    }

    pub(crate) fn listing(&self) -> &Listing {
        &self.listing
    }

    pub(crate) fn commit(&mut self, next: Listing) -> Result<(), StorageError> {
        Self::write(&self.data_dir, &*self.fs, &next)?;
        self.listing = next;
        Ok(())
    }

    pub(crate) fn retire(&mut self, number: u64) {
        self.listing.retired.push(number);
    }

    pub(crate) fn delete_retired(&mut self) {
        let Self {
            data_dir,
            fs,
            listing,
        } = self;
        listing.retired.retain(|number| {
            let path = sst_path(data_dir, *number);
            match fs.remove_file(&path) {
                Ok(()) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "cannot delete an SST that the store no longer uses; the next flush, \
                         compaction or start tries again"
                    );
                    true
                }
            }
        });
    }

    pub(crate) fn mismatch(&self, reason: String) -> StorageError {
        mismatch(&self.data_dir, reason)
    }
}

pub(crate) fn sst_path(data_dir: &Path, number: u64) -> PathBuf {
    data_dir.join(format!("{number:06}.sst"))
}

pub(crate) fn mismatch(data_dir: &Path, reason: String) -> StorageError {
    StorageError::StoreFilesMismatch {
        data_dir: data_dir.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_listing() -> Listing {
        let id = |byte| FileId([byte; ID_LEN]);
        Listing {
            uncounted: true,
            flushed: 41,
            wal: Some(Segment {
                id: id(1),
                first: 7,
            }),
            next_wal: Some(Segment {
                id: id(2),
                first: 41,
            }),
            ssts: vec![
                ListedSst {
                    number: 3,
                    id: id(3),
                },
                ListedSst {
                    number: 9,
                    id: id(4),
                },
            ],
            retired: vec![1, 2],
        }
    }

    #[test]
    fn a_listing_reads_back_as_it_was_written() {
        for listing in [Listing::default(), full_listing()] {
            assert_eq!(Listing::parse(&listing.render()), Ok(listing));
        }
    }

    #[test]
    fn a_manifest_with_any_changed_byte_or_lost_end_is_refused() {
        let text = full_listing().render();
        for at in 0..text.len() {
            let mut bytes = text.clone().into_bytes();
            bytes[at] ^= 0x01;
            let changed = String::from_utf8_lossy(&bytes);
            Listing::parse(&changed).expect_err("a changed byte must be found");
            if at < text.len() - 1 {
                Listing::parse(&text[..at]).expect_err("a cut file must be found");
            }
        }
    }
}
