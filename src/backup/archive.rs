use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use hex::encode as hex_encode;
use sha2::{Digest, Sha256};

use super::{
    synced_writer, BackupError, BackupManifest, BackupSigningKey, RealmManifest, MANIFEST_VERSION,
};

const MANIFEST_LIMIT: u64 = 256 * 1024 * 1024;

pub struct BackupArchive;

impl BackupArchive {
    pub fn create(path: &Path) -> Result<ArchiveWriter, BackupError> {
        Self::create_with(path, false)
    }

    pub(super) fn create_keeping_room(path: &Path) -> Result<ArchiveWriter, BackupError> {
        Self::create_with(path, true)
    }

    fn create_with(path: &Path, keep_room: bool) -> Result<ArchiveWriter, BackupError> {
        let file = std::fs::File::create(path)?;
        let file = synced_writer::SyncedWriter::for_file(file, keep_room)?;
        let encoder = zstd::Encoder::new(file, 0)?;
        let builder = tar::Builder::new(encoder);
        Ok(ArchiveWriter {
            builder,
            checksums: BTreeMap::new(),
            keep_room,
        })
    }

    pub fn open(path: &Path) -> Result<ArchiveReader, BackupError> {
        let manifest = read_manifest(path)?;
        if manifest.format_version != MANIFEST_VERSION {
            return Err(BackupError::UnsupportedVersion(manifest.format_version));
        }
        Ok(ArchiveReader {
            manifest,
            source: ArchiveSource::Path(path.to_path_buf()),
        })
    }

    pub fn open_private_copy(path: &Path) -> Result<ArchiveReader, BackupError> {
        let mut source = std::fs::File::open(path)?;
        let mut copy = tempfile::tempfile()?;
        std::io::copy(&mut source, &mut copy)?;
        Self::from_file(copy)
    }

    pub fn from_file(mut file: std::fs::File) -> Result<ArchiveReader, BackupError> {
        file.seek(SeekFrom::Start(0))?;
        let manifest = manifest_from(&mut file)?;
        if manifest.format_version != MANIFEST_VERSION {
            return Err(BackupError::UnsupportedVersion(manifest.format_version));
        }
        Ok(ArchiveReader {
            manifest,
            source: ArchiveSource::Pinned(std::sync::Mutex::new(file)),
        })
    }
}

pub struct ArchiveWriter {
    builder: tar::Builder<zstd::Encoder<'static, synced_writer::SyncedWriter<std::fs::File>>>,
    checksums: BTreeMap<String, String>,
    pub(super) keep_room: bool,
}

impl ArchiveWriter {
    #[cfg(test)]
    pub(super) fn unsynced(&self) -> u64 {
        self.builder.get_ref().get_ref().unsynced()
    }

    pub(super) fn holds_realm(&self, slug: &str) -> bool {
        let prefix = format!("realms/{slug}/");
        self.checksums
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(path, _)| path.starts_with(&prefix))
    }

    #[cfg(test)]
    pub(super) fn forget_member(&mut self, path: &str) {
        self.checksums.remove(path);
    }

    pub fn add_file(&mut self, archive_path: &str, data: &[u8]) -> Result<(), BackupError> {
        self.add_reader(archive_path, data.len() as u64, data)
    }

    pub fn add_reader(
        &mut self,
        archive_path: &str,
        size: u64,
        data: impl Read,
    ) -> Result<(), BackupError> {
        if self.checksums.contains_key(archive_path) {
            return Err(BackupError::DuplicateMember {
                path: archive_path.to_string(),
            });
        }
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();

        let mut hashing = HashingReader::new(data.take(size));
        self.builder
            .append_data(&mut header, archive_path, &mut hashing)?;
        if hashing.count != size {
            return Err(BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "member {archive_path}: got {} bytes, expected {size}",
                    hashing.count
                ),
            )));
        }
        self.checksums
            .insert(archive_path.to_string(), hashing.hex_digest());
        Ok(())
    }

    pub fn finish(self, manifest: BackupManifest) -> Result<(), BackupError> {
        self.finish_inner(manifest, None)
    }

    pub fn finish_signed(
        self,
        manifest: BackupManifest,
        key: &BackupSigningKey,
    ) -> Result<(), BackupError> {
        self.finish_inner(manifest, Some(key))
    }

    fn finish_inner(
        mut self,
        mut manifest: BackupManifest,
        signer: Option<&BackupSigningKey>,
    ) -> Result<(), BackupError> {
        if manifest.sections_encrypted
            && (manifest.wrapped_dek_b64.is_none() || manifest.dek_wrapping_params.is_none())
        {
            return Err(BackupError::Crypto(
                "sections_encrypted=true but wrapped_dek_b64 or dek_wrapping_params absent".into(),
            ));
        }
        if manifest.wrapped_dek_b64.is_some() && manifest.dek_wrapping_params.is_none() {
            return Err(BackupError::Crypto(
                "wrapped_dek_b64 set but dek_wrapping_params absent".into(),
            ));
        }
        manifest.checksums = self.checksums;
        manifest.detached_signature_b64 = None;
        if let Some(key) = signer {
            key.sign_manifest(&mut manifest)?;
        }

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

        let mut header = tar::Header::new_gnu();
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();

        self.builder
            .append_data(&mut header, "manifest.json", manifest_bytes.as_slice())?;

        let encoder = self.builder.into_inner()?;
        encoder.finish()?;
        Ok(())
    }
}

pub type MemberVisitor<'a> = dyn FnMut(&str, &mut dyn Read) -> Result<(), BackupError> + 'a;

#[derive(Debug)]
pub struct ArchiveReader {
    pub manifest: BackupManifest,
    pub(super) source: ArchiveSource,
}

#[derive(Debug)]
pub(super) enum ArchiveSource {
    Path(PathBuf),
    Pinned(std::sync::Mutex<std::fs::File>),
}

struct PinnedRead<'a>(std::sync::MutexGuard<'a, std::fs::File>);

impl Read for PinnedRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl ArchiveSource {
    pub(super) fn reader(&self) -> Result<Box<dyn Read + '_>, BackupError> {
        match self {
            Self::Path(path) => Ok(Box::new(std::fs::File::open(path)?)),
            Self::Pinned(file) => {
                let mut guard = file
                    .lock()
                    .map_err(|_| std::io::Error::other("archive reader lock poisoned"))?;
                guard.seek(SeekFrom::Start(0))?;
                Ok(Box::new(PinnedRead(guard)))
            }
        }
    }
}

impl ArchiveReader {
    pub fn realms(&self) -> &[RealmManifest] {
        &self.manifest.realms
    }

    pub fn read_file(&self, archive_path: &str) -> Result<Option<Vec<u8>>, BackupError> {
        let decoder = zstd::Decoder::new(self.source.reader()?)?;
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.to_string_lossy().into_owned();
            if entry_path == archive_path {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    pub fn read_all_realm_files(
        &self,
        slug: &str,
    ) -> Result<HashMap<String, Vec<u8>>, BackupError> {
        let prefix = format!("realms/{slug}/");
        let decoder = zstd::Decoder::new(self.source.reader()?)?;
        let mut archive = tar::Archive::new(decoder);
        let mut out = HashMap::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.to_string_lossy().into_owned();
            if entry_path.starts_with(&prefix) {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                out.insert(entry_path, bytes);
            }
        }
        Ok(out)
    }

    pub fn visit_realm_members(
        &self,
        slug: &str,
        visit: &mut MemberVisitor<'_>,
    ) -> Result<(), BackupError> {
        let prefix = format!("realms/{slug}/");
        let decoder = zstd::Decoder::new(self.source.reader()?)?;
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.to_string_lossy().into_owned();
            if entry_path.starts_with(&prefix) {
                visit(&entry_path, &mut entry)?;
            }
        }
        Ok(())
    }

    pub fn visit_members_in_order(
        &self,
        paths: &[String],
        visit: &mut MemberVisitor<'_>,
    ) -> Result<(), BackupError> {
        let mut next = 0;
        while next < paths.len() {
            let start = next;
            let decoder = zstd::Decoder::new(self.source.reader()?)?;
            let mut archive = tar::Archive::new(decoder);
            for entry in archive.entries()? {
                let mut entry = entry?;
                if entry.path()?.to_string_lossy() == paths[next].as_str() {
                    visit(&paths[next], &mut entry)?;
                    next += 1;
                    if next == paths.len() {
                        break;
                    }
                }
            }
            if next == start {
                return Err(BackupError::MissingMembers {
                    count: 1,
                    paths: paths[next].clone(),
                });
            }
        }
        Ok(())
    }

    pub fn verify_checksums(&self) -> Result<usize, BackupError> {
        let decoder = zstd::Decoder::new(self.source.reader()?)?;
        let mut archive = tar::Archive::new(decoder);

        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.to_string_lossy().into_owned();

            if entry_path == "manifest.json" {
                continue;
            }

            let Some(expected) = self.manifest.checksums.get(&entry_path) else {
                return Err(BackupError::UnchecksummedMember { path: entry_path });
            };
            if !seen.insert(entry_path.clone()) {
                return Err(BackupError::DuplicateMember { path: entry_path });
            }
            let mut hashing = HashingReader::new(&mut entry);
            std::io::copy(&mut hashing, &mut std::io::sink())?;
            let actual = hashing.hex_digest();
            if actual != *expected {
                return Err(BackupError::ChecksumMismatch {
                    path: entry_path,
                    expected: expected.clone(),
                    actual,
                });
            }
        }

        let mut missing: Vec<&str> = self
            .manifest
            .checksums
            .keys()
            .filter(|path| !seen.contains(path.as_str()))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            missing.sort_unstable();
            return Err(BackupError::MissingMembers {
                count: missing.len(),
                paths: missing.join(", "),
            });
        }

        Ok(seen.len())
    }
}

fn read_manifest(path: &Path) -> Result<BackupManifest, BackupError> {
    manifest_from(std::fs::File::open(path)?)
}

fn manifest_from(source: impl Read) -> Result<BackupManifest, BackupError> {
    let decoder = zstd::Decoder::new(source)?;
    let mut archive = tar::Archive::new(decoder);

    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_path = entry.path()?.to_string_lossy().into_owned();
        if entry_path == "manifest.json" {
            let mut bytes = Vec::new();
            (&mut entry)
                .take(MANIFEST_LIMIT + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MANIFEST_LIMIT {
                return Err(BackupError::Engine(format!(
                    "manifest.json is larger than {MANIFEST_LIMIT} bytes"
                )));
            }
            let manifest: BackupManifest = serde_json::from_slice(&bytes)?;
            return Ok(manifest);
        }
    }
    Err(BackupError::ManifestNotFound)
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    count: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            count: 0,
        }
    }

    fn hex_digest(&self) -> String {
        hex_encode(self.hasher.clone().finalize())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}
