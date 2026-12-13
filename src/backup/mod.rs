mod encryption;
mod error;
mod export;
mod import;
pub mod marker;
mod online;
pub mod passphrase;
mod progress;
mod signature;
mod stream;
mod synced_writer;
mod types;

pub use encryption::{decrypt_archive, encrypt_archive};
pub use error::BackupError;
pub use export::{unwrap_dek, wrap_dek, BackupExporter, ExportOptions, SnapshotExporter};
pub use import::{
    BackupImporter, Conflict, EntityCounts, ImportOptions, ImportReport, RestoreMode,
};
pub use online::{
    stream_archive, ExportJob, ExportedArchive, OnlineBackup, RestoreJob, RestoreRefusal,
    RestoreRefusalKind,
};
pub use signature::{
    check_restore_signature, sign_archive, verify_manifest_signature, BackupSigningKey,
    SignatureCheck,
};
pub use stream::{
    decrypt_member, encrypt_member, DecryptReader, EncryptWriter, CHUNK_LEN as MEMBER_CHUNK_LEN,
};
pub use types::{
    BackupManifest, BackupRecord, DekWrappingParams, RealmManifest, RecordCounts, MANIFEST_VERSION,
};

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use hex::encode as hex_encode;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug)]
pub struct UnexportedFamily {
    pub family: &'static str,
    pub member: &'static str,
    pub consequence: &'static str,
}

pub const UNEXPORTED_FAMILIES: &[UnexportedFamily] = &[UnexportedFamily {
    family: "sessions",
    member: "sessions.ndjson",
    consequence: "every session — and so every session-bound access and refresh token and \
                      every SSO cookie — issued before the backup is dead after the restore, \
                      even though the signing key survives. DELIBERATE, and reaffirmed by \
                      OpenSpec 26.40: a session is per-node live state carrying a session \
                      version and a device binding, and a revocation recorded after the backup \
                      is not in the archive — so restoring sessions would resurrect exactly the \
                      sessions an operator revoked. A restore is a re-authentication event for \
                      users. It is NOT one for sessionless tokens (client_credentials, agent \
                      tokens): they carry no session, verify against the restored signing key, \
                      and stay valid until their exp (at most the configured access-token TTL). \
                      Revocations recorded before the backup (revoked JTIs, blocked DPoP keys, \
                      revoked AAT JTIs) are in the archive and are restored; one recorded after \
                      the backup is not, so re-revoke those tokens (or rotate the realm signing \
                      key) after restoring an older archive.",
}];

pub struct BackupArchive;

impl BackupArchive {
    pub fn create(path: &Path) -> Result<ArchiveWriter, BackupError> {
        let file = std::fs::File::create(path)?;
        let file = synced_writer::SyncedWriter::for_file(file)?;
        let encoder = zstd::Encoder::new(file, 0)?;
        let builder = tar::Builder::new(encoder);
        Ok(ArchiveWriter {
            builder,
            checksums: BTreeMap::new(),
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
}

impl ArchiveWriter {
    #[cfg(test)]
    fn unsynced(&self) -> u64 {
        self.builder.get_ref().get_ref().unsynced()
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
    source: ArchiveSource,
}

#[derive(Debug)]
enum ArchiveSource {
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
    fn reader(&self) -> Result<Box<dyn Read + '_>, BackupError> {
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
            seen.insert(entry_path);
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
            entry.read_to_end(&mut bytes)?;
            let manifest: BackupManifest = serde_json::from_slice(&bytes)?;
            return Ok(manifest);
        }
    }
    Err(BackupError::ManifestNotFound)
}

#[cfg(test)]
fn sha256_hex(data: &[u8]) -> String {
    hex_encode(Sha256::digest(data))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn sample_manifest() -> BackupManifest {
        BackupManifest {
            format_version: MANIFEST_VERSION,
            hearth_version: "0.1.0-test".to_string(),
            created_at: crate::core::Timestamp::from_micros(1_700_000_000_000_000),
            realms: vec![RealmManifest {
                realm_id: "realm_00000000-0000-0000-0000-000000000001".to_string(),
                slug: "test-realm".to_string(),
                record_counts: RecordCounts {
                    users: 2,
                    ..Default::default()
                },
                audit_chain_included: false,
            }],
            checksums: BTreeMap::new(),
            sections_encrypted: false,
            wrapped_dek_b64: None,
            dek_wrapping_params: None,
            detached_signature_b64: None,
            signing_key_dek_b64: None,
        }
    }

    fn incompressible(len: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn an_archive_is_synced_as_it_is_written() {
        use super::synced_writer::SYNC_WINDOW;
        let tmp = NamedTempFile::new().expect("tempfile");
        let mut writer = BackupArchive::create(tmp.path()).expect("create");
        let window = usize::try_from(SYNC_WINDOW).expect("window fits");
        let member = incompressible(3 * window + window / 2);
        let mut most = 0;
        for (i, piece) in member.chunks(window / 2).enumerate() {
            writer
                .add_file(&format!("realms/r/part{i}.bin"), piece)
                .expect("add");
            most = most.max(writer.unsynced());
        }
        assert!(
            most < SYNC_WINDOW,
            "the archive had {most} unsynced bytes; the window is {SYNC_WINDOW}"
        );
        writer.finish(sample_manifest()).expect("finish");
        let reader = BackupArchive::open(tmp.path()).expect("open");
        assert_eq!(reader.verify_checksums().expect("intact"), 7);
    }

    #[test]
    fn archive_write_read_roundtrip() {
        let tmp = NamedTempFile::new().expect("tempfile");
        let path = tmp.path();

        let realm_json = br#"{"realm_id":"realm_001","slug":"test-realm"}"#;
        let users_ndjson = b"{\"id\":\"user_1\"}\n{\"id\":\"user_2\"}\n";

        let mut writer = BackupArchive::create(path).expect("create");
        writer
            .add_file("realms/test-realm/realm.json", realm_json)
            .expect("add realm");
        writer
            .add_file("realms/test-realm/users.ndjson", users_ndjson)
            .expect("add users");
        writer.finish(sample_manifest()).expect("finish");

        let reader = BackupArchive::open(path).expect("open");
        assert_eq!(reader.manifest.format_version, MANIFEST_VERSION);
        assert_eq!(reader.realms().len(), 1);
        assert_eq!(reader.realms()[0].slug, "test-realm");
        assert_eq!(reader.manifest.checksums.len(), 2);
        assert!(reader
            .manifest
            .checksums
            .contains_key("realms/test-realm/realm.json"));
        assert!(reader
            .manifest
            .checksums
            .contains_key("realms/test-realm/users.ndjson"));
    }

    #[test]
    fn archive_checksum_verification_passes() {
        let tmp = NamedTempFile::new().expect("tempfile");
        let path = tmp.path();

        let mut writer = BackupArchive::create(path).expect("create");
        writer
            .add_file("realms/test-realm/users.ndjson", b"hello\n")
            .expect("add");
        writer.finish(sample_manifest()).expect("finish");

        let reader = BackupArchive::open(path).expect("open");
        reader.verify_checksums().expect("checksums valid");
    }

    fn repack<F>(src: &Path, dst: &Path, transform: F)
    where
        F: Fn(&str, Vec<u8>) -> Option<Vec<u8>>,
    {
        let decoder = zstd::Decoder::new(std::fs::File::open(src).expect("open src")).expect("dec");
        let mut archive = tar::Archive::new(decoder);
        let encoder =
            zstd::Encoder::new(std::fs::File::create(dst).expect("create dst"), 0).expect("enc");
        let mut builder = tar::Builder::new(encoder);
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).expect("read");
            let Some(bytes) = transform(&path, bytes) else {
                continue;
            };
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &path, bytes.as_slice())
                .expect("append");
        }
        builder
            .into_inner()
            .expect("into_inner")
            .finish()
            .expect("finish");
    }

    fn append_member(path: &Path, name: &str, bytes: &[u8]) {
        let mut all: Vec<(String, Vec<u8>)> = Vec::new();
        let decoder = zstd::Decoder::new(std::fs::File::open(path).expect("open")).expect("dec");
        for entry in tar::Archive::new(decoder).entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let p = entry.path().expect("path").to_string_lossy().into_owned();
            let mut b = Vec::new();
            entry.read_to_end(&mut b).expect("read");
            all.push((p, b));
        }
        all.push((name.to_string(), bytes.to_vec()));

        let encoder =
            zstd::Encoder::new(std::fs::File::create(path).expect("create"), 0).expect("enc");
        let mut builder = tar::Builder::new(encoder);
        for (p, b) in all {
            let mut header = tar::Header::new_gnu();
            header.set_size(b.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &p, b.as_slice())
                .expect("append");
        }
        builder
            .into_inner()
            .expect("into_inner")
            .finish()
            .expect("finish");
    }

    fn two_member_archive(path: &Path) {
        let mut writer = BackupArchive::create(path).expect("create");
        writer
            .add_file("realms/test-realm/realm.json", b"{\"slug\":\"test-realm\"}")
            .expect("add realm");
        writer
            .add_file("realms/test-realm/users.ndjson", b"{\"id\":\"user_1\"}\n")
            .expect("add users");
        writer.finish(sample_manifest()).expect("finish");
    }

    #[test]
    fn verify_rejects_an_archive_missing_a_file_the_manifest_lists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = dir.path().join("good.hearth-backup");
        let elided = dir.path().join("elided.hearth-backup");
        two_member_archive(&good);

        let verified = BackupArchive::open(&good)
            .expect("open good")
            .verify_checksums()
            .expect("the control archive must verify");
        assert_eq!(verified, 2, "both members must be read and verified");

        repack(&good, &elided, |path, bytes| {
            if path == "realms/test-realm/users.ndjson" {
                None
            } else {
                Some(bytes)
            }
        });

        let err = BackupArchive::open(&elided)
            .expect("open elided")
            .verify_checksums()
            .expect_err("a deleted member must be an integrity failure");
        let msg = err.to_string();
        assert!(
            msg.contains("users.ndjson"),
            "the error must name the missing file; got: {msg}"
        );
        assert!(
            matches!(err, BackupError::MissingMembers { count: 1, .. }),
            "got: {err:?}"
        );
    }

    #[test]
    fn verify_rejects_an_archive_member_the_manifest_does_not_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = dir.path().join("good.hearth-backup");
        let padded = dir.path().join("padded.hearth-backup");
        two_member_archive(&good);

        std::fs::copy(&good, &padded).expect("copy");
        append_member(
            &padded,
            "realms/test-realm/smuggled.ndjson",
            b"{\"id\":\"user_evil\"}\n",
        );

        let err = BackupArchive::open(&padded)
            .expect("open padded")
            .verify_checksums()
            .expect_err("an unlisted member must be an integrity failure");
        assert!(
            matches!(err, BackupError::UnchecksummedMember { ref path } if path.contains("smuggled")),
            "got: {err:?}"
        );
    }

    #[test]
    fn unexported_families_are_really_unexported() {
        for family in UNEXPORTED_FAMILIES {
            assert!(
                !import::RECOGNIZED_MEMBERS.contains(&family.member),
                "'{}' is now an archive member, so `{}` no longer belongs in \
                 UNEXPORTED_FAMILIES — the CLI is warning operators about data the \
                 archive does carry",
                family.member,
                family.family
            );
            assert!(
                !family.consequence.is_empty() && !family.family.is_empty(),
                "every row must say what a restore loses"
            );
        }
        assert!(
            !UNEXPORTED_FAMILIES.is_empty(),
            "an empty list must mean every family round-trips, not that the list was \
             quietly emptied"
        );
    }

    #[test]
    fn sha256_hex_is_stable() {
        let digest = sha256_hex(b"");
        assert_eq!(
            digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn open_empty_archive_returns_manifest_not_found() {
        let tmp = NamedTempFile::new().expect("tempfile");
        let path = tmp.path();

        let file = std::fs::File::create(path).expect("create");
        let encoder = zstd::Encoder::new(file, 0).expect("encoder");
        let builder = tar::Builder::new(encoder);
        let enc = builder.into_inner().expect("into_inner");
        enc.finish().expect("finish encoder");

        let err = BackupArchive::open(path).expect_err("should fail");
        assert!(matches!(err, BackupError::ManifestNotFound));
    }

    fn write_one_member(path: &Path, users: &[u8]) {
        let mut writer = BackupArchive::create(path).expect("create");
        writer
            .add_file("realms/test-realm/users.ndjson", users)
            .expect("add");
        writer.finish(sample_manifest()).expect("finish");
    }

    #[test]
    fn private_copy_is_unaffected_by_later_changes_to_the_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a.hearth-backup");
        write_one_member(&path, b"{\"id\":\"original\"}\n");

        let reader = BackupArchive::open_private_copy(&path).expect("open copy");

        write_one_member(&path, b"{\"id\":\"swapped\"}\n");
        assert_eq!(reader.verify_checksums().expect("copy intact"), 1);
        let files = reader
            .read_all_realm_files("test-realm")
            .expect("read copy");
        assert_eq!(
            files
                .get("realms/test-realm/users.ndjson")
                .map(Vec::as_slice),
            Some(&b"{\"id\":\"original\"}\n"[..]),
            "reads must come from the bytes that were opened, not the path"
        );

        std::fs::remove_file(&path).expect("remove source");
        assert_eq!(
            reader
                .read_file("realms/test-realm/users.ndjson")
                .expect("read")
                .as_deref(),
            Some(&b"{\"id\":\"original\"}\n"[..])
        );
    }
}
