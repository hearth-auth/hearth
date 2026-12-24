use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use hex::encode as hex_encode;
use sha2::{Digest, Sha256};

use super::*;
use tempfile::NamedTempFile;

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(Sha256::digest(data))
}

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
            direct_grants_included: false,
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

    let encoder = zstd::Encoder::new(std::fs::File::create(path).expect("create"), 0).expect("enc");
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

fn write_tar(path: &std::path::Path, kind: tar::EntryType, name: &str, size: u64) {
    let file = std::fs::File::create(path).expect("create");
    let encoder = zstd::Encoder::new(file, 1).expect("encoder").auto_finish();
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_path(name).expect("path");
    header.set_size(size);
    header.set_cksum();
    builder
        .append(&header, std::io::Read::take(std::io::repeat(b' '), size))
        .expect("append");
    builder.finish().expect("finish");
}

#[test]
fn a_member_that_expands_past_its_limit_is_refused_before_it_is_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("bomb.hearth-backup");
    for (kind, name, size) in [
        (tar::EntryType::Regular, "manifest.json", 17 << 20),
        (tar::EntryType::GNULongName, "././@LongLink", 1 << 20),
        (tar::EntryType::GNULongLink, "././@LongLink", 1 << 20),
    ] {
        write_tar(&path, kind, name, size);
        let Err(err) = BackupArchive::open(&path) else {
            panic!("{name} ({kind:?}) of {size} bytes was accepted");
        };
        assert!(
            matches!(err, BackupError::MemberTooLarge { size: s, .. } if s == size),
            "{kind:?}: {err:?}"
        );
    }
}

#[test]
fn an_archive_with_a_pax_header_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pax.hearth-backup");
    for kind in [tar::EntryType::XHeader, tar::EntryType::XGlobalHeader] {
        write_tar(&path, kind, "pax", 16);
        let err = BackupArchive::open(&path).expect_err("a PAX header");
        assert!(matches!(err, BackupError::PaxHeader), "{kind:?}: {err:?}");
    }
}

#[test]
fn an_archive_whose_manifest_could_not_be_restored_is_not_written() {
    let writer =
        BackupArchive::create_in(tempfile::tempfile().expect("file"), false).expect("create");
    let mut manifest = BackupManifest::new(vec![], crate::core::Timestamp::from_micros(0));
    manifest.hearth_version = "v".repeat(17 << 20);
    let err = writer.finish(manifest).expect_err("too large");
    assert!(matches!(err, BackupError::TooManyRealms { .. }), "{err:?}");
}

#[test]
fn an_archive_that_asks_for_a_large_unpacking_buffer_is_refused() {
    let open = |window_log| {
        let mut encoder = zstd::Encoder::new(Vec::new(), 1).expect("encoder");
        encoder.window_log(window_log).expect("window");
        std::io::Write::write_all(&mut encoder, &[0; 1024]).expect("write");
        let mut file = tempfile::tempfile().expect("file");
        std::io::Write::write_all(&mut file, &encoder.finish().expect("finish")).expect("write");
        BackupArchive::from_file(file).expect_err("no manifest")
    };

    assert!(matches!(open(23), BackupError::ManifestNotFound));
    let err = open(24);
    assert!(
        matches!(&err, BackupError::Io(e) if e.to_string().contains("memory")),
        "{err:?}"
    );
}
