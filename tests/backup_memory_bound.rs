use hearth_test_support::common;
use std::collections::BTreeMap;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hearth::audit::{AuditAction, CreateAuditEvent};
use hearth::backup::{
    BackupArchive, BackupExporter, BackupImporter, BackupManifest, ExportOptions, ImportOptions,
    ImportReport,
};
use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{CleartextPassword, CreateUserRequest};
use secrecy::SecretString;

struct PeakAllocator;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

fn note(delta: i64) {
    if MEASURING.try_with(Cell::get).unwrap_or(false) {
        let _ = LIVE.try_with(|live| {
            let now = live.get() + delta;
            live.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }
}

const DEK_KDF_BYTES: usize = 64 * 1024 * 1024;

fn bytes(n: usize) -> i64 {
    if n == DEK_KDF_BYTES {
        0
    } else {
        i64::try_from(n).expect("byte count fits i64")
    }
}

// SAFETY: each method passes its arguments unchanged to `System`. The counting around the
// call reads only atomics and const thread-locals, which do not allocate.
unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(-bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(bytes(new_size) - bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

fn peak_heap_during<T>(f: impl FnOnce() -> T) -> (T, i64) {
    LIVE.with(|live| live.set(0));
    PEAK.with(|peak| peak.set(0));
    MEASURING.with(|m| m.set(true));
    let out = f();
    MEASURING.with(|m| m.set(false));
    (out, PEAK.with(Cell::get))
}

const SMALL: usize = 500;
const LARGE: usize = 4_000;
const GROWTH_BUDGET_BYTES: i64 = 256 * 1024;
const EXPORT_BUDGET_BYTES: i64 = 2 * 1024 * 1024;

fn realm_with_users(h: &common::TestHarness, users: usize) -> RealmId {
    let realm = h.create_realm();
    let password = CleartextPassword::from_string("Sup3rS3cret!".to_string());
    for i in 0..users {
        let user = h
            .identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("user-{i}@memory-bound.example"),
                    display_name: format!("Memory Bound User {i}"),
                    first_name: "Memory".into(),
                    last_name: "Bound".into(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
        h.identity()
            .set_password(&realm, user.id(), &password)
            .expect("set password");
    }
    realm
}

fn export_peak(h: &common::TestHarness, realm: &RealmId) -> (i64, u64) {
    let exporter = BackupExporter::new(
        h.identity_arc(),
        h.audit_arc(),
        h.rbac_arc(),
        h.webhooks_arc(),
    )
    .snapshot()
    .expect("snapshot");
    let dek = BackupExporter::generate_dek().expect("generate DEK");
    let archive = tempfile::NamedTempFile::new().expect("tempfile");
    let mut writer = BackupArchive::create(archive.path()).expect("create archive");

    let (manifest, peak) = peak_heap_during(|| {
        let realm_manifest = exporter
            .export_realm(realm, &mut writer, &ExportOptions::default(), &dek)
            .expect("export realm");
        writer
            .finish(BackupManifest::new(
                vec![realm_manifest.clone()],
                SystemClock.now(),
            ))
            .expect("finish archive");
        realm_manifest
    });

    let reader = BackupArchive::open(archive.path()).expect("open archive");
    reader.verify_checksums().expect("the archive verifies");
    (peak, manifest.record_counts.users)
}

const MANIFEST_BUDGET_BYTES: i64 = 48 * 1024 * 1024;

fn archive_with_manifest(before: &str, repeated: &str, after: &str, bytes: usize) -> Vec<u8> {
    let encoder = zstd::Encoder::new(Vec::new(), 1).expect("encoder");
    let mut text = before.to_string();
    let mut entry = 0_u32;
    while text.len() + repeated.len() + after.len() + 16 < bytes {
        text.push_str(&repeated.replace("{n}", &entry.to_string()));
        text.push(',');
        entry += 1;
    }
    text.pop();
    text.push_str(after);
    let mut header = tar::Header::new_gnu();
    header.set_size(text.len() as u64);
    header.set_cksum();
    let mut tar = tar::Builder::new(encoder);
    tar.append_data(&mut header, "manifest.json", text.as_bytes())
        .expect("append");
    tar.into_inner()
        .and_then(zstd::Encoder::finish)
        .expect("finish")
}

#[test]
fn a_small_archive_cannot_make_its_manifest_fill_the_memory() {
    const FULL: usize = 16 * 1024 * 1024;
    const OLD_LIMIT: usize = 64 * 1024 * 1024;
    let head = r#"{"format_version":4,"hearth_version":"4","created_at":0,"#;
    let checksums = format!(r#"{head}"realms":[],"checksums":{{"#);
    let realms = format!(r#"{head}"checksums":{{}},"realms":["#);
    let checksum = format!(r#""{{n}}":"{}""#, "a".repeat(64));
    let counts = r#"{"users":0,"credentials":0,"mfa_factors":0,"clients":0,"roles":0,"permissions":0,"groups":0,"group_memberships":0,"assignments":0,"organizations":0,"scopes":0,"audit_events":0}"#;
    let realm = format!(r#"{{"realm_id":"{{n}}","slug":"","record_counts":{counts}}}"#);
    for (name, before, repeated, after, bytes) in [
        (
            "junk checksums",
            &checksums,
            r#""{n}":"""#,
            "}}",
            OLD_LIMIT - 64,
        ),
        (
            "junk checksums that fit",
            &checksums,
            r#""{n}":"""#,
            "}}",
            FULL,
        ),
        ("checksums", &checksums, checksum.as_str(), "}}", FULL),
        ("realms", &realms, realm.as_str(), "]}", FULL),
    ] {
        let archive = archive_with_manifest(before, repeated, after, bytes);
        let mut file = tempfile::tempfile().expect("file");
        std::io::Write::write_all(&mut file, &archive).expect("write");
        let (opened, peak) = peak_heap_during(|| BackupArchive::from_file(file));
        assert!(
            peak < MANIFEST_BUDGET_BYTES,
            "{name}: {} KB of archive took {peak} bytes of memory",
            archive.len() / 1024
        );
        assert_eq!(
            opened.is_err(),
            name.starts_with("junk"),
            "{name}: {opened:?}"
        );
    }
}

const RESTORE_GROWTH_BUDGET_BYTES: i64 = 256 * 1024;
const RESTORE_BUDGET_BYTES: i64 = 4 * 1024 * 1024;

fn passphrase() -> SecretString {
    SecretString::new("memory-bound-restore-passphrase".into())
}

fn export_for_restore(h: &common::TestHarness, realm: &RealmId) -> tempfile::NamedTempFile {
    let exporter = BackupExporter::new(
        h.identity_arc(),
        h.audit_arc(),
        h.rbac_arc(),
        h.webhooks_arc(),
    )
    .snapshot()
    .expect("snapshot");
    let dek = BackupExporter::generate_dek().expect("generate DEK");
    let archive = tempfile::NamedTempFile::new().expect("tempfile");
    let mut writer = BackupArchive::create(archive.path()).expect("create archive");
    let opts = ExportOptions {
        include_audit: true,
        ..ExportOptions::default()
    };
    let realm_manifest = exporter
        .export_realm(realm, &mut writer, &opts, &dek)
        .expect("export realm");
    assert!(
        realm_manifest.record_counts.audit_events > 0,
        "the archive carries audit events, so the restore imports them"
    );
    let (wrapped, params) = BackupExporter::wrap_dek(&dek, &passphrase()).expect("wrap DEK");
    let mut manifest = BackupManifest::new(vec![realm_manifest], SystemClock.now());
    manifest.sections_encrypted = true;
    manifest.wrapped_dek_b64 = Some(wrapped);
    manifest.dek_wrapping_params = Some(params);
    writer.finish(manifest).expect("finish archive");
    archive
}

const STORE_BUFFER_BYTES: usize = 64 * 1024;
const STORE_HOT_TIER_ENTRIES: usize = 256;

async fn empty_target() -> common::TestHarness {
    target_that_flushes_at(STORE_BUFFER_BYTES).await
}

async fn target_that_flushes_at(flush_bytes: usize) -> common::TestHarness {
    common::TestHarness::in_process_with_storage(|config| {
        config.set_memtable_flush_bytes(flush_bytes);
        config.set_hot_tier_capacity(STORE_HOT_TIER_ENTRIES);
        config.block_cache_bytes = STORE_BUFFER_BYTES;
    })
    .await
    .expect("target harness")
}

fn restore_into(
    target: &common::TestHarness,
    archive: &tempfile::NamedTempFile,
) -> (ImportReport, i64) {
    let importer = BackupImporter::new(
        target.identity_arc(),
        target.rbac_arc(),
        target.audit_arc(),
        target.webhooks_arc(),
    );
    let reader = BackupArchive::open_private_copy(archive.path()).expect("open archive");
    reader.verify_checksums().expect("the archive verifies");
    let slug = reader.realms()[0].slug.clone();
    let opts = ImportOptions {
        dek_passphrase: Some(passphrase()),
        ..ImportOptions::default()
    };

    peak_heap_during(|| {
        importer
            .import_realm(&slug, &reader, &opts)
            .expect("restore")
    })
}

async fn restore_peak(archive: &tempfile::NamedTempFile, realm: &RealmId, users: usize) -> i64 {
    let target = empty_target().await;
    let (report, peak) = restore_into(&target, archive);

    assert_eq!(report.users.created, users as u64, "every user is restored");
    assert_eq!(report.users.errored, 0, "no user fails");
    assert!(report.audit_chain_verified, "the audit chain is checked");
    assert!(
        report.audit_events.created > 0,
        "the audit events are restored"
    );
    assert_eq!(report.audit_events.errored, 0, "no audit event fails");
    let password = CleartextPassword::from_string("Sup3rS3cret!".to_string());
    for i in [0, users / 2, users - 1] {
        let user = target
            .identity()
            .get_user_by_email(realm, &format!("user-{i}@memory-bound.example"))
            .expect("look up user")
            .expect("the user is restored");
        assert!(
            target
                .identity()
                .verify_password(realm, user.id(), &password)
                .expect("the user has its credential"),
            "user {i} keeps its own password"
        );
    }
    peak
}

#[tokio::test]
async fn the_heap_of_a_backup_does_not_grow_with_the_number_of_users() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let small = realm_with_users(&harness, SMALL);
    let large = realm_with_users(&harness, LARGE);

    let (small_peak, small_users) = export_peak(&harness, &small);
    let (large_peak, large_users) = export_peak(&harness, &large);

    assert_eq!(small_users, SMALL as u64, "every user of the small realm");
    assert_eq!(large_users, LARGE as u64, "every user of the large realm");
    assert!(
        large_peak - small_peak <= GROWTH_BUDGET_BYTES,
        "the export of {LARGE} users held {large_peak} bytes of heap at its peak and the \
         export of {SMALL} users {small_peak} bytes: the heap grows with the users \
         (budget for the difference {GROWTH_BUDGET_BYTES})"
    );
    assert!(
        large_peak <= EXPORT_BUDGET_BYTES,
        "the export of {LARGE} users held {large_peak} bytes of heap at its peak \
         (budget {EXPORT_BUDGET_BYTES})"
    );
}

#[tokio::test]
async fn the_heap_of_a_restore_does_not_grow_with_the_number_of_users() {
    let source = common::TestHarness::in_process().await.expect("harness");
    let small = realm_with_users(&source, SMALL);
    let large = realm_with_users(&source, LARGE);
    let small_archive = export_for_restore(&source, &small);
    let large_archive = export_for_restore(&source, &large);

    let small_peak = restore_peak(&small_archive, &small, SMALL).await;
    let large_peak = restore_peak(&large_archive, &large, LARGE).await;

    assert!(
        large_peak - small_peak <= RESTORE_GROWTH_BUDGET_BYTES,
        "the restore of {LARGE} users held {large_peak} bytes of heap at its peak and the \
         restore of {SMALL} users {small_peak} bytes: the heap grows with the users \
         (budget for the difference {RESTORE_GROWTH_BUDGET_BYTES})"
    );
    assert!(
        large_peak <= RESTORE_BUDGET_BYTES,
        "the restore of {LARGE} users held {large_peak} bytes of heap at its peak \
         (budget {RESTORE_BUDGET_BYTES})"
    );
}

const HELD_AUDIT_EVENTS: usize = 30_000;
const ONE_FLUSH_HOLDS_ALL: usize = 256 * 1024 * 1024;
const HELD_GROWTH_BUDGET_BYTES: i64 = 512 * 1024;

fn add_users(harness: &common::TestHarness, realm: &RealmId, users: std::ops::Range<usize>) {
    for i in users {
        let user = CreateUserRequest {
            email: format!("held-{i}@memory-bound.example"),
            display_name: "Held".to_string(),
            ..CreateUserRequest::default()
        };
        harness.identity().create_user(realm, &user).expect("user");
    }
}

#[tokio::test]
async fn the_heap_of_a_restore_does_not_grow_with_what_the_target_holds() {
    let target = target_that_flushes_at(ONE_FLUSH_HOLDS_ALL).await;
    let realm = target.create_realm();
    add_users(&target, &realm, 0..SMALL);
    let archive = export_for_restore(&target, &realm);

    let (before, small_peak) = restore_into(&target, &archive);

    add_users(&target, &realm, SMALL..LARGE);
    for _ in 0..HELD_AUDIT_EVENTS {
        let event = CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserUpdated,
            resource_type: "user".to_string(),
            resource_id: "held".to_string(),
            metadata: None,
        };
        target.audit().append(&event).expect("append");
    }
    let (after, large_peak) = restore_into(&target, &archive);

    for report in [before, after] {
        assert_eq!(
            (report.users.created, report.users.skipped),
            (0, SMALL as u64),
            "every user of the archive is there"
        );
        assert_eq!(report.audit_events.created, 0, "every event is there");
        assert!(report.audit_events.skipped > 0, "the archive has events");
    }
    assert!(
        large_peak - small_peak <= HELD_GROWTH_BUDGET_BYTES,
        "the restore held {small_peak} bytes of heap at its peak with {SMALL} users in the \
         target, and {large_peak} bytes with {LARGE} users and {HELD_AUDIT_EVENTS} more audit \
         events (budget for the difference {HELD_GROWTH_BUDGET_BYTES})"
    );
}
