use super::*;
use tempfile::TempDir;

use crate::audit::EmbeddedAuditEngine;
use crate::backup::encrypt_member;
use crate::backup::{
    wrap_dek, BackupArchive, BackupExporter, BackupManifest, RealmManifest, RecordCounts,
};
use crate::core::{Clock, FakeClock, SystemClock, Timestamp};
use crate::identity::{EmbeddedIdentityEngine, IdentityConfig};
use crate::rbac::EmbeddedRbacEngine;
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

mod archive_checks;
mod clients;
mod large_members;
mod modes;
mod realm_state;
mod round_trip;
mod users;

struct TestRig {
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    audit: Arc<dyn AuditEngine>,
    webhooks: Arc<dyn WebhookEngine>,
    storage: Arc<EmbeddedStorageEngine>,
    _dir: TempDir,
}

fn make_rig() -> TestRig {
    make_rig_with(
        crate::storage::wal::SyncMode::None,
        IdentityConfig::default(),
    )
}

fn make_durable_rig() -> TestRig {
    make_rig_with(
        crate::storage::wal::SyncMode::EveryWrite,
        IdentityConfig::default(),
    )
}

fn make_rig_with(
    sync_mode: crate::storage::wal::SyncMode,
    identity_config: IdentityConfig,
) -> TestRig {
    make_rig_over(sync_mode, identity_config, |storage| storage)
}

fn make_rig_over(
    sync_mode: crate::storage::wal::SyncMode,
    identity_config: IdentityConfig,
    wrap: impl FnOnce(Arc<EmbeddedStorageEngine>) -> Arc<dyn StorageEngine>,
) -> TestRig {
    let dir = TempDir::new().expect("tmpdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = sync_mode;
    let embedded = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let storage = wrap(Arc::clone(&embedded));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let webhooks = Arc::new(crate::webhook::EmbeddedWebhookEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn WebhookEngine>;
    TestRig {
        identity,
        rbac,
        audit,
        webhooks,
        storage: embedded,
        _dir: dir,
    }
}

fn test_passphrase() -> SecretString {
    SecretString::new("hearth-import-test-passphrase".into())
}

fn opts_with_passphrase() -> ImportOptions {
    ImportOptions {
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    }
}

fn make_test_archive(tmp: &TempDir, slug: &str, realm_uuid: &str) -> std::path::PathBuf {
    make_test_archive_with(tmp, slug, realm_uuid, &[])
}

fn make_test_archive_with(
    tmp: &TempDir,
    slug: &str,
    realm_uuid: &str,
    extra: &[(&str, &str)],
) -> std::path::PathBuf {
    make_test_archive_raw(tmp, slug, realm_uuid, extra, &[])
}

fn make_test_archive_raw(
    tmp: &TempDir,
    slug: &str,
    realm_uuid: &str,
    extra: &[(&str, &str)],
    raw: &[(&str, &[u8])],
) -> std::path::PathBuf {
    let user1_json = serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "email": "alice@example.com",
        "display_name": "Alice",
        "first_name": "Alice",
        "last_name": "",
        "status": "Active",
        "created_at": 0,
        "updated_at": 0
    });
    let user2_json = serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000002",
        "email": "bob@example.com",
        "display_name": "Bob",
        "first_name": "Bob",
        "last_name": "",
        "status": "Active",
        "created_at": 0,
        "updated_at": 0
    });
    let users_ndjson = format!(
        "{}\n{}\n",
        serde_json::to_string(&user1_json).expect("serialize user1"),
        serde_json::to_string(&user2_json).expect("serialize user2")
    );
    make_archive(tmp, slug, realm_uuid, &users_ndjson, extra, raw)
}

fn numbered_user_line(i: u32) -> String {
    let user = serde_json::json!({
        "id": format!("00000000-0000-0000-0001-{i:012}"),
        "email": format!("user{i:05}@example.com"),
        "display_name": format!("User {i}"),
        "first_name": "User",
        "last_name": "",
        "status": "Active",
        "created_at": 0,
        "updated_at": 0
    });
    serde_json::to_string(&user).expect("serialize user")
}

fn make_archive(
    tmp: &TempDir,
    slug: &str,
    realm_uuid: &str,
    users_ndjson: &str,
    extra: &[(&str, &str)],
    raw: &[(&str, &[u8])],
) -> std::path::PathBuf {
    let realm_json = serde_json::json!({
        "id": realm_uuid,
        "name": slug,
        "status": "Active",
        "config": {},
        "created_at": 0,
        "updated_at": 0
    });
    make_archive_of(tmp, slug, &realm_json, users_ndjson, extra, raw)
}

fn make_archive_of(
    tmp: &TempDir,
    slug: &str,
    realm_json: &serde_json::Value,
    users_ndjson: &str,
    extra: &[(&str, &str)],
    raw: &[(&str, &[u8])],
) -> std::path::PathBuf {
    let archive_path = tmp.path().join("test.hearth-backup");
    let realm_uuid = realm_json["id"].as_str().expect("realm id");
    let realm_bytes = serde_json::to_vec(realm_json).expect("serialize realm");
    let users_bytes = users_ndjson.as_bytes();

    let dek = BackupExporter::generate_dek().expect("generate DEK");
    let passphrase = test_passphrase();
    let (wrapped_dek_b64, dek_wrapping_params) = wrap_dek(&dek, &passphrase).expect("wrap DEK");

    let realm_encrypted = encrypt_member(&format!("realms/{slug}/realm.json"), &realm_bytes, &dek)
        .expect("encrypt realm");
    let users_encrypted = encrypt_member(&format!("realms/{slug}/users.ndjson"), users_bytes, &dek)
        .expect("encrypt users");

    let realm_id_str = format!("realm_{realm_uuid}");
    let mut manifest = BackupManifest {
        format_version: crate::backup::MANIFEST_VERSION,
        hearth_version: "0.0.0-test".to_string(),
        created_at: Timestamp::from_micros(0),
        realms: vec![RealmManifest {
            realm_id: realm_id_str,
            slug: slug.to_string(),
            record_counts: RecordCounts {
                users: users_ndjson
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count() as u64,
                ..Default::default()
            },
            audit_chain_included: false,
            direct_grants_included: false,
        }],
        checksums: std::collections::BTreeMap::new(),
        sections_encrypted: true,
        wrapped_dek_b64: Some(wrapped_dek_b64),
        signing_key_dek_b64: None,
        dek_wrapping_params: Some(dek_wrapping_params),
        detached_signature_b64: None,
    };

    let mut writer = BackupArchive::create(&archive_path).expect("create archive");
    writer
        .add_file(&format!("realms/{slug}/realm.json"), &realm_encrypted)
        .expect("add realm.json");
    writer
        .add_file(&format!("realms/{slug}/users.ndjson"), &users_encrypted)
        .expect("add users.ndjson");
    for (member, plaintext) in extra {
        let path = format!("realms/{slug}/{member}");
        let encrypted = encrypt_member(&path, plaintext.as_bytes(), &dek).expect("encrypt member");
        writer.forget_member(&path);
        writer.add_file(&path, &encrypted).expect("add member");
    }
    for (member, bytes) in raw {
        writer
            .add_file(&format!("realms/{slug}/{member}"), bytes)
            .expect("add raw member");
    }
    manifest.checksums = std::collections::BTreeMap::new();
    writer.finish(manifest).expect("finish archive");
    archive_path
}

fn importer(rig: &TestRig) -> BackupImporter {
    BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    )
}
