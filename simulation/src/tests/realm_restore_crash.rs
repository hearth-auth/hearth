use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::backup::{
    wrap_dek, BackupArchive, BackupError, BackupExporter, BackupImporter, BackupManifest,
    ExportOptions, ImportOptions, RestoreMode,
};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    ImportRecords, MfaFactorExport, RealmStatus, RevocationExport, UpdateRealmRequest,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, Fs, RealFs, StorageConfig, StorageEngine};
use hearth::webhook::{EmbeddedWebhookEngine, WebhookEngine};

use crate::FaultFs;

struct Node {
    storage: Arc<dyn StorageEngine>,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    rbac: Arc<dyn RbacEngine>,
    webhooks: Arc<dyn WebhookEngine>,
}

fn open(dir: &Path, fs: Arc<dyn Fs>) -> Node {
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open_with_fs(StorageConfig::dev(dir.to_path_buf()), fs)
            .expect("open"),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    Node {
        identity: Arc::new(
            EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock),
                IdentityConfig::default(),
                Arc::clone(&audit),
            )
            .expect("identity"),
        ),
        rbac: Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )),
        webhooks: Arc::new(EmbeddedWebhookEngine::new(Arc::clone(&storage), clock)),
        audit,
        storage,
    }
}

fn passphrase() -> secrecy::SecretString {
    secrecy::SecretString::new("restore-crash-passphrase".to_string())
}

fn realm_with_a_second_factor(node: &Node) -> RealmId {
    let realm = node
        .identity
        .create_realm(&CreateRealmRequest {
            name: "restored".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = node
        .identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                first_name: "Ada".to_string(),
                last_name: String::new(),
                attributes: std::collections::BTreeMap::default(),
            },
        )
        .expect("user");
    let factor: MfaFactorExport = serde_json::from_value(serde_json::json!({
        "kind": "totp",
        "user_id": user.id(),
        "state": {
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "enabled": true,
            "recovery_code_hashes": [],
            "last_used_step": null,
            "enabled_at": 1
        }
    }))
    .expect("factor");
    let revocation = RevocationExport::Jti {
        jti: "revoked-before-the-backup".to_string(),
        exp: Some(i64::MAX / 2),
    };
    for records in [
        ImportRecords::MfaFactors(&[factor]),
        ImportRecords::Revocations(&[revocation]),
    ] {
        for result in node.identity.import_records(&realm, records, false) {
            result.expect("record");
        }
    }
    realm
}

fn archive_of(node: &Node, realm: &RealmId, path: &Path) -> String {
    let dek = BackupExporter::generate_dek().expect("dek");
    let mut writer = BackupArchive::create(path).expect("create");
    let exported = BackupExporter::new(
        Arc::clone(&node.identity),
        Arc::clone(&node.audit),
        Arc::clone(&node.rbac),
        Arc::clone(&node.webhooks),
    )
    .snapshot()
    .expect("snapshot")
    .export_realm(realm, &mut writer, &ExportOptions::default(), &dek)
    .expect("export");
    let slug = exported.slug.clone();
    let (wrapped, params) = wrap_dek(&dek, &passphrase()).expect("wrap");
    let mut manifest = BackupManifest::new(vec![exported], SystemClock.now());
    manifest.sections_encrypted = true;
    manifest.wrapped_dek_b64 = Some(wrapped);
    manifest.dek_wrapping_params = Some(params);
    writer.finish(manifest).expect("finish");
    slug
}

fn restore(node: &Node, slug: &str, path: &Path) -> Result<(), BackupError> {
    let importer = BackupImporter::new(
        Arc::clone(&node.identity),
        Arc::clone(&node.rbac),
        Arc::clone(&node.audit),
        Arc::clone(&node.webhooks),
    );
    importer
        .import_realm(
            slug,
            &BackupArchive::open(path).expect("archive"),
            &ImportOptions {
                mode: RestoreMode::Skip,
                dek_passphrase: Some(passphrase()),
                ..ImportOptions::default()
            },
        )
        .map(|_| ())
}

fn row_keys(node: &Node, realm: &RealmId) -> BTreeSet<Vec<u8>> {
    node.storage
        .scan(realm, &[], &[0xFF; 256])
        .expect("scan")
        .into_iter()
        .map(|row| row.key)
        .filter(|key| !key.starts_with(b"audit:") && !key.starts_with(b"usr:srch:ob:"))
        .collect()
}

fn status(node: &Node, realm: &RealmId) -> Option<RealmStatus> {
    node.identity
        .get_realm(realm)
        .expect("get realm")
        .map(|realm| realm.status())
}

#[test]
fn simulation_a_restore_killed_at_any_point_leaves_the_realm_closed_until_it_is_complete() {
    let source_dir = tempfile::tempdir().expect("tempdir");
    let source = open(source_dir.path(), Arc::new(RealFs));
    let realm = realm_with_a_second_factor(&source);
    let archive = source_dir.path().join("realm.hearth-backup");
    let slug = archive_of(&source, &realm, &archive);

    let whole_dir = tempfile::tempdir().expect("tempdir");
    let whole = open(whole_dir.path(), Arc::new(RealFs));
    restore(&whole, &slug, &archive).expect("restore");
    let complete = row_keys(&whole, &realm);
    assert_eq!(status(&whole, &realm), Some(RealmStatus::Active));

    let mut closed = 0;
    for ops in 0u64.. {
        assert!(ops < 1_000, "the restore never finished");
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = Arc::new(FaultFs::new());
        let node = open(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        fs.config.kill_after_ops(ops);
        let finished = restore(&node, &slug, &archive).is_ok();
        let killed = fs.config.killed();
        drop(node);

        let node = open(dir.path(), Arc::new(RealFs));
        match status(&node, &realm) {
            None => assert!(!finished, "after {ops} changes: the realm is lost"),
            Some(RealmStatus::Suspended) => closed += 1,
            Some(RealmStatus::Active) => assert_eq!(
                row_keys(&node, &realm),
                complete,
                "after {ops} changes: the realm is open without all its rows"
            ),
            other => panic!("after {ops} changes: {other:?}"),
        }
        restore(&node, &slug, &archive).expect("restore again");
        assert_eq!(status(&node, &realm), Some(RealmStatus::Active));
        assert_eq!(row_keys(&node, &realm), complete, "after {ops} changes");
        if !killed {
            break;
        }
    }
    assert!(
        closed > 3,
        "the kill must land inside the restore: {closed}"
    );
}

#[test]
fn simulation_a_realm_delete_killed_at_any_point_can_be_finished() {
    let mut unfinished = 0;
    for ops in 0u64.. {
        assert!(ops < 1_000, "the delete never finished");
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = Arc::new(FaultFs::new());
        let node = open(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let realm = realm_with_a_second_factor(&node);
        node.identity
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Archived),
                    ..Default::default()
                },
            )
            .expect("archive");
        fs.config.kill_after_ops(ops);
        let _ = node.identity.delete_realm(&realm);
        let killed = fs.config.killed();
        drop(node);

        let node = open(dir.path(), Arc::new(RealFs));
        let left = |node: &Node| {
            node.storage
                .scan(&realm, &[], &[0xFF; 256])
                .expect("scan")
                .len()
        };
        match status(&node, &realm) {
            None => {}
            Some(RealmStatus::Archived | RealmStatus::DeletingInProgress) => {
                unfinished += 1;
                node.identity.delete_realm(&realm).expect("finish");
                assert_eq!(status(&node, &realm), None, "after {ops} changes");
            }
            other => panic!("after {ops} changes: {other:?}"),
        }
        assert_eq!(left(&node), 0, "after {ops} changes: rows without a realm");
        if !killed {
            break;
        }
    }
    assert!(
        unfinished > 3,
        "the kill must land inside the delete: {unfinished}"
    );
}
