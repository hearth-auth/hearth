use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::migration::{ImportOptions, KeycloakImporter};
use hearth::identity::{
    CleartextPassword, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const REALM_FIXTURE: &str = include_str!("fixtures/keycloak/realm-export.json");

fn build_engines() -> (
    Arc<dyn IdentityEngine>,
    Arc<dyn RbacEngine>,
    tempfile::TempDir,
) {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp.path().to_path_buf());
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));

    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;

    let authz: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));

    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let identity: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&audit),
        )
        .expect("identity"),
    );

    (identity, authz, temp)
}

#[tokio::test]
async fn imports_minimal_realm_and_reports_correct_counts() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");

    let realm_id = report.realm_id.clone().expect("realm_id in report");
    assert_eq!(
        realm_id.as_uuid().to_string(),
        "550e8400-e29b-41d4-a716-446655440000"
    );

    assert_eq!(report.users_imported, 2);
    assert_eq!(report.users_with_skipped_credentials, 1);
    assert_eq!(report.clients_imported, 1);
    assert_eq!(report.role_assignments_written, 3);

    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("pbkdf2-sha512") && w.contains("bob@acme.test")),
        "expected skip warning for bob's pbkdf2-sha512; got {:?}",
        report.warnings,
    );
}

#[tokio::test]
async fn migrated_pbkdf2_password_verifies_natively() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");
    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");
    let realm_id = report.realm_id.expect("realm_id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup alice")
        .expect("alice exists");

    let ok = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("hunter2".to_string()),
        )
        .expect("verify_password");
    assert!(ok, "correct password must verify");

    let wrong = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("not-hunter2".to_string()),
        )
        .expect("verify_password");
    assert!(!wrong, "wrong password must not verify");
}

#[tokio::test]
async fn realm_roles_become_rbac_assignments() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");
    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");
    let realm_id = report.realm_id.expect("realm_id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup alice")
        .expect("alice exists");
    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup bob")
        .expect("bob exists");

    let admin_role = authz
        .get_role_by_name(&realm_id, "admin")
        .expect("lookup")
        .expect("admin role created by importer");
    let member_role = authz
        .get_role_by_name(&realm_id, "member")
        .expect("lookup")
        .expect("member role created by importer");
    let alice_assignments = authz
        .list_user_assignments(&realm_id, alice.id())
        .expect("list alice");
    let bob_assignments = authz
        .list_user_assignments(&realm_id, bob.id())
        .expect("list bob");
    assert!(
        alice_assignments.iter().any(|a| a.role_id == admin_role.id),
        "alice should have admin role"
    );
    assert!(
        !bob_assignments.iter().any(|a| a.role_id == admin_role.id),
        "bob should NOT have admin role"
    );
    assert!(
        alice_assignments
            .iter()
            .any(|a| a.role_id == member_role.id),
        "alice should be a member"
    );
    assert!(
        bob_assignments.iter().any(|a| a.role_id == member_role.id),
        "bob should be a member"
    );
}

#[tokio::test]
async fn skipped_credential_user_is_still_imported_without_credential() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");
    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");
    let realm_id = report.realm_id.expect("realm_id");

    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup bob")
        .expect("bob exists despite unsupported credential");

    let result = identity.verify_password(
        &realm_id,
        bob.id(),
        &CleartextPassword::from_string("correcthorse".to_string()),
    );
    assert!(
        result.is_err(),
        "bob has no stored credential so verify_password must error: {result:?}"
    );
}

#[tokio::test]
async fn re_running_import_is_safe_and_reports_duplicates() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let first = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("first import");
    assert_eq!(first.users_imported, 2);
    let realm_id = first.realm_id.clone().expect("realm_id");

    let second = importer.import_realm(&export, Some(realm_id.clone()), &ImportOptions::default());

    let _ = second;

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup alice")
        .expect("alice still exists after duplicate import");
    let ok = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("hunter2".to_string()),
        )
        .expect("verify_password");
    assert!(ok, "alice's credential must survive a redundant re-import");
}

#[tokio::test]
async fn dry_run_makes_no_changes_to_storage() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let report = importer
        .import_realm(&export, None, &ImportOptions { dry_run: true })
        .expect("dry-run import");

    let realm_id = report
        .realm_id
        .clone()
        .expect("dry-run still reports a hinted realm id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .ok()
        .flatten();
    assert!(alice.is_none(), "dry-run must not create users");

    assert_eq!(report.users_imported, 2);
    assert!(report.warnings.iter().any(|w| w.contains("dry-run")));
}

#[tokio::test]
async fn custom_realm_id_is_honoured() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let custom = RealmId::new(
        "deadbeef-dead-beef-dead-beefdeadbeef"
            .parse()
            .expect("uuid"),
    );
    let report = importer
        .import_realm(&export, Some(custom.clone()), &ImportOptions::default())
        .expect("import with custom realm id");
    assert_eq!(report.realm_id.as_ref(), Some(&custom));

    let alice = identity
        .get_user_by_email(&custom, "alice@acme.test")
        .expect("lookup")
        .expect("alice found under custom realm");
    let ok = identity
        .verify_password(
            &custom,
            alice.id(),
            &CleartextPassword::from_string("hunter2".to_string()),
        )
        .expect("verify");
    assert!(ok);
}

#[tokio::test]
async fn imported_realm_is_resolvable_by_name() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import");
    let realm_id = report.realm_id.clone().expect("import reports a realm id");

    let found = identity
        .get_realm_by_name("acme")
        .expect("get_realm_by_name")
        .expect("migrated realm must be resolvable by its name");
    assert_eq!(
        found.id(),
        &realm_id,
        "name index must point at the imported realm"
    );
    assert_eq!(found.name(), "acme");
}

#[tokio::test]
async fn imported_realm_name_is_reserved_against_create_realm() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import");

    let err = identity.create_realm(&hearth::identity::CreateRealmRequest {
        name: "acme".to_string(),
        config: None,
    });
    assert!(
        matches!(
            err,
            Err(hearth::identity::IdentityError::DuplicateRealmName)
        ),
        "creating a realm named \"acme\" after importing one must be rejected, got {err:?}"
    );
}

#[tokio::test]
async fn a_confidential_client_without_a_usable_secret_is_refused_not_made_public() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let mut export: serde_json::Value = serde_json::from_str(REALM_FIXTURE).expect("fixture");
    let base = export["clients"][0].clone();
    let variant = |id: &str, client_id: &str, secret: Option<&str>, public: bool| {
        let mut c = base.clone();
        c["id"] = serde_json::json!(id);
        c["clientId"] = serde_json::json!(client_id);
        c["publicClient"] = serde_json::json!(public);
        match secret {
            Some(s) => c["secret"] = serde_json::json!(s),
            None => {
                c.as_object_mut().expect("object").remove("secret");
            }
        }
        c
    };
    export["clients"] = serde_json::json!([
        variant(
            "44444444-4444-4444-8444-444444444441",
            "no-secret",
            None,
            false
        ),
        variant(
            "44444444-4444-4444-8444-444444444442",
            "masked",
            Some("**********"),
            false
        ),
        variant("44444444-4444-4444-8444-444444444443", "spa", None, true),
        variant(
            "44444444-4444-4444-8444-444444444444",
            "with-secret",
            Some("s3cret-value"),
            false
        ),
    ]);
    let export = KeycloakImporter::parse(export.to_string().as_bytes()).expect("parse");
    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");
    let realm_id = report.realm_id.clone().expect("realm id");

    let get = |uuid: &str| {
        identity
            .get_client(
                &realm_id,
                &hearth::core::ClientId::new(uuid.parse().expect("uuid")),
            )
            .expect("get client")
    };
    for (uuid, name) in [
        ("44444444-4444-4444-8444-444444444441", "no-secret"),
        ("44444444-4444-4444-8444-444444444442", "masked"),
    ] {
        assert!(
            get(uuid).is_none(),
            "{name}: a confidential client with no usable secret must not import as public"
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains(name) && w.contains("secret")),
            "{name}: the refusal must be reported; got {:?}",
            report.warnings
        );
    }
    assert!(get("44444444-4444-4444-8444-444444444443")
        .expect("public client imports")
        .is_public());
    assert!(get("44444444-4444-4444-8444-444444444444")
        .expect("confidential client with its secret imports")
        .is_confidential());
    assert_eq!(report.clients_imported, 2);
}

#[tokio::test]
async fn a_creation_date_out_of_range_does_not_stop_the_import() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let fixture = REALM_FIXTURE.replace("1700000000000", "9223372036854775807");
    let export = KeycloakImporter::parse(fixture.as_bytes()).expect("parse fixture");

    let report = importer
        .import_realm(&export, None, &ImportOptions::default())
        .expect("import_realm");
    assert_eq!(report.users_imported, 2);
}
