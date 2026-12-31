use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, SystemClock};
use hearth::identity::migration::Auth0Importer;
use hearth::identity::{
    realm_requires_mfa, CleartextPassword, ClientTrustLevel, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OrganizationRole, RequiredAction,
    UserStatus,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const BUNDLE_TEMPLATE: &str = include_str!("fixtures/auth0/tenant-export.json");

fn build_bundle_bytes() -> Vec<u8> {
    let hash = bcrypt::hash("hunter2", 4).expect("bcrypt hash");
    BUNDLE_TEMPLATE
        .replace("__BCRYPT_HUNTER2_HASH__", &hash)
        .into_bytes()
}

fn build_engines() -> (
    Arc<dyn IdentityEngine>,
    Arc<dyn RbacEngine>,
    tempfile::TempDir,
) {
    let temp = tempfile::tempdir().expect("tempdir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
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
async fn imports_minimal_bundle_and_reports_correct_counts() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");

    let report = importer
        .import_bundle(&bundle, None)
        .expect("import_bundle");

    let realm_id = report.realm_id.clone().expect("realm_id in report");
    assert_eq!(
        realm_id.as_uuid().to_string(),
        "9a000000-0000-4000-8000-000000000001"
    );

    assert_eq!(report.users_imported, 3);
    assert_eq!(report.users_with_skipped_credentials, 1);
    assert_eq!(report.clients_imported, 1);
    assert_eq!(report.role_assignments_written, 3);

    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("md5") && w.contains("bob@acme.test")),
        "expected warning about bob's md5 hash: {:?}",
        report.warnings,
    );
}

#[tokio::test]
async fn bcrypt_custom_password_hash_verifies_natively_after_import() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    let realm_id = report.realm_id.expect("realm_id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup")
        .expect("alice exists");

    let ok = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("hunter2".to_string()),
        )
        .expect("verify_password");
    assert!(ok, "imported bcrypt hash must verify the original password");

    let wrong = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("wrong".to_string()),
        )
        .expect("verify_password");
    assert!(!wrong, "wrong password must not verify");
}

#[tokio::test]
async fn bcrypt_2y_custom_password_hash_imports_and_verifies() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let hash = bcrypt::hash("hunter2", 4)
        .expect("bcrypt hash")
        .replacen("$2b$", "$2y$", 1);
    let bytes = BUNDLE_TEMPLATE
        .replace("__BCRYPT_HUNTER2_HASH__", &hash)
        .into_bytes();
    let bundle = Auth0Importer::parse(&bytes).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    assert_eq!(report.users_imported, 3, "{:?}", report.warnings);
    let realm_id = report.realm_id.expect("realm_id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup")
        .expect("alice exists");
    let wrong = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("wrong".to_string()),
        )
        .expect("verify_password");
    assert!(!wrong, "wrong password must not verify");
    let ok = identity
        .verify_password(
            &realm_id,
            alice.id(),
            &CleartextPassword::from_string("hunter2".to_string()),
        )
        .expect("verify_password");
    assert!(
        ok,
        "an imported $2y$ hash must verify the original password"
    );
}

#[tokio::test]
async fn auth0_role_assignments_become_rbac_assignments() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    let realm_id = report.realm_id.expect("realm_id");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup")
        .expect("alice exists");
    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup")
        .expect("bob exists");
    let carol = identity
        .get_user_by_email(&realm_id, "carol@acme.test")
        .expect("lookup")
        .expect("carol exists");

    let admin_role = authz
        .get_role_by_name(&realm_id, "admin")
        .expect("lookup")
        .expect("admin role");
    let eng_role = authz
        .get_role_by_name(&realm_id, "engineer")
        .expect("lookup")
        .expect("engineer role");
    let alice_assignments = authz
        .list_user_assignments(&realm_id, alice.id())
        .expect("list alice");
    let bob_assignments = authz
        .list_user_assignments(&realm_id, bob.id())
        .expect("list bob");
    let carol_assignments = authz
        .list_user_assignments(&realm_id, carol.id())
        .expect("list carol");
    assert!(
        alice_assignments.iter().any(|a| a.role_id == admin_role.id),
        "alice should have admin role"
    );
    assert!(
        !bob_assignments.iter().any(|a| a.role_id == admin_role.id),
        "bob was not assigned admin"
    );
    assert!(
        alice_assignments.iter().any(|a| a.role_id == eng_role.id),
        "alice should have engineer role"
    );
    assert!(
        carol_assignments.iter().any(|a| a.role_id == eng_role.id),
        "carol should have engineer role"
    );
}

#[tokio::test]
async fn blocked_user_imports_as_disabled() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    let realm_id = report.realm_id.clone().expect("realm_id");

    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup")
        .expect("bob exists");
    assert_eq!(bob.status(), UserStatus::Disabled);

    let carol = identity
        .get_user_by_email(&realm_id, "carol@acme.test")
        .expect("lookup")
        .expect("carol exists");
    assert_eq!(carol.status(), UserStatus::Active);
    assert_eq!(carol.required_actions(), [RequiredAction::VerifyEmail]);
    assert!(!carol.email_verified());

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup")
        .expect("alice exists");
    assert_eq!(alice.status(), UserStatus::Active);
    assert_eq!(alice.required_actions(), []);
    assert!(alice.email_verified());

    let realm = identity.get_realm(&realm_id).expect("read").expect("realm");
    assert!(realm_requires_mfa(realm.config()));
    assert!(report.warnings.iter().any(|w| w.contains("requires MFA")));
}

#[tokio::test]
async fn an_imported_application_is_third_party_unless_the_bundle_says_first_party() {
    for (is_first_party, trust_level) in [
        (Some(true), ClientTrustLevel::FirstParty),
        (Some(false), ClientTrustLevel::ThirdParty),
        (None, ClientTrustLevel::ThirdParty),
    ] {
        let (identity, authz, _temp) = build_engines();
        let importer = Auth0Importer::new(Arc::clone(&identity), authz);
        let mut bundle: serde_json::Value =
            serde_json::from_slice(&build_bundle_bytes()).expect("fixture json");
        if let Some(first_party) = is_first_party {
            bundle["clients"][0]["is_first_party"] = serde_json::json!(first_party);
        }
        let bundle = Auth0Importer::parse(bundle.to_string().as_bytes()).expect("parse bundle");
        let report = importer
            .import_bundle(&bundle, None)
            .expect("import_bundle");
        let clients = identity
            .list_clients(
                report.realm_id.as_ref().expect("realm id"),
                &hearth::core::PageRequest::new(0, 10),
            )
            .expect("list clients")
            .items;
        let third_party = trust_level == ClientTrustLevel::ThirdParty;
        assert_eq!(clients[0].trust_level(), trust_level, "{is_first_party:?}");
        assert_eq!(clients[0].has_consent_step(), third_party);
        for (level, named) in [("third party", third_party), ("first party", !third_party)] {
            assert_eq!(
                report
                    .warnings
                    .iter()
                    .any(|w| w.contains("Acme Web App") && w.contains(&format!("as {level}"))),
                named,
                "{level}: {:?}",
                report.warnings
            );
        }
    }
}

#[tokio::test]
async fn an_application_keeps_the_exact_callbacks_and_the_report_names_the_others() {
    let (identity, authz, _temp) = build_engines();
    let mut bundle: serde_json::Value =
        serde_json::from_slice(&build_bundle_bytes()).expect("fixture json");
    bundle["clients"] = serde_json::json!([
        {"client_id": "a", "name": "shop", "app_type": "spa",
         "callbacks": ["https://shop.acme.test/cb", "https://*.acme.test/cb"]},
        {"client_id": "b", "name": "bare", "app_type": "spa", "callbacks": []},
        {"client_id": "c", "name": "job", "app_type": "non_interactive",
         "client_secret": "s3cret-value", "grant_types": ["client_credentials"]}
    ]);
    let bundle = Auth0Importer::parse(bundle.to_string().as_bytes()).expect("parse bundle");

    let report = Auth0Importer::new(Arc::clone(&identity), authz)
        .import_bundle(&bundle, None)
        .expect("import");

    assert_eq!(
        (report.clients_imported, report.failures),
        (3, 0),
        "{report:?}"
    );
    let realm = report.realm_id.clone().expect("realm");
    let shop = identity
        .get_client(&realm, &report.applications[0].client_id)
        .expect("read")
        .expect("client");
    assert_eq!(shop.redirect_uris(), ["https://shop.acme.test/cb"]);
    for (parts, expected) in [
        (["'shop'", "'https://*.acme.test/cb'"], true),
        (["'shop'", "has no redirect URI"], false),
        (["'bare'", "has no redirect URI"], true),
        (["'job'", "has no redirect URI"], false),
    ] {
        let found = |w: &String| parts.iter().all(|part| w.contains(part));
        assert_eq!(
            report.warnings.iter().any(found),
            expected,
            "{parts:?}: {report:?}"
        );
    }
}

#[tokio::test]
async fn unsupported_password_algorithm_imports_user_without_credential() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    let realm_id = report.realm_id.expect("realm_id");

    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup")
        .expect("bob still imported despite md5");

    let result = identity.verify_password(
        &realm_id,
        bob.id(),
        &CleartextPassword::from_string("password".to_string()),
    );
    assert!(
        result.is_err(),
        "bob has no stored credential → verify_password must error, got {result:?}"
    );
}

#[tokio::test]
async fn organization_members_are_imported_without_the_rights_of_their_source_roles() {
    let (identity, authz, _tmp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let bundle = Auth0Importer::parse(&build_bundle_bytes()).expect("parse bundle");
    let report = importer.import_bundle(&bundle, None).expect("import");
    let realm_id = report.realm_id.clone().expect("realm_id");

    let org = identity
        .get_organization_by_slug(&realm_id, "acme-eng")
        .expect("lookup org")
        .expect("acme-eng exists");
    assert_eq!(org.name(), "Acme Engineering");

    let alice = identity
        .get_user_by_email(&realm_id, "alice@acme.test")
        .expect("lookup")
        .expect("alice exists");
    let bob = identity
        .get_user_by_email(&realm_id, "bob@acme.test")
        .expect("lookup")
        .expect("bob exists");

    let alice_membership = identity
        .get_membership(&realm_id, org.id(), alice.id())
        .expect("lookup membership")
        .expect("alice is member");
    assert_eq!(alice_membership.role(), OrganizationRole::Member);
    let named = |w: &String| w.contains("'acme-eng'") && w.contains("role(s) admin");
    assert!(report.warnings.iter().any(named), "{:?}", report.warnings);

    let bob_membership = identity
        .get_membership(&realm_id, org.id(), bob.id())
        .expect("lookup membership")
        .expect("bob is member");
    assert_eq!(bob_membership.role(), OrganizationRole::Member);
}

#[tokio::test]
async fn a_confidential_application_without_its_secret_is_refused_not_made_public() {
    let (identity, authz, _temp) = build_engines();
    let importer = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz));
    let mut bundle: serde_json::Value =
        serde_json::from_slice(&build_bundle_bytes()).expect("fixture json");
    let base = bundle["clients"][0].clone();
    let variant = |client_id: &str, app_type: &str, secret: Option<&str>| {
        let mut c = base.clone();
        c["client_id"] = serde_json::json!(client_id);
        c["name"] = serde_json::json!(client_id);
        c["app_type"] = serde_json::json!(app_type);
        match secret {
            Some(s) => c["client_secret"] = serde_json::json!(s),
            None => {
                c.as_object_mut().expect("object").remove("client_secret");
            }
        }
        c
    };
    bundle["clients"] = serde_json::json!([
        variant("regular-web-no-secret", "regular_web", None),
        variant("m2m-empty-secret", "non_interactive", Some("")),
        variant("spa-app", "spa", None),
        variant(
            "regular-web-with-secret",
            "regular_web",
            Some("an-auth0-secret")
        ),
    ]);
    let bundle = Auth0Importer::parse(bundle.to_string().as_bytes()).expect("parse bundle");
    let report = importer
        .import_bundle(&bundle, None)
        .expect("import_bundle");
    let realm_id = report.realm_id.clone().expect("realm id");

    for name in ["regular-web-no-secret", "m2m-empty-secret"] {
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains(name) && w.contains("secret")),
            "{name}: the refusal must be reported; got {:?}",
            report.warnings
        );
    }
    assert_eq!(report.clients_imported, 2);
    let clients = identity
        .list_clients(&realm_id, &hearth::core::PageRequest::new(0, 50))
        .expect("list clients")
        .items;
    let names: Vec<&str> = clients
        .iter()
        .map(hearth::identity::OAuthClient::client_name)
        .collect();
    assert!(
        !names.contains(&"regular-web-no-secret") && !names.contains(&"m2m-empty-secret"),
        "confidential applications without a secret must not exist as public clients: {names:?}"
    );
    let spa = clients
        .iter()
        .find(|c| c.client_name() == "spa-app")
        .expect("spa");
    assert!(spa.is_public());
    let web = clients
        .iter()
        .find(|c| c.client_name() == "regular-web-with-secret")
        .expect("confidential with secret");
    assert!(web.is_confidential());
}

#[tokio::test]
async fn the_report_names_new_client_ids_renamed_roles_and_what_is_left_out() {
    let (identity, authz, _tmp) = build_engines();
    let mut bundle: serde_json::Value =
        serde_json::from_slice(&build_bundle_bytes()).expect("json");
    bundle["roles"][0]["name"] = "Billing Admin".into();
    bundle["connections"] = serde_json::json!([{"name": "google"}]);
    bundle["users"][0]["app_metadata"] = serde_json::json!({"plan": "gold"});
    let client = &mut bundle["clients"][0];
    client["grant_types"] = serde_json::json!(["authorization_code", "implicit"]);
    client["allowed_logout_urls"] = serde_json::json!(["https://app.acme.test"]);
    let bundle = Auth0Importer::parse(bundle.to_string().as_bytes()).expect("parse");

    let report = Auth0Importer::new(Arc::clone(&identity), Arc::clone(&authz))
        .import_bundle(&bundle, None)
        .expect("import");

    let realm = report.realm_id.clone().expect("realm");
    let [app] = &report.applications[..] else {
        panic!("{report:?}");
    };
    assert_eq!(app.source_client_id, "ZXhhbXBsZWNsaWVudGlkMTIzNDU");
    let stored = identity
        .get_client(&realm, &app.client_id)
        .expect("read")
        .expect("client");
    assert_eq!(stored.grant_types(), ["authorization_code"]);
    let role = authz.get_role_by_name(&realm, "Billing-Admin");
    assert!(role.expect("read").is_some());
    for expected in [
        "application 'Acme Web App': not imported: implicit, logout addresses",
        "not imported: users with app_metadata (1 in the export)",
        "not imported: connections (1 in the export)",
    ] {
        assert!(
            report.warnings.iter().any(|w| w == expected),
            "{expected}: {report:?}"
        );
    }
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("'Billing Admin'")));
    assert_eq!(report.failures, 0, "{report:?}");
}
