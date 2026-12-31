use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::migration::{KeycloakImporter, KeycloakRealmExport, MigrationError};
use hearth::identity::{
    realm_requires_mfa, CleartextPassword, ClientTrustLevel, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError, MigrationReport,
    RequiredAction, User, UserStatus,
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

    let report = importer.import_realm(&export, None).expect("import_realm");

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
    let report = importer.import_realm(&export, None).expect("import_realm");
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
    let report = importer.import_realm(&export, None).expect("import_realm");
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
    let report = importer.import_realm(&export, None).expect("import_realm");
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
async fn a_finished_import_is_not_replaced_by_a_second_one() {
    let (identity, authz, _temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz));
    let export = KeycloakImporter::parse(REALM_FIXTURE.as_bytes()).expect("parse fixture");

    let first = importer.import_realm(&export, None).expect("first import");
    assert_eq!(first.users_imported, 2);
    let realm_id = first.realm_id.clone().expect("realm_id");

    let second = importer.import_realm(&export, Some(realm_id.clone()));
    assert!(
        matches!(
            second,
            Err(MigrationError::RealmExists { ref name }) if name == "acme"
        ),
        "{second:?}"
    );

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
        .import_realm(&export, Some(custom.clone()))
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

    let report = importer.import_realm(&export, None).expect("import");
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

    importer.import_realm(&export, None).expect("import");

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
    let report = importer.import_realm(&export, None).expect("import_realm");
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

    let report = importer.import_realm(&export, None).expect("import_realm");
    assert_eq!(report.users_imported, 2);
}

fn totp_code(secret: &[u8], unix_secs: u64) -> String {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

fn unix_now() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).expect("after 1970")
}

const OTP_SECRET: &str = "HEARTHtestSecret1234";

fn otp_credential(secret: &str, digits: u32) -> serde_json::Value {
    let data = serde_json::json!({
        "subType": "totp", "digits": digits, "counter": 0, "period": 30, "algorithm": "HmacSHA1"
    });
    serde_json::json!({
        "type": "otp",
        "credentialData": data.to_string(),
        "secretData": serde_json::json!({ "value": secret }).to_string(),
        "createdDate": 1_700_000_000_000_i64
    })
}

fn import_alice(
    change: impl FnOnce(&mut serde_json::Value),
) -> (
    Arc<dyn IdentityEngine>,
    MigrationReport,
    User,
    tempfile::TempDir,
) {
    let (identity, authz, temp) = build_engines();
    let importer = KeycloakImporter::new(Arc::clone(&identity), authz);
    let mut export: serde_json::Value = serde_json::from_str(REALM_FIXTURE).expect("fixture");
    export["users"][0]["emailVerified"] = serde_json::json!(true);
    change(&mut export["users"][0]);
    let export = KeycloakImporter::parse(export.to_string().as_bytes()).expect("parse");
    let report = importer.import_realm(&export, None).expect("import_realm");
    let alice = identity
        .get_user_by_email(
            report.realm_id.as_ref().expect("realm id"),
            "alice@acme.test",
        )
        .expect("lookup")
        .expect("alice");
    (identity, report, alice, temp)
}

fn names_alice(report: &MigrationReport, what: &str) -> bool {
    report
        .warnings
        .iter()
        .any(|w| w.contains("alice@acme.test") && w.contains(what))
}

#[tokio::test]
async fn an_imported_user_keeps_the_restrictions_of_the_source() {
    let (identity, report, alice, _temp) = import_alice(|alice| {
        alice["emailVerified"] = serde_json::json!(false);
        alice["requiredActions"] =
            serde_json::json!(["UPDATE_PASSWORD", "CONFIGURE_TOTP", "TERMS_AND_CONDITIONS"]);
        let webauthn = serde_json::json!({"type": "webauthn", "credentialData": "{}"});
        alice["credentials"]
            .as_array_mut()
            .expect("credentials")
            .push(webauthn);
    });

    assert!(!alice.email_verified());
    assert_eq!(alice.status(), UserStatus::Active);
    assert_eq!(
        alice.required_actions(),
        [
            RequiredAction::VerifyEmail,
            RequiredAction::UpdatePassword,
            RequiredAction::EnrollMfa
        ]
    );
    for what in ["TERMS_AND_CONDITIONS", "webauthn"] {
        assert!(names_alice(&report, what), "{what}: {:?}", report.warnings);
    }
    let realm = identity
        .get_realm(report.realm_id.as_ref().expect("realm id"))
        .expect("read")
        .expect("realm");
    assert!(realm_requires_mfa(realm.config()));
    assert!(report.warnings.iter().any(|w| w.contains("requires MFA")));
}

#[tokio::test]
async fn an_authenticator_app_keeps_working_after_the_import() {
    let (identity, report, alice, _temp) = import_alice(|alice| {
        alice["credentials"]
            .as_array_mut()
            .expect("credentials")
            .push(otp_credential(OTP_SECRET, 6));
    });
    let realm = report.realm_id.expect("realm id");

    assert!(alice.email_verified());
    assert_eq!(alice.required_actions(), []);
    assert!(identity.mfa_enabled(&realm, alice.id()).expect("status"));
    assert!(matches!(
        identity.verify_totp(&realm, alice.id(), "000"),
        Err(IdentityError::InvalidMfaCode)
    ));
    identity
        .verify_totp(
            &realm,
            alice.id(),
            &totp_code(OTP_SECRET.as_bytes(), unix_now()),
        )
        .expect("a code of the old authenticator app is accepted");
}

#[tokio::test]
async fn a_second_factor_hearth_cannot_carry_must_be_set_up_again() {
    for (secret, digits) in [(OTP_SECRET, 8), ("short", 6)] {
        let (identity, report, alice, _temp) = import_alice(|alice| {
            alice["credentials"]
                .as_array_mut()
                .expect("credentials")
                .push(otp_credential(secret, digits));
        });
        let realm = report.realm_id.clone().expect("realm id");
        assert!(!identity.mfa_enabled(&realm, alice.id()).expect("status"));
        assert_eq!(alice.required_actions(), [RequiredAction::EnrollMfa]);
        assert!(names_alice(&report, "otp"), "{:?}", report.warnings);
        assert!(
            !report.warnings.iter().any(|w| w.contains(secret)),
            "the report never shows a secret"
        );
    }
}

#[tokio::test]
async fn every_second_factor_that_is_not_carried_must_be_set_up_again() {
    for (kind, set_up_again) in [
        ("totp", true),
        ("hotp", true),
        ("recovery-authn-codes", true),
        ("webauthn-passwordless", true),
        ("a-type-of-tomorrow", true),
        ("password-history", false),
    ] {
        let (_identity, report, alice, _temp) = import_alice(|alice| {
            alice["credentials"]
                .as_array_mut()
                .expect("credentials")
                .push(serde_json::json!({"type": kind, "credentialData": "{}"}));
        });
        let expected: &[RequiredAction] = if set_up_again {
            &[RequiredAction::EnrollMfa]
        } else {
            &[]
        };
        assert_eq!(alice.required_actions(), expected, "{kind}");
        assert!(names_alice(&report, kind), "{:?}", report.warnings);
    }
}

#[tokio::test]
async fn an_imported_client_is_third_party_and_keeps_its_consent_setting() {
    for (consent_required, has_consent_step) in
        [(Some(true), true), (Some(false), false), (None, true)]
    {
        let (identity, authz, _temp) = build_engines();
        let importer = KeycloakImporter::new(Arc::clone(&identity), authz);
        let mut export: serde_json::Value = serde_json::from_str(REALM_FIXTURE).expect("fixture");
        if let Some(required) = consent_required {
            export["clients"][0]["consentRequired"] = serde_json::json!(required);
        }
        let export = KeycloakImporter::parse(export.to_string().as_bytes()).expect("parse");
        let report = importer.import_realm(&export, None).expect("import_realm");
        let id = "33333333-3333-4333-8333-333333333333";
        let client = identity
            .get_client(
                report.realm_id.as_ref().expect("realm id"),
                &hearth::core::ClientId::new(id.parse().expect("uuid")),
            )
            .expect("read")
            .expect("client");
        assert_eq!(client.trust_level(), ClientTrustLevel::ThirdParty);
        assert_eq!(
            client.has_consent_step(),
            has_consent_step,
            "{consent_required:?}"
        );
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("Acme Web App") && w.contains("third party")));
        assert_eq!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Acme Web App") && w.contains("no consent page")),
            !has_consent_step,
            "{:?}",
            report.warnings
        );
    }
}

fn export_with(change: impl FnOnce(&mut serde_json::Value)) -> KeycloakRealmExport {
    let mut fixture: serde_json::Value = serde_json::from_str(REALM_FIXTURE).expect("json");
    change(&mut fixture);
    KeycloakImporter::parse(fixture.to_string().as_bytes()).expect("parse")
}

#[tokio::test]
async fn a_role_name_that_hearth_does_not_allow_is_changed_and_reported() {
    let (identity, authz, _temp) = build_engines();
    let export = export_with(|fixture| {
        fixture["roles"]["realm"][0]["name"] = "Billing Admin".into();
        fixture["users"][0]["realmRoles"] = serde_json::json!(["Billing Admin", "app:viewer"]);
    });

    let report = KeycloakImporter::new(Arc::clone(&identity), Arc::clone(&authz))
        .import_realm(&export, None)
        .expect("import");

    let realm = report.realm_id.expect("realm");
    let alice = identity
        .get_user_by_email(&realm, "alice@acme.test")
        .expect("read")
        .expect("alice");
    let mut held: Vec<String> = authz
        .list_user_assignments(&realm, alice.id())
        .expect("assignments")
        .iter()
        .map(|a| {
            let role = authz.get_role(&realm, &a.role_id).expect("read");
            role.expect("role").name
        })
        .collect();
    held.sort();
    assert_eq!(held, ["Billing-Admin", "app-viewer"]);
    for (source, name) in [
        ("'Billing Admin'", "'Billing-Admin'"),
        ("'app:viewer'", "'app-viewer'"),
    ] {
        let named = |w: &&String| w.contains(source) && w.contains(name);
        assert_eq!(report.warnings.iter().filter(named).count(), 1, "{source}");
    }
}

#[tokio::test]
async fn role_names_that_would_be_mixed_up_stop_the_import_before_the_first_write() {
    for (names, problem) in [
        (
            ["realm.admin", "member"],
            "'realm.admin' is the name of a built-in role",
        ),
        (
            ["app viewer", "app:viewer"],
            "would both be the role 'app-viewer'",
        ),
    ] {
        let (identity, authz, _temp) = build_engines();
        let export = export_with(|fixture| {
            fixture["users"][0]["realmRoles"] = serde_json::json!(names);
        });

        let error = KeycloakImporter::new(Arc::clone(&identity), authz)
            .import_realm(&export, None)
            .expect_err("the roles are not clear");

        assert!(matches!(error, MigrationError::Roles { .. }), "{error}");
        assert!(error.to_string().contains(problem), "{error}");
        let realms = identity
            .list_realms(&hearth::core::PageRequest::new(0, 10))
            .expect("list");
        assert_eq!(realms.total, 0, "{problem}");
    }
}

#[tokio::test]
async fn the_report_names_every_new_client_id_and_what_an_application_loses() {
    let (identity, authz, _temp) = build_engines();
    let export = export_with(|fixture| {
        let web = &mut fixture["clients"][0];
        web["webOrigins"] = serde_json::json!(["https://app.acme.test"]);
        web["directAccessGrantsEnabled"] = true.into();
        web["attributes"] = serde_json::json!({"post.logout.redirect.uris": "+"});
        let clients = fixture["clients"].as_array_mut().expect("clients");
        for (id, extra) in [
            (
                "nightly-job",
                serde_json::json!({
                    "secret": "job-secret", "publicClient": false,
                    "standardFlowEnabled": false, "serviceAccountsEnabled": true
                }),
            ),
            (
                "old-saml",
                serde_json::json!({
                    "protocol": "saml", "publicClient": true,
                    "redirectUris": ["https://saml.acme.test/acs"]
                }),
            ),
            (
                "account",
                serde_json::json!({"publicClient": true, "redirectUris": ["/realms/acme/account/*"]}),
            ),
        ] {
            let mut client = serde_json::json!({"clientId": id, "enabled": true});
            let fields = extra.as_object().expect("object").clone();
            client.as_object_mut().expect("object").extend(fields);
            clients.push(client);
        }
    });

    let report = KeycloakImporter::new(Arc::clone(&identity), authz)
        .import_realm(&export, None)
        .expect("import");

    let realm = report.realm_id.clone().expect("realm");
    let ids: Vec<&str> = report
        .applications
        .iter()
        .map(|app| app.source_client_id.as_str())
        .collect();
    assert_eq!(ids, ["acme-web", "nightly-job"]);
    let grants: Vec<Vec<String>> = report
        .applications
        .iter()
        .map(|app| {
            let client = identity.get_client(&realm, &app.client_id).expect("read");
            client.expect("client").grant_types().to_vec()
        })
        .collect();
    assert_eq!(
        grants,
        [
            vec!["authorization_code", "refresh_token"],
            vec!["client_credentials"]
        ]
    );
    let line = |what: &str| {
        let found = report.warnings.iter().find(|w| w.contains(what));
        found.unwrap_or_else(|| panic!("no line with {what}: {report:?}"))
    };
    let web = line("application 'Acme Web App': not imported");
    for lost in ["password grant", "web origins (CORS)", "logout addresses"] {
        assert!(web.contains(lost), "{web}");
    }
    assert!(line("PKCE").contains("require_pkce"));
    assert!(line("'old-saml'").contains("SAML"));
    assert_eq!(report.failures, 1, "{report:?}");
}

#[tokio::test]
async fn the_report_names_each_kind_of_record_that_is_not_imported() {
    let (identity, authz, _temp) = build_engines();
    let export = export_with(|fixture| {
        fixture["groups"] = serde_json::json!([{"name": "a"}, {"name": "b"}]);
        fixture["identityProviders"] = serde_json::json!([{"alias": "google"}]);
        fixture["roles"]["client"] = serde_json::json!({"acme-web": [{"name": "x"}], "other": []});
        fixture["roles"]["realm"][0]["composites"] = serde_json::json!({"realm": ["member"]});
        fixture["components"] = serde_json::json!({
            "org.keycloak.storage.UserStorageProvider": [{"name": "ldap"}],
            "org.keycloak.keys.KeyProvider": [{"name": "rsa"}]
        });
        let alice = &mut fixture["users"][0];
        alice["groups"] = serde_json::json!(["/a"]);
        alice["clientRoles"] = serde_json::json!({"acme-web": ["x"]});
        alice["attributes"] = serde_json::json!({"team": ["red"]});
        alice["federatedIdentities"] = serde_json::json!([{"identityProvider": "google"}]);
    });

    let report = KeycloakImporter::new(identity, authz)
        .import_realm(&export, None)
        .expect("import");

    let mut left_out: Vec<&str> = report
        .warnings
        .iter()
        .filter_map(|w| w.strip_prefix("not imported: "))
        .collect();
    left_out.sort_unstable();
    assert_eq!(
        left_out,
        [
            "client roles (1 in the export)",
            "client roles of users (1 in the export)",
            "group memberships of users (1 in the export)",
            "groups (2 in the export)",
            "identity providers (1 in the export)",
            "links of users to identity providers (1 in the export)",
            "realm roles that contain other roles (1 in the export)",
            "user directories (1 in the export)",
            "users with attributes (1 in the export)",
        ]
    );
    assert_eq!(report.failures, 0, "{report:?}");
}

#[tokio::test]
async fn a_service_account_is_no_failure_and_a_failure_names_the_user() {
    let (identity, authz, _temp) = build_engines();
    let export = export_with(|fixture| {
        let users = fixture["users"].as_array_mut().expect("users");
        users.push(serde_json::json!({
            "id": "44444444-4444-4444-8444-444444444444",
            "username": "service-account-worker", "serviceAccountClientId": "worker"
        }));
        users.push(serde_json::json!({"username": "service-account-old"}));
        users.push(serde_json::json!({
            "id": "55555555-5555-4555-8555-555555555555",
            "username": "alice2", "email": "alice@acme.test"
        }));
        users.push(serde_json::json!({"username": "no-address"}));
        users.push(serde_json::json!({"id": "", "username": "empty-address", "email": ""}));
    });

    let report = KeycloakImporter::new(identity, authz)
        .import_realm(&export, None)
        .expect("import");

    let failed: Vec<&String> = report
        .warnings
        .iter()
        .filter(|w| w.starts_with("failed to import user"))
        .collect();
    assert_eq!(
        (report.users_imported, report.failures),
        (2, 3),
        "{report:?}"
    );
    for (warning, named) in failed.iter().zip([
        "number 5 of the export (Keycloak ID 55555555-5555-4555-8555-555555555555)",
        "number 6 of the export (Keycloak ID unknown)",
        "number 7 of the export (Keycloak ID unknown)",
    ]) {
        assert!(warning.contains(named), "{named}: {warning}");
    }
    for personal in ["alice", "no-address", "empty-address"] {
        assert!(
            !report.warnings.iter().any(|w| w.contains(personal)),
            "{report:?}"
        );
    }
    for note in [
        "2 service account(s)",
        "2 user(s) have a username that is not their email address",
    ] {
        let found = report.warnings.iter().any(|w| w.contains(note));
        assert!(found, "'{note}' is missing: {report:?}");
    }
}

#[tokio::test]
async fn a_client_keeps_the_exact_redirect_uris_and_the_report_names_the_others() {
    let (identity, authz, _temp) = build_engines();
    let export = export_with(|fixture| {
        fixture["clients"] = serde_json::json!([
            {"clientId": "shop", "publicClient": true, "rootUrl": "https://shop.acme.test/",
             "redirectUris": ["/cb", "/*", "https://shop.acme.test/other", "https://*.acme.test/x"]},
            {"clientId": "wild", "secret": "s3cret-value", "serviceAccountsEnabled": true,
             "redirectUris": ["https://wild.acme.test/*", "/cb"]},
            {"clientId": "spa", "publicClient": true, "redirectUris": ["/*"]}
        ]);
    });

    let report = KeycloakImporter::new(Arc::clone(&identity), authz)
        .import_realm(&export, None)
        .expect("import");

    let realm = report.realm_id.clone().expect("realm");
    let kept: Vec<Vec<String>> = report
        .applications
        .iter()
        .map(|app| {
            let client = identity.get_client(&realm, &app.client_id).expect("read");
            client.expect("client").redirect_uris().to_vec()
        })
        .collect();
    assert_eq!(
        kept,
        [
            vec!["https://shop.acme.test/cb", "https://shop.acme.test/other"],
            vec![],
            vec![]
        ]
    );
    assert_eq!(report.failures, 0, "{report:?}");
    let named = |parts: [&str; 2]| {
        let found = |w: &String| parts.iter().all(|part| w.contains(part));
        report.warnings.iter().any(found)
    };
    for parts in [
        ["'shop'", "'/*'"],
        ["'shop'", "'https://*.acme.test/x'"],
        ["'wild'", "'https://wild.acme.test/*'"],
        ["'wild'", "'/cb'"],
        ["'wild'", "has no redirect URI"],
        ["'spa'", "has no redirect URI"],
        ["client credentials", "wild; Hearth answers invalid_scope"],
    ] {
        assert!(named(parts), "{parts:?} is missing: {report:?}");
    }
    assert!(!named(["'shop'", "has no redirect URI"]), "{report:?}");
}
