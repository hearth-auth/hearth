use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::backup::ExportOptions;
use crate::core::UserId;
use crate::identity::{
    hash_password, CleartextPassword, CreateOrganizationRequest, CreateUserRequest,
    CredentialConfig, OrganizationRole, PepperConfig, PepperKey,
};
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission, Scope,
    Subject, UserPermissionGrant,
};
use crate::storage::wal::SyncMode;

const SLUG: &str = "round-trip";
const PASSWORD: &str = "correct horse battery staple";

fn pepper(version: u32) -> PepperConfig {
    let byte = u8::try_from(version).expect("small version");
    PepperConfig {
        active_version: version,
        active_key: PepperKey::new(vec![byte; 32]).expect("key"),
        previous_version: None,
        previous_key: None,
    }
}

fn hashing_with(pepper: Option<PepperConfig>) -> CredentialConfig {
    CredentialConfig {
        pepper,
        ..CredentialConfig::fast_for_testing()
    }
}

fn rig_with_pepper(pepper: Option<PepperConfig>) -> TestRig {
    make_rig_with(
        SyncMode::None,
        IdentityConfig {
            credential: hashing_with(pepper),
            ..IdentityConfig::default()
        },
    )
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

fn accepts(rig: &TestRig, realm: &RealmId, user: &UserId, text: &str) -> bool {
    match rig.identity.verify_password(realm, user, &password(text)) {
        Ok(matches) => matches,
        Err(IdentityError::InvalidCredential { .. }) => false,
        Err(e) => panic!("password check failed: {e}"),
    }
}

fn realm_with_user(rig: &TestRig) -> (RealmId, UserId) {
    let realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: SLUG.to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = rig
        .identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                first_name: "Ada".to_string(),
                last_name: "L".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("user")
        .id()
        .clone();
    (realm, user)
}

fn restored(source: &TestRig, realm: &RealmId, target: &TestRig) -> ImportReport {
    let dir = TempDir::new().expect("tmpdir");
    let path = dir.path().join("realm.hearth-backup");
    let dek = BackupExporter::generate_dek().expect("dek");
    let mut writer = BackupArchive::create(&path).expect("create");
    let realm_manifest = BackupExporter::new(
        Arc::clone(&source.identity),
        Arc::clone(&source.audit),
        Arc::clone(&source.rbac),
        Arc::clone(&source.webhooks),
    )
    .snapshot()
    .expect("snapshot")
    .export_realm(realm, &mut writer, &ExportOptions::default(), &dek)
    .expect("export");
    let slug = realm_manifest.slug.clone();
    let (wrapped, params) = wrap_dek(&dek, &test_passphrase()).expect("wrap");
    let mut manifest = BackupManifest::new(vec![realm_manifest], SystemClock.now());
    manifest.sections_encrypted = true;
    manifest.wrapped_dek_b64 = Some(wrapped);
    manifest.dek_wrapping_params = Some(params);
    writer.finish(manifest).expect("finish");

    let reader = BackupArchive::open(&path).expect("open");
    importer(target)
        .import_realm(&slug, &reader, &opts_with_passphrase())
        .expect("import")
}

type Rows = BTreeMap<String, Vec<u8>>;

fn authorization_rows(rig: &TestRig, realm: &RealmId) -> Rows {
    rig.storage
        .scan(realm, b"rba:", b"rba;")
        .expect("scan")
        .into_iter()
        .map(|row| (String::from_utf8(row.key).expect("text key"), row.value))
        .collect()
}

fn grant_in_an_organization(source: &TestRig, realm: &RealmId, user: &UserId) {
    let org = source
        .identity
        .create_organization(
            realm,
            &CreateOrganizationRequest {
                name: "Acme".to_string(),
                slug: "acme".to_string(),
                ..CreateOrganizationRequest::default()
            },
        )
        .expect("organization")
        .id()
        .clone();
    source
        .identity
        .add_member(realm, &org, user, OrganizationRole::Member)
        .expect("organization member");
    source
        .rbac
        .add_additional_role(realm, &org, user, "billing", None)
        .expect("extra role");
    for scope in [
        Scope::Realm,
        Scope::Org {
            org_id: org.clone(),
        },
    ] {
        source
            .rbac
            .grant_user_permission(
                realm,
                &UserPermissionGrant {
                    realm_id: realm.clone(),
                    user_id: user.clone(),
                    permission: Permission::new("invoice.read").expect("permission"),
                    scope,
                    granted_at: Timestamp::from_micros(7),
                    granted_by: Some(user.clone()),
                },
            )
            .expect("grant");
    }
}

#[test]
fn a_restore_brings_back_every_authorization_row() {
    let source = make_rig();
    let (realm, user) = realm_with_user(&source);
    let rbac = &source.rbac;
    rbac.seed_realm(&realm).expect("seed");
    let role = rbac
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "billing".to_string(),
                permissions: vec![Permission::new("invoice.read").expect("permission")],
                ..CreateRoleRequest::default()
            },
        )
        .expect("role");
    let group = rbac
        .create_group(
            &realm,
            &CreateGroupRequest {
                name: "Accounting".to_string(),
                slug: "accounting".to_string(),
                description: None,
            },
        )
        .expect("group");
    rbac.add_group_member(&realm, &group.id, &GroupMember::User(user.clone()))
        .expect("member");
    for subject in [Subject::User(user.clone()), Subject::Group(group.id)] {
        rbac.assign_role(
            &realm,
            &AssignRoleRequest {
                subject,
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    }
    grant_in_an_organization(&source, &realm, &user);

    let target = make_rig();
    let report = restored(&source, &realm, &target);
    assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);

    let expected = authorization_rows(&source, &realm);
    let families: BTreeSet<&str> = expected
        .keys()
        .filter_map(|key| key.split(':').nth(1))
        .collect();
    assert_eq!(
        families,
        BTreeSet::from([
            "assign",
            "gm",
            "group",
            "org_role",
            "perm",
            "role",
            "scope",
            "user_perm"
        ]),
        "the source realm must hold a row of every authorization family"
    );
    let actual = authorization_rows(&target, &realm);
    let missing: Vec<&String> = expected
        .iter()
        .filter(|(key, value)| actual.get(*key) != Some(value))
        .map(|(key, _)| key)
        .collect();
    assert!(missing.is_empty(), "lost or changed rows: {missing:#?}");
    assert_eq!(actual.len(), expected.len(), "the restore added rows");
}

#[test]
fn a_password_hashed_with_a_pepper_still_signs_in_after_a_restore() {
    let source = rig_with_pepper(Some(pepper(3)));
    let (realm, user) = realm_with_user(&source);
    source
        .identity
        .set_password(&realm, &user, &password(PASSWORD))
        .expect("set password");

    let target = rig_with_pepper(Some(pepper(3)));
    let report = restored(&source, &realm, &target);

    assert_eq!(report.users.created, 1);
    assert!(
        accepts(&target, &realm, &user, PASSWORD),
        "the right password must sign in"
    );
    assert!(!accepts(&target, &realm, &user, "wrong"));
}

#[test]
fn passwords_of_an_archive_without_pepper_versions_still_sign_in() {
    let mut rotated = pepper(4);
    rotated.previous_version = Some(3);
    rotated.previous_key = Some(pepper(3).active_key);
    let hashed_under = [None, Some(pepper(3)), Some(pepper(4))];

    let mut lines = String::new();
    for (i, hashing) in hashed_under.iter().enumerate() {
        let hash = hash_password(&password(PASSWORD), &hashing_with(hashing.clone()), 0)
            .expect("hash")
            .hash;
        let id = format!("00000000-0000-0000-0000-00000000000{i}");
        let line = serde_json::json!({
            "id": id,
            "email": format!("user{i}@example.com"),
            "display_name": "User",
            "first_name": "User",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0,
            "credential": { "user_id": id, "phc_string": hash, "created_at_micros": 0 }
        });
        lines += &line.to_string();
        lines.push('\n');
    }

    let target = rig_with_pepper(Some(rotated));
    let archive_dir = TempDir::new().expect("tmpdir");
    let realm_uuid = "00000000-0000-0000-0000-000000000920";
    let path = make_archive(&archive_dir, SLUG, realm_uuid, &lines, &[], &[]);
    importer(&target)
        .import_realm(
            SLUG,
            &BackupArchive::open(&path).expect("open"),
            &opts_with_passphrase(),
        )
        .expect("import");

    let realm = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    for i in 0..hashed_under.len() {
        let user = target
            .identity
            .get_user_by_email(&realm, &format!("user{i}@example.com"))
            .expect("get")
            .expect("restored");
        assert!(
            !accepts(&target, &realm, user.id(), "wrong"),
            "user {i}: a wrong password must fail"
        );
        assert!(
            accepts(&target, &realm, user.id(), PASSWORD),
            "user {i}: the right password must sign in"
        );
    }
}
