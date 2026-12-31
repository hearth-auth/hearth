use std::collections::{BTreeMap, BTreeSet};

use super::users::capture_info_logs;
use super::*;
use crate::backup::ExportOptions;
use crate::core::UserId;
use crate::identity::{
    hash_password, CleartextPassword, CreateOrganizationRequest, CreateUserRequest,
    CredentialConfig, OrganizationRole, PepperConfig, PepperKey,
};
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission,
    RoleScopeKind, Scope, Subject, UpdateRoleRequest, UserPermissionGrant,
};
use crate::storage::wal::SyncMode;

mod live_realm;
mod taken_names;
mod unfinished;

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
    restored_as(source, realm, target, RestoreMode::Skip)
}

fn restored_as(
    source: &TestRig,
    realm: &RealmId,
    target: &TestRig,
    mode: RestoreMode,
) -> ImportReport {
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
        .import_realm(
            &slug,
            &reader,
            &ImportOptions {
                mode,
                ..opts_with_passphrase()
            },
        )
        .expect("import")
}

type Rows = BTreeMap<String, Vec<u8>>;

fn authorization_rows(rig: &TestRig, realm: &RealmId) -> Rows {
    rig.storage
        .scan(realm, b"rba:", b"rba;")
        .expect("scan")
        .into_iter()
        .map(|row| (String::from_utf8(row.key).expect("text key"), row.value))
        .filter(|(key, _)| !is_change_mark(key))
        .collect()
}

fn is_change_mark(key: &str) -> bool {
    [
        "rba:hierarchy:",
        "rba:rights",
        "rba:role_use:",
        "rba:group_use:",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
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
                scope_kind: RoleScopeKind::Any,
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
    for first in [RestoreMode::Skip, RestoreMode::Overwrite] {
        let target = make_rig();
        for mode in [first, RestoreMode::Merge, RestoreMode::Skip] {
            restored_as(&source, &realm, &target, mode.clone());
            let actual = authorization_rows(&target, &realm);
            let lost: Vec<&String> = expected
                .iter()
                .filter(|(key, value)| actual.get(*key) != Some(value))
                .map(|(key, _)| key)
                .collect();
            assert!(lost.is_empty(), "{mode:?}: lost or changed rows: {lost:#?}");
            assert_eq!(actual.len(), expected.len(), "{mode:?} added rows");
        }
    }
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
fn an_archive_without_pepper_versions_warns_and_adds_no_password_check() {
    let mut lines = String::new();
    for (i, hashing) in [None, Some(pepper(3))].into_iter().enumerate() {
        let hash = hash_password(&password(PASSWORD), &hashing_with(hashing), 0)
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
    let archive_dir = TempDir::new().expect("tmpdir");
    let realm_uuid = "00000000-0000-0000-0000-000000000920";
    let path = make_archive(&archive_dir, SLUG, realm_uuid, &lines, &[], &[]);
    let restore = |target: &TestRig| {
        capture_info_logs(|| {
            let report = importer(target)
                .import_realm(
                    SLUG,
                    &BackupArchive::open(&path).expect("open"),
                    &opts_with_passphrase(),
                )
                .expect("import");
            assert_eq!(report.users.created, 2);
        })
    };
    let mentions_the_pepper = |log: &str| log.matches("which passwords use the pepper").count();

    assert_eq!(mentions_the_pepper(&restore(&rig_with_pepper(None))), 0);
    let target = rig_with_pepper(Some(pepper(3)));
    let log = restore(&target);
    assert_eq!(mentions_the_pepper(&log), 1, "{log}");

    let realm = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    let mut versions = Vec::new();
    target
        .identity
        .export_all_credentials(&realm, &mut |credential| {
            versions.push(credential.pepper_version);
            std::ops::ControlFlow::Continue(())
        })
        .expect("credentials");
    assert_eq!(
        versions,
        [None, None],
        "a password must not need a second try"
    );
    let accepted: Vec<bool> = (0..2)
        .map(|i| {
            let user = UserId::new(uuid::Uuid::from_u128(i));
            assert!(!accepts(&target, &realm, &user, "wrong"));
            accepts(&target, &realm, &user, PASSWORD)
        })
        .collect();
    assert_eq!(accepted, [true, false]);
}

#[test]
fn a_restore_writes_the_roles_before_the_rows_that_name_them() {
    let position = |member| {
        RESTORE_ORDER
            .iter()
            .position(|m| *m == member)
            .expect("restored")
    };
    for member in [
        "assignments.ndjson",
        USER_PERMISSIONS_MEMBER,
        ORGANIZATION_ROLES_MEMBER,
    ] {
        assert!(position("roles.ndjson") < position(member), "{member}");
    }
}

#[test]
fn an_additional_role_is_not_restored_when_its_name_belongs_to_another_role() {
    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let source = make_rig();
        let (realm, user) = realm_with_user(&source);
        let role = |rig: &TestRig, permission: &str| {
            rig.rbac
                .create_role(
                    &realm,
                    &CreateRoleRequest {
                        name: "billing".to_string(),
                        permissions: vec![Permission::new(permission).expect("permission")],
                        scope_kind: RoleScopeKind::Any,
                        ..CreateRoleRequest::default()
                    },
                )
                .expect("role")
                .id
        };
        let archived_role = role(&source, "invoice.read");
        grant_in_an_organization(&source, &realm, &user);
        let target = make_rig();
        restored(&source, &realm, &target);
        let org = target
            .identity
            .get_organization_by_slug(&realm, "acme")
            .expect("read")
            .expect("organization");
        target
            .rbac
            .remove_additional_role(&realm, org.id(), &user, "billing")
            .expect("remove");
        target
            .rbac
            .update_role(
                &realm,
                &archived_role,
                &UpdateRoleRequest {
                    name: Some("finance".to_string()),
                    ..UpdateRoleRequest::default()
                },
            )
            .expect("rename");
        role(&target, "docs.delete");

        let report = restored_as(&source, &realm, &target, mode.clone());

        let rows = authorization_rows(&target, &realm);
        assert!(
            !rows.keys().any(|key| key.starts_with("rba:org_role:")),
            "{mode:?}: {rows:?}"
        );
        assert_eq!(
            (
                report.organization_roles.skipped,
                report.organization_roles.errored
            ),
            (1, 0)
        );
        let listed: Vec<&str> = report
            .conflicts
            .iter()
            .filter(|c| c.entity_type == "organization_role")
            .map(|c| c.identifier.as_str())
            .collect();
        assert_eq!(listed.len(), 1, "{mode:?}: {:?}", report.conflicts);
        assert!(listed[0].starts_with("billing of user"), "{listed:?}");
    }
}

#[test]
fn a_new_archive_without_direct_grants_is_not_called_an_old_one() {
    let source = rig_with_pepper(Some(pepper(3)));
    let (realm, _) = realm_with_user(&source);
    let target = rig_with_pepper(Some(pepper(3)));
    let log = capture_info_logs(|| {
        restored(&source, &realm, &target);
    });
    assert!(!log.contains("older Hearth"), "{log}");
}

#[test]
fn a_restore_lists_the_passwords_whose_pepper_the_server_does_not_have() {
    let source = rig_with_pepper(Some(pepper(3)));
    let (realm, user) = realm_with_user(&source);
    source
        .identity
        .set_password(&realm, &user, &password(PASSWORD))
        .expect("password");
    let rotated = PepperConfig {
        previous_version: Some(3),
        previous_key: pepper(3).active_key.into(),
        ..pepper(4)
    };
    for (target, listed) in [
        (None, 1),
        (Some(pepper(4)), 1),
        (Some(pepper(3)), 0),
        (Some(rotated), 0),
    ] {
        let report = restored(&source, &realm, &rig_with_pepper(target));
        let found = report
            .conflicts
            .iter()
            .filter(|c| c.entity_type == "password_pepper")
            .count();
        assert_eq!(found, listed, "{:?}", report.conflicts);
    }
}
