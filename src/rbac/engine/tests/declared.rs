use std::collections::HashSet;

use super::*;
use crate::core::Uri;
use crate::rbac::types::{
    Group, GroupId, ProtectedResource, Role, RoleScopeKind, RoleSpec, RoleStatus, ScopeBundle,
    ScopeSpec,
};

const SECOND: i64 = 1_000_000;

fn engine_with_clock() -> (
    tempfile::TempDir,
    EmbeddedRbacEngine,
    Arc<FakeClock>,
    RealmId,
) {
    let tmp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(SECOND)));
    let engine = EmbeddedRbacEngine::new(storage, Arc::clone(&clock) as Arc<dyn Clock>);
    (tmp, engine, clock, RealmId::generate())
}

fn role_spec(name: &str, permission: &str) -> RoleSpec {
    RoleSpec {
        name: name.to_string(),
        description: None,
        permissions: vec![permission.to_string()],
        parent_names: Vec::new(),
        scope_kind: RoleScopeKind::Realm,
    }
}

fn role_named(engine: &EmbeddedRbacEngine, realm: &RealmId, name: &str) -> Role {
    let role = engine.get_role_by_name(realm, name).expect("read");
    role.expect("the role exists")
}

#[test]
fn a_declared_role_changes_its_date_only_with_its_content() {
    let (_tmp, engine, clock, realm) = engine_with_clock();
    let declare = |permission: &str| {
        engine
            .reconcile_roles(&realm, &[role_spec("reader", permission)])
            .expect("reconcile");
        role_named(&engine, &realm, "reader")
    };
    let first = declare("docs.read");
    assert_eq!(first.updated_at, Timestamp::from_micros(SECOND));

    clock.advance(SECOND);
    assert_eq!(declare("docs.read"), first, "the same file changes nothing");
    let changed = declare("docs.list");
    assert_eq!(changed.updated_at, Timestamp::from_micros(2 * SECOND));
    assert_eq!(changed.permissions, [perm("docs.list")]);
}

#[test]
fn a_declared_group_is_made_by_this_realm_and_changes_its_date_only_with_its_content() {
    let (_tmp, engine, clock, realm) = engine_with_clock();
    let elsewhere = Timestamp::from_micros(7);
    let declared = |name: &str| Group {
        id: GroupId::generate(),
        realm_id: RealmId::generate(),
        name: name.to_string(),
        slug: "staff".to_string(),
        description: None,
        created_at: elsewhere,
        updated_at: elsewhere,
        yaml_managed: false,
    };
    let declare = |group: &Group| {
        engine
            .reconcile_groups(&realm, std::slice::from_ref(group))
            .expect("reconcile");
        let stored = engine.get_group_by_slug(&realm, "staff").expect("read");
        stored.expect("the group exists")
    };

    let from_the_file = declared("Staff");
    let first = declare(&from_the_file);
    assert_ne!(first.id, from_the_file.id);
    assert_eq!(first.realm_id, realm);
    assert_eq!(first.created_at, Timestamp::from_micros(SECOND));
    assert_eq!(first.updated_at, Timestamp::from_micros(SECOND));
    assert!(first.yaml_managed);

    clock.advance(SECOND);
    assert_eq!(declare(&from_the_file), first, "the same file");
    let renamed = declare(&declared("All staff"));
    assert_eq!(renamed.updated_at, Timestamp::from_micros(2 * SECOND));
    assert_eq!(renamed.id, first.id);
}

#[test]
fn a_file_cannot_declare_a_built_in_role_or_a_wrong_name() {
    let (_tmp, engine, _clock, realm) = engine_with_clock();
    engine.seed_realm(&realm).expect("seed");
    let before = role_named(&engine, &realm, "realm.admin");
    for name in ["realm.admin", "no spaces", ""] {
        assert!(
            matches!(
                engine.reconcile_roles(&realm, &[role_spec(name, "docs.read")]),
                Err(RbacError::InvalidRoleName { .. })
            ),
            "{name:?}"
        );
    }
    assert_eq!(role_named(&engine, &realm, "realm.admin"), before);
}

#[test]
fn a_role_that_left_the_file_is_archived_and_one_made_by_hand_stays() {
    let (_tmp, engine, _clock, realm) = engine_with_clock();
    engine
        .reconcile_roles(
            &realm,
            &[
                role_spec("kept", "docs.read"),
                role_spec("gone", "docs.list"),
            ],
        )
        .expect("reconcile");
    mk_role(&engine, &realm, "by-hand", "docs.view");

    engine
        .archive_removed_roles(&realm, &HashSet::from(["kept".to_string()]))
        .expect("archive");

    for (name, status) in [
        ("kept", RoleStatus::Active),
        ("gone", RoleStatus::Archived),
        ("by-hand", RoleStatus::Active),
    ] {
        assert_eq!(role_named(&engine, &realm, name).status, status, "{name}");
    }
}

#[test]
fn a_permission_that_comes_back_to_the_file_works_again() {
    let (_tmp, engine, _clock, realm) = engine_with_clock();
    let declared = ["docs.read".to_string()];
    let archived = || {
        engine
            .permission_archived(&realm, &perm("docs.read"))
            .expect("read")
    };
    engine
        .reconcile_permissions(&realm, &declared)
        .expect("declare");
    assert!(!archived());
    engine
        .archive_removed_permissions(&realm, &HashSet::new())
        .expect("archive");
    assert!(archived());
    engine
        .reconcile_permissions(&realm, &declared)
        .expect("declare again");
    assert!(!archived());
}

#[test]
fn only_a_bundle_that_left_the_file_is_deleted() {
    let (_tmp, engine, _clock, realm) = engine_with_clock();
    engine.seed_realm(&realm).expect("seed");
    let bundle = |name: &str| ScopeSpec {
        name: name.to_string(),
        permissions: Some(vec!["docs.read".to_string()]),
    };
    let names = || -> Vec<String> {
        let scopes = engine.export_all_scopes(&realm).expect("export");
        scopes.into_iter().map(|scope| scope.name).collect()
    };
    let built_in = names();
    assert!(built_in.iter().any(|name| name == "openid"));
    engine
        .reconcile_scopes(&realm, &[bundle("read:docs"), bundle("view:docs")])
        .expect("reconcile");
    engine
        .reconcile_scopes(&realm, &[bundle("view:docs")])
        .expect("reconcile");

    let mut expected = built_in;
    expected.push("view:docs".to_string());
    expected.sort();
    let mut left = names();
    left.sort();
    assert_eq!(left, expected);
    assert_eq!(
        engine
            .scope_definitions(&realm, &["view:docs".to_string()], None)
            .expect("definitions"),
        ["docs.read"]
    );
}

#[test]
fn the_bundles_of_a_resource_follow_the_file() {
    let (_tmp, engine, _clock, realm) = engine_with_clock();
    let address = "https://mcp.example.com";
    let uri = Uri::try_from(address.to_string()).expect("uri");
    let declare = |bundles: &[&str]| {
        let resource = ProtectedResource {
            resource_uri: address.to_string(),
            display_name: "MCP".to_string(),
            scopes: bundles
                .iter()
                .map(|name| ScopeBundle {
                    name: (*name).to_string(),
                    display_name: String::new(),
                    description: None,
                    permissions: vec![perm("docs.read")],
                })
                .collect(),
        };
        engine
            .reconcile_protected_resources(&realm, &[resource])
            .expect("reconcile");
        ["mcp:read", "mcp:write"].map(|name| {
            engine
                .resource_scope_permissions(&realm, &uri, name)
                .expect("lookup")
        })
    };
    let held = || ScopeLookup::Bundle(vec![perm("docs.read")]);
    assert_eq!(declare(&["mcp:read", "mcp:write"]), [held(), held()]);
    assert_eq!(declare(&["mcp:write"]), [ScopeLookup::Missing, held()]);
}
