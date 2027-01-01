use std::collections::HashSet;

use super::*;
use crate::rbac::engine::without::Without;
use crate::rbac::types::{OrphanKind, OrphanRef, RoleStatus};

fn grant(realm: &RealmId, user: &UserId, permission: &str, scope: Scope) -> UserPermissionGrant {
    UserPermissionGrant {
        realm_id: realm.clone(),
        user_id: user.clone(),
        permission: perm(permission),
        scope,
        granted_at: Timestamp::from_micros(1),
        granted_by: None,
    }
}

#[test]
fn a_role_name_and_a_group_slug_have_at_most_128_characters() {
    for (length, allowed) in [(128, true), (129, false), (200, false)] {
        let name = "a".repeat(length);
        assert_eq!(
            EmbeddedRbacEngine::validate_role_name(&name).is_ok(),
            allowed,
            "role name of {length}"
        );
        assert_eq!(
            EmbeddedRbacEngine::validate_group_slug(&name).is_ok(),
            allowed,
            "slug of {length}"
        );
    }
}

#[test]
fn a_reserved_permission_is_not_granted_to_a_user() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let reserved = grant(&realm, &user, "hearth.admin", Scope::Realm);
    assert!(matches!(
        engine.grant_user_permission(&realm, &reserved),
        Err(RbacError::ReservedNamespace { .. })
    ));
    assert!(matches!(
        engine.grant_user_permission_while(&realm, &reserved, &[]),
        Err(RbacError::ReservedNamespace { .. })
    ));
    assert_eq!(
        engine.list_user_permissions(&realm, &user).expect("list"),
        Vec::new()
    );
}

#[test]
fn a_permission_is_known_when_it_is_registered_granted_or_in_a_role() {
    let (engine, realm) = mk_engine();
    engine
        .reconcile_permissions(&realm, &["docs.registered".to_string()])
        .expect("register");
    mk_role(&engine, &realm, "reader", "docs.role");
    let granted = grant(&realm, &UserId::generate(), "docs.granted", Scope::Realm);
    engine
        .grant_user_permission(&realm, &granted)
        .expect("grant");
    let unknown = |names: &[&str]| {
        let permissions = names.iter().map(|name| perm(name)).collect();
        engine
            .first_unknown_permission(&realm, permissions)
            .expect("lookup")
    };
    for known in [
        "docs.registered",
        "docs.role",
        "docs.granted",
        "hearth.admin",
    ] {
        assert_eq!(unknown(&[known]), None, "{known}");
    }
    assert_eq!(
        unknown(&["docs.role", "ghost.read"]),
        Some(perm("ghost.read"))
    );
}

#[test]
fn the_same_role_in_another_scope_is_another_assignment() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let roles =
        ["reader", "writer"].map(|name| mk_role(&engine, &realm, name, &format!("docs.{name}")));
    let org_id = OrganizationId::generate();
    let assign = |role: &RoleId, scope: Scope| {
        let request = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role.clone(),
            scope,
            assigned_by: None,
        };
        engine.assign_role(&realm, &request).expect("assign").id
    };
    let ids: HashSet<_> = [
        assign(&roles[0], Scope::Realm),
        assign(
            &roles[0],
            Scope::Org {
                org_id: org_id.clone(),
            },
        ),
        assign(&roles[1], Scope::Realm),
    ]
    .into_iter()
    .collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(
        engine
            .list_user_assignments(&realm, &user)
            .expect("list")
            .len(),
        3
    );
    assert_eq!(
        engine
            .list_user_org_contexts(&realm, &user)
            .expect("contexts"),
        [org_id]
    );
}

#[test]
fn an_assignment_with_an_id_of_an_earlier_version_is_not_doubled() {
    let (engine, realm) = mk_engine();
    let role = mk_role(&engine, &realm, "reader", "docs.read");
    let request = AssignRoleRequest {
        subject: Subject::User(UserId::generate()),
        role_id: role,
        scope: Scope::Realm,
        assigned_by: None,
    };
    let mut old = engine.assign_role(&realm, &request).expect("assign");
    engine.unassign_role(&realm, &old.id).expect("unassign");
    old.id = crate::rbac::types::AssignmentId::generate();
    let id = EmbeddedRbacEngine::ser(&old.id).expect("ser");
    let [primary, by_user, by_role] = EmbeddedRbacEngine::assignment_keys(&old);
    let row = EmbeddedRbacEngine::ser(&old).expect("ser");
    for (key, value) in [(&primary, &row), (&by_user, &id), (&by_role, &id)] {
        engine.store.put(&realm, key, value).expect("old row");
    }
    assert_eq!(engine.assign_role(&realm, &request).expect("again"), old);
}

#[test]
fn references_to_missing_or_archived_roles_and_permissions_are_reported() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let org = OrganizationId::generate();
    engine
        .reconcile_permissions(&realm, &["docs.old".to_string(), "docs.new".to_string()])
        .expect("declare");
    let live = mk_role(&engine, &realm, "live", "docs.new");
    let retired = mk_role(&engine, &realm, "retired", "docs.view");
    let stale = mk_role(&engine, &realm, "stale", "docs.old");
    for role in [&live, &retired] {
        assign(&engine, &realm, &user, role);
    }
    for role in ["live", "retired"] {
        engine
            .add_additional_role(&realm, &org, &user, role, None)
            .expect("extra role");
    }
    assert_eq!(
        engine.orphaned_references(&realm).expect("references"),
        Vec::new()
    );

    engine
        .archive_removed_permissions(&realm, &HashSet::from(["docs.new".to_string()]))
        .expect("archive the permission");
    let archive = UpdateRoleRequest {
        status: Some(RoleStatus::Archived),
        ..UpdateRoleRequest::default()
    };
    engine
        .update_role(&realm, &retired, &archive)
        .expect("archive the role");
    let gone = keys::encode_org_extra_role(&realm, &org, &user, "gone");
    let value = EmbeddedRbacEngine::ser(&"gone").expect("ser");
    engine.store.put(&realm, &gone, &value).expect("old row");

    let orphan = |kind, reference: &str| OrphanRef {
        kind,
        reference: reference.to_string(),
    };
    assert_eq!(
        engine.orphaned_references(&realm).expect("references"),
        [
            orphan(OrphanKind::Permission, "docs.old"),
            orphan(OrphanKind::Role, "retired"),
            orphan(OrphanKind::RoleName, "gone"),
        ]
    );

    engine
        .update_role(&realm, &stale, &archive)
        .expect("archive the holder of the old permission");
    let left = engine.orphaned_references(&realm).expect("references");
    assert!(
        !left.contains(&orphan(OrphanKind::Permission, "docs.old")),
        "an archived role uses no permission: {left:?}"
    );
}

#[test]
fn a_view_without_one_right_reads_everything_else_from_the_engine() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let org = OrganizationId::generate();
    let role = mk_role(&engine, &realm, "extra", "docs.read");
    engine
        .add_additional_role(&realm, &org, &user, "extra", None)
        .expect("extra role");
    let request = CreateGroupRequest {
        name: "Staff".to_string(),
        slug: "staff".to_string(),
        description: None,
    };
    let group = engine.create_group(&realm, &request).expect("group").id;
    let view = Without {
        engine: &engine,
        removal: None,
    };
    assert_eq!(
        view.get_group_slug(&realm, &group).expect("slug"),
        Some("staff".to_string())
    );
    assert_eq!(
        view.get_role_id_by_name(&realm, "extra").expect("role"),
        Some(role)
    );
    assert_eq!(
        view.additional_roles(&realm, &org, &user).expect("roles"),
        ["extra"]
    );
}

#[test]
fn a_replicated_snapshot_ends_what_this_node_remembers() {
    let tmp = tempfile::tempdir().expect("tmp");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1))) as Arc<dyn Clock>;
    let here = EmbeddedRbacEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    let elsewhere = EmbeddedRbacEngine::new(storage, clock);
    let realm = RealmId::generate();
    let user = UserId::generate();
    let role = mk_role(&here, &realm, "reader", "docs.read");
    assign(&here, &realm, &user, &role);
    let held = || {
        here.resolve_permissions(&user, &realm, None, None)
            .expect("resolve")
            .permissions
    };
    assert_eq!(held(), [perm("docs.read")]);

    let assignment = elsewhere
        .list_user_assignments(&realm, &user)
        .expect("list")
        .remove(0);
    elsewhere
        .unassign_role(&realm, &assignment.id)
        .expect("unassign");
    here.on_replicated_snapshot();

    assert_eq!(held(), []);
}
