use super::*;
use crate::rbac::types::{RoleScopeKind, RoleStatus};

#[test]
fn seeding_gives_a_built_in_role_back_what_an_earlier_file_took_from_it() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let stored = |name: &str| {
        let role = engine.get_role_by_name(&realm, name).expect("read");
        role.expect("a built-in role")
    };
    for (name, only_permissions) in [
        ("realm.admin", false),
        ("org.owner", false),
        ("realm.admin", true),
        ("org.owner", true),
    ] {
        let before = stored(name);
        engine
            .modify_role(&realm, &before.id, None, |role| {
                role.permissions = Vec::new();
                role.yaml_managed = true;
                if !only_permissions {
                    role.parent_roles = Vec::new();
                    role.scope_kind = RoleScopeKind::Any;
                    role.status = RoleStatus::Archived;
                }
                Ok(())
            })
            .expect("what earlier versions did");

        engine.seed_realm(&realm).expect("the next start");

        assert_eq!(stored(name), before, "only permissions: {only_permissions}");
    }
}

#[test]
fn seeding_leaves_a_built_in_role_that_was_changed_by_hand() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let member = engine.get_role_by_name(&realm, "realm.member");
    let member = member.expect("read").expect("a built-in role").id;
    let more = UpdateRoleRequest {
        permissions: Some(vec![perm("docs.read")]),
        ..Default::default()
    };
    let changed = engine.update_role(&realm, &member, &more).expect("update");

    engine.seed_realm(&realm).expect("the next start");

    let stored = engine
        .get_role_by_name(&realm, "realm.member")
        .expect("read");
    assert_eq!(stored, Some(changed));
}

fn seeded_role(engine: &EmbeddedRbacEngine, realm: &RealmId, name: &str) -> Role {
    let role = engine.get_role_by_name(realm, name).expect("read");
    role.expect("a built-in role")
}

#[test]
fn a_built_in_role_keeps_its_name_its_permissions_and_its_place() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let admin = seeded_role(&engine, &realm, "realm.admin");
    let owner = seeded_role(&engine, &realm, "org.owner");
    let renamed = UpdateRoleRequest {
        name: Some("boss".to_string()),
        ..Default::default()
    };
    let emptied = UpdateRoleRequest {
        permissions: Some(vec![perm("docs.view")]),
        ..Default::default()
    };
    let archived = UpdateRoleRequest {
        status: Some(RoleStatus::Archived),
        ..Default::default()
    };
    let moved = UpdateRoleRequest {
        scope_kind: Some(RoleScopeKind::Any),
        ..Default::default()
    };
    let orphaned = UpdateRoleRequest {
        parent_roles: Some(Vec::new()),
        ..Default::default()
    };
    for (role, change) in [
        (&admin, renamed),
        (&admin, emptied),
        (&admin, archived),
        (&admin, moved),
        (&owner, orphaned),
    ] {
        let refused = engine.update_role(&realm, &role.id, &change);
        assert!(
            matches!(&refused, Err(RbacError::BuiltInRole { name }) if *name == role.name),
            "{change:?}: {refused:?}"
        );
    }
    let deleted = engine.delete_role(&realm, &admin.id, true);
    assert!(
        matches!(&deleted, Err(RbacError::BuiltInRole { name }) if name == "realm.admin"),
        "{deleted:?}"
    );
    assert_eq!(seeded_role(&engine, &realm, "realm.admin"), admin);
    assert_eq!(seeded_role(&engine, &realm, "org.owner"), owner);
}

#[test]
fn a_built_in_role_takes_a_new_description_and_more_permissions() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let admin = seeded_role(&engine, &realm, "realm.admin");
    let wider = UpdateRoleRequest {
        description: Some(Some("Runs this realm".to_string())),
        permissions: Some([admin.permissions.clone(), vec![perm("docs.view")]].concat()),
        ..Default::default()
    };

    let changed = engine
        .update_role(&realm, &admin.id, &wider)
        .expect("update");

    assert_eq!(changed.description.as_deref(), Some("Runs this realm"));
    assert_eq!(changed.permissions.len(), admin.permissions.len() + 1);

    let owner = seeded_role(&engine, &realm, "org.owner");
    assert_eq!(owner.parent_roles.len(), 1);
    let described = UpdateRoleRequest {
        description: Some(Some("Owns this organization".to_string())),
        ..Default::default()
    };
    let changed = engine
        .update_role(&realm, &owner.id, &described)
        .expect("the parents stay");
    assert_eq!(changed.parent_roles, owner.parent_roles);
}

#[test]
fn a_built_in_role_that_was_emptied_before_can_be_filled_again_but_with_its_own_only() {
    let (engine, realm) = mk_engine();
    engine.seed_realm(&realm).expect("seed");
    let clients = seeded_role(&engine, &realm, "hearth.clients.admin");
    engine
        .modify_role(&realm, &clients.id, None, |role| {
            role.permissions = Vec::new();
            Ok(())
        })
        .expect("what earlier versions allowed");
    let with = |name: &str| UpdateRoleRequest {
        permissions: Some(vec![perm(name)]),
        ..Default::default()
    };

    let foreign = engine.update_role(&realm, &clients.id, &with("hearth.admin"));
    let own = engine.update_role(&realm, &clients.id, &with("hearth.clients.admin"));

    assert!(
        matches!(foreign, Err(RbacError::ReservedNamespace { .. })),
        "{foreign:?}"
    );
    assert_eq!(own.expect("own").permissions, clients.permissions);
}
