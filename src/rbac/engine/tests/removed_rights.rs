use std::collections::HashSet;

use super::*;
use crate::rbac::types::{AccessRemoval, GroupId, RoleStatus};

fn mk_group(engine: &EmbeddedRbacEngine, realm: &RealmId, slug: &str) -> GroupId {
    let request = CreateGroupRequest {
        name: slug.to_string(),
        slug: slug.to_string(),
        description: None,
    };
    engine.create_group(realm, &request).expect("group").id
}

fn assign_to(engine: &EmbeddedRbacEngine, realm: &RealmId, subject: Subject, role: &RoleId) {
    let request = AssignRoleRequest {
        subject,
        role_id: role.clone(),
        scope: Scope::Realm,
        assigned_by: None,
    };
    engine.assign_role(realm, &request).expect("assign");
}

fn held(engine: &EmbeddedRbacEngine, realm: &RealmId, user: &UserId) -> Vec<String> {
    let resolved = engine.resolve_permissions(user, realm, None, None);
    names(&resolved.expect("resolve").permissions)
}

fn names(permissions: &[Permission]) -> Vec<String> {
    let mut names: Vec<String> = permissions.iter().map(|p| p.as_str().to_string()).collect();
    names.sort();
    names
}

#[test]
fn an_archived_permission_or_role_gives_nothing() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let declared = ["docs.read", "docs.delete"].map(str::to_string);
    engine
        .reconcile_permissions(&realm, &declared)
        .expect("declare");
    let writer = mk_role(&engine, &realm, "writer", "docs.delete");
    let reader = mk_role(&engine, &realm, "reader", "docs.read");
    let viewer = mk_role(&engine, &realm, "viewer", "docs.view");
    for role in [&writer, &reader, &viewer] {
        assign(&engine, &realm, &user, role);
    }
    assert_eq!(
        held(&engine, &realm, &user),
        ["docs.delete", "docs.read", "docs.view"]
    );

    let still_declared = HashSet::from(["docs.read".to_string()]);
    engine
        .archive_removed_permissions(&realm, &still_declared)
        .expect("archive");
    assert_eq!(held(&engine, &realm, &user), ["docs.read", "docs.view"]);
    let as_seen_by_the_guard = engine.resolve_without(&user, &realm, None, None);
    assert_eq!(
        names(&as_seen_by_the_guard.expect("resolve").permissions),
        ["docs.read", "docs.view"]
    );

    let archive = UpdateRoleRequest {
        status: Some(RoleStatus::Archived),
        ..UpdateRoleRequest::default()
    };
    engine
        .update_role(&realm, &viewer, &archive)
        .expect("archive the role");
    assert_eq!(held(&engine, &realm, &user), ["docs.read"]);
}

#[test]
fn a_removal_is_foreseen_exactly() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let member = GroupMember::User(user.clone());
    let [direct, by_group, by_team, edited, other] = ["direct", "group", "team", "edited", "other"]
        .map(|name| mk_role(&engine, &realm, name, &format!("docs.{name}")));
    let [group, team, unrelated] =
        ["group", "team", "unrelated"].map(|slug| mk_group(&engine, &realm, slug));
    for role in [&direct, &edited, &other] {
        assign(&engine, &realm, &user, role);
    }
    for (group, role) in [(&group, &by_group), (&team, &by_team)] {
        assign_to(&engine, &realm, Subject::Group(group.clone()), role);
        engine
            .add_group_member(&realm, group, &member)
            .expect("member");
    }
    let grants = ["docs.grant", "docs.grant2"].map(perm);
    for permission in &grants {
        let grant = UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: user.clone(),
            permission: permission.clone(),
            scope: Scope::Realm,
            granted_at: Timestamp::from_micros(1),
            granted_by: None,
        };
        engine.grant_user_permission(&realm, &grant).expect("grant");
    }
    let emptied = UpdateRoleRequest {
        permissions: Some(vec![]),
        ..UpdateRoleRequest::default()
    };
    let foreseen = |removal: &AccessRemoval| {
        let after = engine.resolve_without(&user, &realm, None, Some(removal));
        names(&after.expect("resolve").permissions)
    };

    let assignment = engine
        .list_user_assignments(&realm, &user)
        .expect("assignments")
        .into_iter()
        .find(|a| a.role_id == other)
        .expect("the assignment of the role")
        .id;

    let everything = held(&engine, &realm, &user);
    assert_eq!(everything.len(), 7, "{everything:?}");
    for harmless in [
        AccessRemoval::Group(unrelated),
        AccessRemoval::Member(group.clone(), GroupMember::User(UserId::generate())),
        AccessRemoval::Role(RoleId::generate()),
        AccessRemoval::Permission(UserId::generate(), grants[0].clone(), Scope::Realm),
    ] {
        assert_eq!(foreseen(&harmless), everything, "{harmless:?}");
    }

    for removal in [
        AccessRemoval::Assignment(assignment),
        AccessRemoval::Role(direct),
        AccessRemoval::RoleUpdate(edited, emptied),
        AccessRemoval::Member(group, member),
        AccessRemoval::Group(team),
        AccessRemoval::Permission(user.clone(), grants[0].clone(), Scope::Realm),
    ] {
        let before = held(&engine, &realm, &user);
        let expected = foreseen(&removal);
        match &removal {
            AccessRemoval::Role(role) => engine.delete_role(&realm, role, true),
            AccessRemoval::RoleUpdate(role, update) => {
                engine.update_role(&realm, role, update).map(|_| ())
            }
            AccessRemoval::Member(group, member) => {
                engine.remove_group_member(&realm, group, member)
            }
            AccessRemoval::Group(group) => engine.delete_group(&realm, group),
            AccessRemoval::Permission(user, permission, scope) => {
                engine.revoke_user_permission(&realm, user, permission, scope)
            }
            AccessRemoval::Assignment(id) => engine.unassign_role(&realm, id),
        }
        .expect("remove");
        let after = held(&engine, &realm, &user);
        assert_eq!(after.len(), before.len() - 1, "{removal:?}");
        assert_eq!(expected, after, "{removal:?}");
    }
}

#[test]
fn the_first_administrator_stays_the_first() {
    let (engine, system) = mk_engine();
    let (first, second) = (UserId::generate(), UserId::generate());
    let claim = |user: &UserId| {
        let holder = engine.claim_first_administrator(&system, user);
        holder.expect("claim")
    };
    assert_eq!(engine.first_administrator(&system).expect("read"), None);
    assert_eq!(claim(&first), first);
    assert_eq!(claim(&second), first, "a later claim changes nothing");
    assert_eq!(
        engine.first_administrator(&system).expect("read"),
        Some(first)
    );
}

#[test]
fn a_name_cannot_hold_the_separator_of_the_stored_keys() {
    let (engine, realm) = mk_engine();
    for name in ["", "docs:owner", "docs owner"] {
        let role = engine.create_role(
            &realm,
            &CreateRoleRequest {
                name: name.to_string(),
                ..CreateRoleRequest::default()
            },
        );
        assert!(
            matches!(role, Err(RbacError::InvalidRoleName { .. })),
            "{name:?}: {role:?}"
        );
        let group = engine.create_group(
            &realm,
            &CreateGroupRequest {
                name: "Group".to_string(),
                slug: name.to_string(),
                description: None,
            },
        );
        assert!(
            matches!(group, Err(RbacError::InvalidGroupSlug { .. })),
            "{name:?}: {group:?}"
        );
    }
}
