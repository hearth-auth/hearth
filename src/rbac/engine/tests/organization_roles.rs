use std::collections::BTreeMap;

use super::*;
use crate::rbac::resolve::{MAX_PERMISSIONS_PER_TOKEN, MAX_ROLES_PER_TOKEN};

fn org_role_keys(engine: &EmbeddedRbacEngine, realm: &RealmId) -> usize {
    let prefix = keys::org_extra_role_realm_scan_prefix(realm);
    engine
        .store
        .scan_keys(realm, &prefix, &keys::prefix_end(&prefix))
        .expect("scan")
        .len()
}

#[test]
fn leaving_an_organization_counts_each_right_that_ends() {
    let (engine, realm) = mk_engine();
    let (left, kept) = (OrganizationId::generate(), OrganizationId::generate());
    let (user, other) = (UserId::generate(), UserId::generate());
    let role = mk_role(&engine, &realm, "reader", "docs.read");
    for (org, user) in [(&left, &user), (&kept, &user), (&left, &other)] {
        let scope = Scope::Org {
            org_id: org.clone(),
        };
        engine
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.clone(),
                    scope: scope.clone(),
                    assigned_by: None,
                },
            )
            .expect("assign");
        for permission in ["docs.list", "docs.view"] {
            engine
                .grant_user_permission(
                    &realm,
                    &UserPermissionGrant {
                        realm_id: realm.clone(),
                        user_id: user.clone(),
                        permission: perm(permission),
                        scope: scope.clone(),
                        granted_at: Timestamp::from_micros(1),
                        granted_by: None,
                    },
                )
                .expect("grant");
        }
        engine
            .add_additional_role(&realm, org, user, "reader", None)
            .expect("extra role");
    }

    let removed = engine
        .purge_org_roles_for_user(&realm, &left, &user)
        .expect("leave");
    assert_eq!(removed, 4, "one role, two permissions and one extra role");
    assert_eq!(org_permissions(&engine, &realm, &left, &user), []);
    for (org, user) in [(&kept, &user), (&left, &other)] {
        assert_eq!(org_permissions(&engine, &realm, org, user).len(), 3);
    }

    let removed = engine
        .purge_org_roles_for_org(&realm, &left)
        .expect("the organization ends");
    assert_eq!(removed, 1, "the extra role of the other member");
    assert_eq!(org_role_keys(&engine, &realm), 1, "the other organization");
}

#[test]
fn a_user_who_leaves_the_realm_takes_only_the_own_extra_roles_along() {
    let (engine, realm) = mk_engine();
    let org = OrganizationId::generate();
    let (leaves, stays) = (UserId::generate(), UserId::generate());
    mk_role(&engine, &realm, "reader", "docs.read");
    for user in [&leaves, &stays] {
        engine
            .add_additional_role(&realm, &org, user, "reader", None)
            .expect("extra role");
    }
    engine
        .purge_user_from_realm(&realm, &leaves)
        .expect("leave the realm");
    let left = |user| {
        engine
            .list_additional_roles(&realm, &org, user)
            .expect("list")
    };
    assert_eq!(left(&leaves), Vec::<String>::new());
    assert_eq!(left(&stays), ["reader"]);
}

#[test]
fn a_deleted_role_ends_for_its_extra_role_holders_and_not_for_those_of_a_longer_name() {
    let (engine, realm) = mk_engine();
    let org = OrganizationId::generate();
    let user = UserId::generate();
    let short = mk_role(&engine, &realm, "admin", "docs.read");
    mk_role(&engine, &realm, "super-admin", "docs.delete");
    for role in ["admin", "super-admin"] {
        engine
            .add_additional_role(&realm, &org, &user, role, None)
            .expect("extra role");
    }

    engine.delete_role(&realm, &short, true).expect("delete");

    assert_eq!(
        engine
            .list_additional_roles(&realm, &org, &user)
            .expect("list"),
        ["super-admin"]
    );
    assert_eq!(
        org_permissions(&engine, &realm, &org, &user),
        [perm("docs.delete")]
    );
}

#[test]
fn a_rename_to_a_name_with_old_rows_gives_nothing_to_their_holders() {
    let (engine, realm) = mk_engine();
    let org = OrganizationId::generate();
    let (holder, stranger) = (UserId::generate(), UserId::generate());
    let role = mk_role(&engine, &realm, "billing", "docs.read");
    engine
        .add_additional_role(&realm, &org, &holder, "billing", None)
        .expect("extra role");
    let old = keys::encode_org_extra_role(&realm, &org, &stranger, "finance");
    let value = EmbeddedRbacEngine::ser(&"finance").expect("ser");
    engine.store.put(&realm, &old, &value).expect("old row");

    rename_role(&engine, &realm, &role, "finance");

    assert_eq!(
        org_permissions(&engine, &realm, &org, &holder),
        [perm("docs.read")]
    );
    assert_eq!(org_permissions(&engine, &realm, &org, &stranger), []);
}

#[test]
fn an_import_of_a_grant_belongs_to_the_realm_that_imports() {
    let (engine, realm) = mk_engine();
    let user = UserId::generate();
    let from_elsewhere = UserPermissionGrant {
        realm_id: RealmId::generate(),
        user_id: user.clone(),
        permission: perm("docs.read"),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(1),
        granted_by: None,
    };
    let (rows, _) =
        EmbeddedRbacEngine::stage_user_permission(&engine.store, &realm, &from_elsewhere, false)
            .expect("stage")
            .expect("a new row");
    engine.store.put_batch(&realm, &rows).expect("write");
    let stored = engine.list_user_permissions(&realm, &user).expect("list");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].realm_id, realm);
}

#[test]
fn the_holders_over_a_token_limit_are_counted_for_each_way_to_hold_a_role() {
    let (engine, realm) = mk_engine();
    let org = OrganizationId::generate();
    let many: Vec<Permission> = (0..=MAX_PERMISSIONS_PER_TOKEN)
        .map(|n| perm(&format!("docs.p{n}")))
        .collect();
    let create = |name: &str, permissions: &[Permission], parents: Vec<RoleId>| {
        engine
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: name.to_string(),
                    permissions: permissions.to_vec(),
                    parent_roles: parents,
                    scope_kind: RoleScopeKind::Any,
                    ..CreateRoleRequest::default()
                },
            )
            .expect("role")
            .id
    };
    let half = many.len() / 2;
    let edited = create("edited", &many[..half], vec![]);
    let rest = create("rest", &many[half..], vec![]);
    let between = create("a-between", &[], vec![edited.clone()]);
    let child = create("a-child", &[], vec![between]);
    let group_with = |slug: &str, member: &GroupMember| {
        let request = CreateGroupRequest {
            name: slug.to_string(),
            slug: slug.to_string(),
            description: None,
        };
        let group = engine.create_group(&realm, &request).expect("group").id;
        engine
            .add_group_member(&realm, &group, member)
            .expect("member");
        group
    };

    let [direct, by_child, nested, in_org, under_the_limit] = [(); 5].map(|()| UserId::generate());
    assign(&engine, &realm, &direct, &edited);
    assign(&engine, &realm, &by_child, &child);
    let inner = group_with("inner", &GroupMember::User(nested.clone()));
    let outer = group_with("outer", &GroupMember::Group(inner));
    engine
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::Group(outer),
                role_id: edited.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign the group");
    engine
        .add_additional_role(&realm, &org, &in_org, "edited", None)
        .expect("extra role");
    for user in [&direct, &by_child, &nested, &in_org] {
        assign(&engine, &realm, user, &rest);
    }
    assign(&engine, &realm, &under_the_limit, &edited);

    let over = |role: &RoleId, max_holders| {
        engine
            .holders_over_a_token_limit(&realm, std::slice::from_ref(role), max_holders)
            .expect("count")
    };
    let limit = (
        "permissions_per_token".to_string(),
        MAX_PERMISSIONS_PER_TOKEN,
    );
    for role in [&edited, &rest] {
        assert_eq!(over(role, 100), BTreeMap::from([(limit.clone(), 4)]));
    }
    assert_eq!(over(&edited, 0), BTreeMap::new(), "no holder is looked at");
    const { assert!(MAX_ROLES_PER_TOKEN > 4, "the roles stay under their limit") };
}

#[test]
fn a_preview_of_a_restore_says_what_the_restore_does() {
    use crate::core::ImportOutcome;
    use crate::rbac::types::{OrganizationRoleGrant, RbacImportRecords};

    let (engine, realm) = mk_engine();
    let stored = mk_role(&engine, &realm, "reader", "docs.read");
    let role = RoleEngine::get_role(&engine, &realm, &stored)
        .expect("read")
        .expect("role");
    for (overwrite, outcome) in [
        (false, ImportOutcome::Skipped),
        (true, ImportOutcome::Overwritten),
    ] {
        let roles = std::slice::from_ref(&role);
        for answers in [
            engine.preview_records(&realm, RbacImportRecords::Roles(roles), overwrite),
            engine.import_records(&realm, RbacImportRecords::Roles(roles), overwrite),
        ] {
            assert_eq!(answers[0].as_ref().expect("answer"), &outcome);
        }
    }

    let preview = |role_name: &str, role_id: &RoleId, overwrite| {
        let grant = OrganizationRoleGrant {
            org_id: OrganizationId::generate(),
            user_id: UserId::generate(),
            role_name: role_name.to_string(),
            role_id: Some(role_id.clone()),
        };
        let records = RbacImportRecords::OrganizationRoles(std::slice::from_ref(&grant));
        engine.preview_records(&realm, records, overwrite).remove(0)
    };
    let from_archive = RoleId::generate();
    for overwrite in [false, true] {
        for (name, id) in [("reader", &stored), ("writer", &from_archive)] {
            let outcome = preview(name, id, overwrite).expect("preview");
            assert_eq!(outcome, ImportOutcome::Created, "{name}");
        }
    }
    let renamed = preview("old-name", &stored, false);
    assert!(
        matches!(renamed, Err(RbacError::RoleNotFound)),
        "a stored role keeps its new name: {renamed:?}"
    );
    let replaced = preview("old-name", &stored, true).expect("preview");
    assert_eq!(replaced, ImportOutcome::Created);
}
