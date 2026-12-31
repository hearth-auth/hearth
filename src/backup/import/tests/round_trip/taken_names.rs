use super::*;
use crate::core::OrganizationId;
use crate::identity::Organization;
use crate::rbac::{GroupId, RoleId};

fn create_role(rig: &TestRig, realm: &RealmId, permission: &str) -> RoleId {
    rig.rbac
        .create_role(
            realm,
            &CreateRoleRequest {
                name: "billing".to_string(),
                permissions: vec![Permission::new(permission).expect("permission")],
                scope_kind: RoleScopeKind::Any,
                ..CreateRoleRequest::default()
            },
        )
        .expect("role")
        .id
}

fn create_group(rig: &TestRig, realm: &RealmId) -> GroupId {
    rig.rbac
        .create_group(
            realm,
            &CreateGroupRequest {
                name: "Staff".to_string(),
                slug: "staff".to_string(),
                description: None,
            },
        )
        .expect("group")
        .id
}

fn create_organization(rig: &TestRig, realm: &RealmId) -> Organization {
    rig.identity
        .create_organization(
            realm,
            &CreateOrganizationRequest {
                name: "Acme".to_string(),
                slug: "acme".to_string(),
                ..CreateOrganizationRequest::default()
            },
        )
        .expect("organization")
}

fn assign(rig: &TestRig, realm: &RealmId, subject: Subject, role_id: &RoleId) {
    rig.rbac
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject,
                role_id: role_id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
}

fn archived_realm(source: &TestRig) -> (RealmId, UserId, OrganizationId) {
    let (realm, ada) = realm_with_user(source);
    let role = create_role(source, &realm, "invoice.read");
    assign(source, &realm, Subject::User(ada.clone()), &role);
    let group = create_group(source, &realm);
    source
        .rbac
        .add_group_member(&realm, &group, &GroupMember::User(ada.clone()))
        .expect("group member");
    let org = create_organization(source, &realm).id().clone();
    source
        .identity
        .add_member(&realm, &org, &ada, OrganizationRole::Member)
        .expect("organization member");
    source
        .rbac
        .add_additional_role(&realm, &org, &ada, "billing", None)
        .expect("extra role");
    (realm, ada, org)
}

fn live_realm(realm: &RealmId) -> TestRig {
    let target = make_rig();
    target
        .identity
        .import_realm(
            &CreateRealmRequest {
                name: SLUG.to_string(),
                config: None,
            },
            Some(realm.clone()),
            None,
            None,
        )
        .expect("live realm");
    target
}

fn permissions(rig: &TestRig, realm: &RealmId, user: &UserId) -> Vec<String> {
    let resolved = rig
        .rbac
        .resolve_permissions(user, realm, None, None)
        .expect("resolve");
    resolved
        .permissions
        .iter()
        .map(|permission| permission.as_str().to_string())
        .collect()
}

#[test]
fn a_restore_does_not_take_a_name_from_a_record_of_the_live_realm() {
    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let source = make_rig();
        let (realm, ada, archived_org) = archived_realm(&source);
        let target = live_realm(&realm);
        let role = create_role(&target, &realm, "docs.delete");
        let group = create_group(&target, &realm);
        let org = create_organization(&target, &realm);

        let report = restored_as(&source, &realm, &target, mode.clone());

        let found = target.rbac.get_role_by_name(&realm, "billing");
        assert_eq!(found.expect("read").map(|r| r.id), Some(role));
        let found = target.rbac.get_group_by_slug(&realm, "staff");
        assert_eq!(found.expect("read").map(|g| g.id), Some(group));
        let found = target.identity.get_organization_by_slug(&realm, "acme");
        assert_eq!(
            found.expect("read").as_ref().map(Organization::id),
            Some(org.id())
        );
        let archived = target.identity.get_organization(&realm, &archived_org);
        assert_eq!(archived.expect("read"), None);
        assert_eq!(permissions(&target, &realm, &ada), Vec::<String>::new());
        assert_eq!(report.users.created, 1);
        for (family, counts) in report.families() {
            let refused = matches!(
                family,
                "roles"
                    | "groups"
                    | "organizations"
                    | "assignments"
                    | "group_memberships"
                    | "organization_memberships"
                    | "organization_roles"
            );
            assert_eq!(counts.errored, u64::from(refused), "{family} {mode:?}");
        }
        for name in ["billing", "Staff", "acme"] {
            let named = report
                .conflicts
                .iter()
                .any(|c| c.identifier == name && c.reason.contains("not restored: another"));
            assert!(named, "{name}: {:?}", report.conflicts);
        }
    }
}

#[test]
fn a_restore_grants_with_the_live_role_when_it_is_the_same_role() {
    let source = make_rig();
    let (realm, ada, _) = archived_realm(&source);
    let target = live_realm(&realm);
    let role = create_role(&target, &realm, "invoice.read");

    let report = restored(&source, &realm, &target);

    assert_eq!(report.errored(), 0, "{:?}", report.conflicts);
    assert_eq!(report.roles.skipped, 1);
    assert_eq!(permissions(&target, &realm, &ada), ["invoice.read"]);
    let found = target.rbac.get_role_by_name(&realm, "billing");
    assert_eq!(found.expect("read").map(|r| r.id), Some(role));
}

#[test]
fn a_restored_operator_holds_the_seeded_role_of_the_running_server() {
    let system = RealmId::new(uuid::Uuid::nil());
    let source = make_rig();
    source.rbac.seed_realm(&system).expect("seed");
    let operator = source
        .identity
        .create_admin_user(&CreateUserRequest {
            email: "operator@example.com".to_string(),
            display_name: "Operator".to_string(),
            ..CreateUserRequest::default()
        })
        .expect("operator")
        .id()
        .clone();
    let role = |rig: &TestRig| {
        rig.rbac
            .get_role_by_name(&system, "realm.admin")
            .expect("read")
            .expect("seeded")
            .id
    };
    assign(
        &source,
        &system,
        Subject::User(operator.clone()),
        &role(&source),
    );
    let target = make_rig();
    target.rbac.seed_realm(&system).expect("seed");
    let live = role(&target);

    let report = restored(&source, &system, &target);

    assert_eq!(report.errored(), 0, "{:?}", report.conflicts);
    assert_eq!(role(&target), live);
    let held = permissions(&target, &system, &operator);
    assert!(held.contains(&"hearth.admin".to_string()), "{held:?}");
}

#[test]
fn a_restore_into_a_live_realm_names_the_users_and_rights_that_come_back() {
    let source = make_rig();
    let (realm, ada) = realm_with_user(&source);
    let role = create_role(&source, &realm, "invoice.read");
    assign(&source, &realm, Subject::User(ada.clone()), &role);
    let ada_email = source
        .identity
        .get_user(&realm, &ada)
        .expect("read")
        .expect("user")
        .email()
        .to_string();
    let target = make_rig();
    let first = restored_as(&source, &realm, &target, RestoreMode::Merge);
    assert_eq!(first.returned, None);
    target.identity.delete_user(&realm, &ada).expect("delete");

    let report = restored_as(&source, &realm, &target, RestoreMode::Merge);

    let returned: Vec<_> = report
        .returned
        .expect("a live realm")
        .into_iter()
        .map(|record| (record.entity_type, record.identifier))
        .collect();
    let assignment = format!("role {} of user {}", role.as_uuid(), ada.as_uuid());
    assert_eq!(returned, [("user", ada_email), ("assignment", assignment)]);
}
