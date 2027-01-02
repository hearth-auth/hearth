use super::user_write_races::Fixture;
use super::*;

use std::sync::Arc;

use crate::core::{OrganizationId, PageRequest};
use crate::identity::{
    CreateOrganizationRequest, CreateScimUserRequest, ExternalIdChange, OrganizationRole,
    OrganizationStatus, UpdateOrganizationRequest, UpdateScimOrganizationRequest,
    UpdateScimUserRequest,
};
use crate::rbac::{CreateRoleRequest, Permission, RoleScopeKind};

const DIRECTORY_ID: &str = "directory-1";

fn new_scim_user(email: &str, external_id: Option<&str>) -> CreateScimUserRequest {
    CreateScimUserRequest {
        user: CreateUserRequest {
            email: email.to_string(),
            display_name: "Someone".to_string(),
            ..CreateUserRequest::default()
        },
        status: UserStatus::Active,
        external_id: external_id.map(str::to_string),
        reuse_reserved_email: false,
        audit: None,
    }
}

fn renamed(name: &str) -> UpdateScimUserRequest {
    UpdateScimUserRequest {
        user: UpdateUserRequest {
            display_name: Some(name.to_string()),
            ..UpdateUserRequest::default()
        },
        external_id: ExternalIdChange::Keep,
        expected_updated_at: None,
        audit: None,
    }
}

fn org_named(slug: &str) -> CreateOrganizationRequest {
    CreateOrganizationRequest {
        name: slug.to_string(),
        slug: slug.to_string(),
        description: None,
        config: None,
        attributes: BTreeMap::new(),
    }
}

fn group(f: &Fixture, slug: &str) -> OrganizationId {
    f.engine
        .create_scim_organization(&f.realm, &org_named(slug), None)
        .expect("group")
        .id()
        .clone()
}

fn user(f: &Fixture, email: &str) -> UserId {
    f.create(email).expect("user").id().clone()
}

fn users_in(f: &Fixture) -> usize {
    f.engine
        .list_users(&f.realm, &PageRequest::new(0, 10))
        .expect("list users")
        .items
        .len()
}

#[test]
fn an_address_given_to_a_new_user_no_longer_leads_to_its_former_owner() {
    const ADDRESS: &str = "first@example.com";
    let f = Fixture::new();
    let owner = user(&f, ADDRESS);
    f.engine
        .update_user(
            &f.realm,
            &owner,
            &UpdateUserRequest {
                email: Some("second@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("new address");
    let former_owner = || {
        f.engine
            .get_user_by_former_email(&f.realm, ADDRESS)
            .expect("lookup by former address")
            .map(|user| user.id().clone())
    };
    assert_eq!(former_owner(), Some(owner));

    let mut request = new_scim_user(ADDRESS, None);
    let refused = f.engine.create_scim_user(&f.realm, &request);
    assert!(
        matches!(refused, Err(IdentityError::EmailReserved)),
        "{refused:?}"
    );
    request.reuse_reserved_email = true;
    f.engine
        .create_scim_user(&f.realm, &request)
        .expect("the directory may use the address again");
    assert_eq!(former_owner(), None);
}

#[test]
fn one_directory_id_sent_twice_at_once_makes_one_user() {
    let f = Fixture::new();
    f.after_reading(
        keys::encode_scim_ext_user_key(DIRECTORY_ID),
        |engine, realm| {
            engine
                .create_scim_user(realm, &new_scim_user("a@example.com", Some(DIRECTORY_ID)))
                .expect("the first to write wins");
        },
    );

    let second = f.engine.create_scim_user(
        &f.realm,
        &new_scim_user("b@example.com", Some(DIRECTORY_ID)),
    );

    f.assert_hook_ran();
    assert!(matches!(
        second,
        Err(IdentityError::DuplicateScimExternalId)
    ));
    assert_eq!(users_in(&f), 1);
}

#[test]
fn one_directory_id_given_to_two_groups_at_once_stays_with_the_first() {
    let f = Fixture::new();
    let first = group(&f, "first");
    f.after_reading(
        keys::encode_scim_ext_group_key(DIRECTORY_ID),
        move |engine, realm| {
            engine
                .set_scim_group_external_id(realm, &first, DIRECTORY_ID)
                .expect("the first to write wins");
        },
    );

    let second =
        f.engine
            .create_scim_organization(&f.realm, &org_named("second"), Some(DIRECTORY_ID));

    f.assert_hook_ran();
    assert!(matches!(
        second,
        Err(IdentityError::DuplicateScimExternalId)
    ));
    let owner = f
        .engine
        .find_group_by_scim_external_id(&f.realm, DIRECTORY_ID)
        .expect("find")
        .expect("owner");
    assert_eq!(owner.slug(), "first");
    assert!(f
        .engine
        .get_organization_by_slug(&f.realm, "second")
        .expect("lookup")
        .is_none());
}

#[test]
fn an_update_for_an_old_version_of_a_user_changes_nothing() {
    let f = Fixture::new();
    let id = user(&f, "a@example.com");
    let version = f.stored(&id).expect("user").updated_at();
    let (target, clock) = (id.clone(), Arc::clone(&f.clock));
    f.after_reading(keys::encode_user_id(&id), move |engine, realm| {
        clock.advance(1);
        engine
            .update_scim_user(realm, &target, &renamed("First"), None)
            .expect("the first to write wins");
    });

    let second = f.engine.update_scim_user(
        &f.realm,
        &id,
        &UpdateScimUserRequest {
            external_id: ExternalIdChange::Set(DIRECTORY_ID.to_string()),
            expected_updated_at: Some(version),
            ..renamed("Second")
        },
        None,
    );

    f.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::VersionMismatch)));
    assert_eq!(f.stored(&id).expect("user").display_name(), "First");
    assert_eq!(
        f.engine.get_scim_external_id(&f.realm, &id).expect("id"),
        None
    );
}

#[test]
fn an_update_for_an_old_version_of_a_group_changes_nothing() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let member = user(&f, "a@example.com");
    let stored = |f: &Fixture| {
        f.engine
            .get_organization(&f.realm, &org)
            .expect("read")
            .expect("group")
    };
    let version = stored(&f).updated_at();
    let (target, clock) = (org.clone(), Arc::clone(&f.clock));
    f.after_reading(keys::encode_org_id(&org), move |engine, realm| {
        clock.advance(1);
        engine
            .add_member(realm, &target, &member, OrganizationRole::Member)
            .expect("a member joins first");
    });

    let update = f.engine.update_scim_organization(
        &f.realm,
        &org,
        &UpdateScimOrganizationRequest {
            name: Some("Renamed".to_string()),
            expected_updated_at: Some(version),
            ..UpdateScimOrganizationRequest::default()
        },
    );

    f.assert_hook_ran();
    assert!(matches!(update, Err(IdentityError::VersionMismatch)));
    assert_eq!(stored(&f).name(), "group");
}

#[test]
fn a_suspension_during_a_scim_rename_is_kept() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let target = org.clone();
    f.after_reading(keys::encode_org_id(&org), move |engine, realm| {
        engine
            .update_organization(
                realm,
                &target,
                &UpdateOrganizationRequest {
                    status: Some(OrganizationStatus::Suspended),
                    ..UpdateOrganizationRequest::default()
                },
            )
            .expect("suspend");
    });

    f.engine
        .update_scim_organization(
            &f.realm,
            &org,
            &UpdateScimOrganizationRequest {
                name: Some("Renamed".to_string()),
                ..UpdateScimOrganizationRequest::default()
            },
        )
        .expect("rename");

    f.assert_hook_ran();
    let updated = f
        .engine
        .get_organization(&f.realm, &org)
        .expect("read")
        .expect("group");
    assert_eq!(updated.name(), "Renamed");
    assert_eq!(updated.status(), OrganizationStatus::Suspended);
}

#[test]
fn a_user_switched_off_during_a_scim_rename_stays_off() {
    let f = Fixture::new();
    let id = user(&f, "a@example.com");
    let target = id.clone();
    f.after_reading(keys::encode_user_id(&id), move |engine, realm| {
        let mut off = renamed("Off");
        off.user.status = Some(UserStatus::Disabled);
        engine
            .update_scim_user(realm, &target, &off, None)
            .expect("switch off");
    });

    let change = f
        .engine
        .update_scim_user(&f.realm, &id, &renamed("Renamed"), None)
        .expect("rename");

    f.assert_hook_ran();
    assert_eq!(change.before.status(), UserStatus::Disabled);
    assert_eq!(change.before.display_name(), "Off");
    assert_eq!(change.after.display_name(), "Renamed");
    assert!(!change.external_id_changed);
    let stored = f.stored(&id).expect("user");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert_eq!(stored.display_name(), "Renamed");
}

#[test]
fn a_role_change_does_not_bring_a_removed_member_back() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let id = user(&f, "a@example.com");
    f.engine
        .add_member(&f.realm, &org, &id, OrganizationRole::Member)
        .expect("add");
    let (target, member) = (org.clone(), id.clone());
    f.after_reading(
        keys::encode_membership_by_org(&org, &id),
        move |engine, realm| {
            engine
                .remove_member(realm, &target, &member)
                .expect("remove");
        },
    );

    let changed = f
        .engine
        .update_member_role(&f.realm, &org, &id, OrganizationRole::Admin);

    f.assert_hook_ran();
    assert!(matches!(changed, Err(IdentityError::NotAMember)));
    assert!(f
        .engine
        .get_membership(&f.realm, &org, &id)
        .expect("read")
        .is_none());
}

#[test]
fn a_member_promoted_during_a_scim_change_is_not_removed() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let (lead, new) = (user(&f, "lead@example.com"), user(&f, "new@example.com"));
    f.engine
        .add_member(&f.realm, &org, &lead, OrganizationRole::Member)
        .expect("add");
    let (target, member) = (org.clone(), lead.clone());
    f.after_reading(keys::encode_user_id(&new), move |engine, realm| {
        engine
            .update_member_role(realm, &target, &member, OrganizationRole::Admin)
            .expect("promote");
    });

    let update = f.engine.update_scim_organization(
        &f.realm,
        &org,
        &UpdateScimOrganizationRequest {
            name: Some("Renamed".to_string()),
            add_members: vec![new.clone()],
            remove_members: vec![lead.clone()],
            ..UpdateScimOrganizationRequest::default()
        },
    );

    f.assert_hook_ran();
    assert!(matches!(
        update,
        Err(IdentityError::OrganizationAdministrator { user_id }) if user_id == lead
    ));
    let members = f
        .engine
        .list_members(&f.realm, &org, None, 10)
        .expect("members")
        .items;
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role(), OrganizationRole::Admin);
    let stored = f.engine.get_organization(&f.realm, &org).expect("read");
    assert_eq!(stored.expect("group").name(), "group");
}

#[test]
fn a_member_added_during_a_group_delete_leaves_no_membership_behind() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let id = user(&f, "a@example.com");
    let (target, member) = (org.clone(), id.clone());
    f.after_reading(
        keys::encode_scim_ext_group_fwd_key(&org),
        move |engine, realm| {
            engine
                .add_member(realm, &target, &member, OrganizationRole::Member)
                .expect("add");
        },
    );

    f.engine
        .delete_organization(&f.realm, &org)
        .expect("delete");

    f.assert_hook_ran();
    assert!(f
        .engine
        .get_organization(&f.realm, &org)
        .expect("read")
        .is_none());
    let left = f
        .engine
        .list_user_organizations(&f.realm, &id, None, 10)
        .expect("memberships")
        .items;
    assert!(left.is_empty(), "{left:?}");
}

fn add_and_remove(add: &[&UserId], remove: &[&UserId]) -> UpdateScimOrganizationRequest {
    UpdateScimOrganizationRequest {
        add_members: add.iter().copied().cloned().collect(),
        remove_members: remove.iter().copied().cloned().collect(),
        ..UpdateScimOrganizationRequest::default()
    }
}

fn member_count(f: &Fixture, org: &OrganizationId) -> usize {
    f.engine
        .list_members(&f.realm, org, None, 10)
        .expect("members")
        .items
        .len()
}

#[test]
fn removing_a_member_removes_their_organization_roles_in_the_same_write() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let (leaver, stays) = (user(&f, "a@example.com"), user(&f, "b@example.com"));
    f.engine
        .rbac
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: "billing".to_string(),
                description: None,
                permissions: vec![Permission::new("invoices.read").expect("permission")],
                parent_roles: Vec::new(),
                scope_kind: RoleScopeKind::Organization,
            },
        )
        .expect("role");
    for id in [&leaver, &stays] {
        f.engine
            .add_member(&f.realm, &org, id, OrganizationRole::Member)
            .expect("add");
        f.engine
            .rbac
            .add_additional_role(&f.realm, &org, id, "billing", None)
            .expect("grant");
    }
    let roles = |id: &UserId| {
        f.engine
            .rbac
            .list_additional_roles(&f.realm, &org, id)
            .expect("roles")
            .len()
    };
    let may_read_invoices = |id: &UserId| {
        !f.engine
            .rbac
            .resolve_permissions(id, &f.realm, Some(&org), None)
            .expect("resolve")
            .permissions
            .is_empty()
    };
    assert!(may_read_invoices(&leaver));
    f.fail_single_deletes();

    f.engine
        .update_scim_organization(&f.realm, &org, &add_and_remove(&[], &[&leaver]))
        .expect("the change needs no second step");

    assert_eq!((roles(&leaver), roles(&stays)), (0, 1));
    assert!(!may_read_invoices(&leaver));
    assert!(may_read_invoices(&stays));
    assert_eq!(member_count(&f, &org), 1);
}

#[test]
fn a_user_deleted_during_a_scim_change_does_not_join() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let (first, second) = (user(&f, "a@example.com"), user(&f, "b@example.com"));
    let gone = first.clone();
    f.after_reading(keys::encode_user_id(&second), move |engine, realm| {
        engine.delete_user(realm, &gone).expect("delete");
    });

    let update =
        f.engine
            .update_scim_organization(&f.realm, &org, &add_and_remove(&[&first, &second], &[]));

    f.assert_hook_ran();
    assert!(matches!(update, Err(IdentityError::InvalidInput { .. })));
    assert_eq!(member_count(&f, &org), 0);
}

#[test]
fn a_user_who_joins_while_being_deleted_leaves_no_membership_behind() {
    let f = Fixture::new();
    let org = group(&f, "group");
    let id = user(&f, "a@example.com");
    let (target, joining) = (org.clone(), id.clone());
    f.after_reading(
        keys::encode_user_email("a@example.com"),
        move |engine, realm| {
            engine
                .update_scim_organization(realm, &target, &add_and_remove(&[&joining], &[]))
                .expect("join");
        },
    );

    f.engine.delete_user(&f.realm, &id).expect("delete");

    f.assert_hook_ran();
    assert_eq!(member_count(&f, &org), 0);
}
