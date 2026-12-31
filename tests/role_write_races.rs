use std::sync::Arc;

use hearth::core::{Clock, FakeClock, ImportOutcome, OrganizationId, RealmId, Timestamp, UserId};
use hearth::rbac::prelude::*;
use hearth::rbac::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine,
    GroupId, GroupMember, GroupMembershipEdge, Permission, PermissionRecord, PermissionStatus,
    RbacError, Role, RoleAssignment, RoleId, RoleSpec, RoleStatus, Scope, Subject,
    UpdateGroupRequest, UpdateRoleRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

struct TwoNodes {
    storage: Arc<HookedStorage>,
    here: EmbeddedRbacEngine,
    there: Arc<EmbeddedRbacEngine>,
    realm: RealmId,
    _dir: tempfile::TempDir,
}

fn role(name: &str) -> CreateRoleRequest {
    CreateRoleRequest {
        name: name.to_string(),
        scope_kind: hearth::rbac::RoleScopeKind::Any,
        ..CreateRoleRequest::default()
    }
}

fn group(slug: &str) -> CreateGroupRequest {
    CreateGroupRequest {
        name: slug.to_string(),
        slug: slug.to_string(),
        description: None,
    }
}

fn describe(text: &str) -> UpdateRoleRequest {
    UpdateRoleRequest {
        description: Some(Some(text.to_string())),
        ..UpdateRoleRequest::default()
    }
}

fn grant(subject: Subject, role: &Role) -> AssignRoleRequest {
    AssignRoleRequest {
        subject,
        role_id: role.id.clone(),
        scope: Scope::Realm,
        assigned_by: None,
    }
}

impl TwoNodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(HookedStorage::new(Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        )));
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1)));
        Self {
            here: EmbeddedRbacEngine::new(Arc::clone(&storage) as _, Arc::clone(&clock)),
            there: Arc::new(EmbeddedRbacEngine::new(Arc::clone(&storage) as _, clock)),
            storage,
            realm: RealmId::generate(),
            _dir: dir,
        }
    }

    fn role(&self, name: &str) -> Role {
        self.here.create_role(&self.realm, &role(name)).unwrap()
    }

    fn there_after_reading(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedRbacEngine, &RealmId) + Send + 'static,
    ) {
        let (there, realm) = (Arc::clone(&self.there), self.realm.clone());
        self.storage
            .after_next_read(prefix, move || act(&there, &realm));
    }

    fn there_before_writing(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedRbacEngine, &RealmId) + Send + 'static,
    ) {
        let (there, realm) = (Arc::clone(&self.there), self.realm.clone());
        self.storage
            .before_next_write(prefix, move || act(&there, &realm));
    }

    fn stored(&self, role: &Role) -> Role {
        self.here.get_role(&self.realm, &role.id).unwrap().unwrap()
    }
}

#[test]
fn a_role_name_created_twice_at_once_belongs_to_the_first() {
    let nodes = TwoNodes::new();
    nodes.there_before_writing("rba:role:", |there, realm| {
        there.create_role(realm, &role("editor")).unwrap();
    });

    let second = nodes.here.create_role(&nodes.realm, &role("editor"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(second, Err(RbacError::DuplicateRoleName)));
}

#[test]
fn a_role_name_taken_during_a_rename_is_refused() {
    let nodes = TwoNodes::new();
    let viewer = nodes.role("viewer");
    nodes.there_before_writing("rba:role:", |there, realm| {
        there.create_role(realm, &role("editor")).unwrap();
    });

    let renamed = nodes.here.update_role(
        &nodes.realm,
        &viewer.id,
        &UpdateRoleRequest {
            name: Some("editor".to_string()),
            ..UpdateRoleRequest::default()
        },
    );

    nodes.storage.assert_hook_ran();
    assert!(matches!(renamed, Err(RbacError::DuplicateRoleName)));
    assert_eq!(nodes.stored(&viewer).name, "viewer");
}

#[test]
fn a_permission_removed_during_another_role_change_stays_removed() {
    let nodes = TwoNodes::new();
    let editor = nodes
        .here
        .create_role(
            &nodes.realm,
            &CreateRoleRequest {
                permissions: vec![Permission::new("posts.write").unwrap()],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
                ..role("editor")
            },
        )
        .unwrap();
    let id = editor.id.clone();
    nodes.there_after_reading("rba:role:", move |there, realm| {
        there
            .update_role(
                realm,
                &id,
                &UpdateRoleRequest {
                    permissions: Some(Vec::new()),
                    ..UpdateRoleRequest::default()
                },
            )
            .unwrap();
    });

    nodes
        .here
        .update_role(&nodes.realm, &editor.id, &describe("new text"))
        .unwrap();

    nodes.storage.assert_hook_ran();
    let stored = nodes.stored(&editor);
    assert_eq!(stored.permissions, Vec::new());
    assert_eq!(stored.description.as_deref(), Some("new text"));
}

#[test]
fn a_role_deleted_during_a_change_stays_deleted() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let id = editor.id.clone();
    nodes.there_after_reading("rba:role:", move |there, realm| {
        there.delete_role(realm, &id, false).unwrap();
    });

    let changed = nodes
        .here
        .update_role(&nodes.realm, &editor.id, &describe("new text"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(changed, Err(RbacError::RoleNotFound)));
    assert_eq!(nodes.here.get_role(&nodes.realm, &editor.id).unwrap(), None);
}

#[test]
fn deleting_a_parent_role_keeps_a_change_to_the_child_role() {
    let nodes = TwoNodes::new();
    let parent = nodes.role("parent");
    let child = nodes
        .here
        .create_role(
            &nodes.realm,
            &CreateRoleRequest {
                parent_roles: vec![parent.id.clone()],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
                ..role("child")
            },
        )
        .unwrap();
    let id = child.id.clone();
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there
            .update_role(
                realm,
                &id,
                &UpdateRoleRequest {
                    status: Some(RoleStatus::Archived),
                    ..UpdateRoleRequest::default()
                },
            )
            .unwrap();
    });

    nodes
        .here
        .delete_role(&nodes.realm, &parent.id, true)
        .unwrap();

    nodes.storage.assert_hook_ran();
    let stored = nodes.stored(&child);
    assert_eq!(stored.status, RoleStatus::Archived);
    assert_eq!(stored.parent_roles, Vec::new());
}

#[test]
fn a_role_assigned_twice_at_once_is_one_assignment() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let user = UserId::generate();
    let request = grant(Subject::User(user.clone()), &editor);
    let same = request.clone();
    nodes.there_before_writing("rba:assign:", move |there, realm| {
        there.assign_role(realm, &same).unwrap();
    });

    let assigned = nodes.here.assign_role(&nodes.realm, &request).unwrap();

    nodes.storage.assert_hook_ran();
    let list = || {
        nodes
            .here
            .list_user_assignments(&nodes.realm, &user)
            .unwrap()
    };
    assert_eq!(list().len(), 1);
    nodes
        .here
        .unassign_role(&nodes.realm, &assigned.id)
        .unwrap();
    assert_eq!(list().len(), 0);
}

#[test]
fn a_role_deleted_during_an_assignment_is_not_assigned() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let user = UserId::generate();
    let id = editor.id.clone();
    nodes.there_before_writing("rba:assign:", move |there, realm| {
        there.delete_role(realm, &id, false).unwrap();
    });

    let assigned = nodes
        .here
        .assign_role(&nodes.realm, &grant(Subject::User(user.clone()), &editor));

    nodes.storage.assert_hook_ran();
    assert!(matches!(assigned, Err(RbacError::RoleNotFound)));
    let left = nodes
        .here
        .list_user_assignments(&nodes.realm, &user)
        .unwrap();
    assert_eq!(left.len(), 0);
}

#[test]
fn a_role_assigned_during_its_deletion_is_in_use() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let user = UserId::generate();
    let request = grant(Subject::User(user), &editor);
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.assign_role(realm, &request).unwrap();
    });
    let first = nodes.here.delete_role(&nodes.realm, &editor.id, false);
    nodes.storage.assert_hook_ran();
    assert!(matches!(
        first,
        Err(RbacError::RoleInUse { assignments: 1, .. })
    ));
}

#[test]
fn an_organization_role_is_not_added_while_the_role_is_deleted() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    let id = editor.id.clone();
    nodes.there_before_writing("rba:org_role:", move |there, realm| {
        there.delete_role(realm, &id, false).unwrap();
    });

    let added = nodes
        .here
        .add_additional_role(&nodes.realm, &org, &user, "editor", None);

    nodes.storage.assert_hook_ran();
    assert!(matches!(added, Err(RbacError::RoleNotFound)));
    nodes.role("editor");
    let held = nodes
        .here
        .list_additional_roles(&nodes.realm, &org, &user)
        .unwrap();
    assert_eq!(held, Vec::<String>::new());
}

#[test]
fn a_group_slug_created_twice_at_once_belongs_to_the_first() {
    let nodes = TwoNodes::new();
    nodes.there_before_writing("rba:group:", |there, realm| {
        there.create_group(realm, &group("staff")).unwrap();
    });

    let second = nodes.here.create_group(&nodes.realm, &group("staff"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(second, Err(RbacError::DuplicateGroupSlug)));
}

#[test]
fn a_group_deleted_during_a_change_stays_deleted() {
    let nodes = TwoNodes::new();
    let staff = nodes
        .here
        .create_group(&nodes.realm, &group("staff"))
        .unwrap();
    let id = staff.id.clone();
    nodes.there_after_reading("rba:group:", move |there, realm| {
        there.delete_group(realm, &id).unwrap();
    });

    let changed = nodes.here.update_group(
        &nodes.realm,
        &staff.id,
        &UpdateGroupRequest {
            name: Some("Staff".to_string()),
            ..UpdateGroupRequest::default()
        },
    );

    nodes.storage.assert_hook_ran();
    assert!(matches!(changed, Err(RbacError::GroupNotFound)));
    assert_eq!(nodes.here.get_group(&nodes.realm, &staff.id).unwrap(), None);
}

#[test]
fn a_member_added_while_the_group_is_deleted_is_refused() {
    let nodes = TwoNodes::new();
    let staff = nodes
        .here
        .create_group(&nodes.realm, &group("staff"))
        .unwrap();
    let id = staff.id.clone();
    nodes.there_before_writing("rba:gm:", move |there, realm| {
        there.delete_group(realm, &id).unwrap();
    });
    let member = GroupMember::User(UserId::generate());

    let added = nodes
        .here
        .add_group_member(&nodes.realm, &staff.id, &member);

    nodes.storage.assert_hook_ran();
    assert!(matches!(added, Err(RbacError::GroupNotFound)));
    let members = nodes
        .here
        .list_group_members(&nodes.realm, &staff.id, None, 10)
        .unwrap();
    assert_eq!(members.items, Vec::new());
}

#[test]
fn two_nodes_that_load_the_same_configured_role_store_it_once() {
    let nodes = TwoNodes::new();
    let spec = RoleSpec {
        name: "editor".to_string(),
        description: None,
        permissions: Vec::new(),
        parent_names: Vec::new(),
        scope_kind: role("editor").scope_kind,
    };
    let same = [spec.clone()];
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.reconcile_roles(realm, &same).unwrap();
        let editor = there.get_role_by_name(realm, "editor").unwrap().unwrap();
        there
            .assign_role(
                realm,
                &grant(Subject::User(UserId::new(uuid::Uuid::nil())), &editor),
            )
            .unwrap();
    });

    nodes.here.reconcile_roles(&nodes.realm, &[spec]).unwrap();

    nodes.storage.assert_hook_ran();
    let editor = nodes
        .here
        .get_role_by_name(&nodes.realm, "editor")
        .unwrap()
        .unwrap();
    let held = nodes
        .here
        .list_user_assignments(&nodes.realm, &UserId::new(uuid::Uuid::nil()))
        .unwrap();
    assert_eq!(held[0].role_id, editor.id);
}

fn rename(name: &str) -> UpdateRoleRequest {
    UpdateRoleRequest {
        name: Some(name.to_string()),
        ..UpdateRoleRequest::default()
    }
}

impl TwoNodes {
    fn group(&self, slug: &str) -> GroupId {
        self.here
            .create_group(&self.realm, &group(slug))
            .unwrap()
            .id
    }

    fn child_of(&self, name: &str, parents: &[&Role]) -> Role {
        let request = CreateRoleRequest {
            parent_roles: parents.iter().map(|p| p.id.clone()).collect(),
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..role(name)
        };
        self.here.create_role(&self.realm, &request).unwrap()
    }

    fn rows(&self, prefix: &str) -> Vec<String> {
        let end = format!("{prefix}~");
        self.storage
            .scan(&self.realm, prefix.as_bytes(), end.as_bytes())
            .unwrap()
            .into_iter()
            .map(|row| String::from_utf8(row.key).unwrap())
            .collect()
    }

    fn org_roles(&self, org: &OrganizationId, user: &UserId) -> Vec<String> {
        self.here
            .list_additional_roles(&self.realm, org, user)
            .unwrap()
    }
}

#[test]
fn two_groups_made_members_of_each_other_at_once_do_not_form_a_circle() {
    let nodes = TwoNodes::new();
    let (a, b) = (nodes.group("a"), nodes.group("b"));
    let (a2, b2) = (a.clone(), b.clone());
    nodes.there_before_writing("rba:gm:", move |there, realm| {
        there
            .add_group_member(realm, &b2, &GroupMember::Group(a2))
            .unwrap();
    });

    let added = nodes
        .here
        .add_group_member(&nodes.realm, &a, &GroupMember::Group(b));

    nodes.storage.assert_hook_ran();
    assert!(matches!(added, Err(RbacError::CycleDetected { .. })));
}

#[test]
fn two_role_chains_joined_at_both_ends_at_once_do_not_form_a_circle() {
    let nodes = TwoNodes::new();
    let (b, d) = (nodes.role("b"), nodes.role("d"));
    let (a, c) = (nodes.child_of("a", &[&b]), nodes.child_of("c", &[&d]));
    let parent = |role: &Role| UpdateRoleRequest {
        parent_roles: Some(vec![role.id.clone()]),
        ..UpdateRoleRequest::default()
    };
    let (d_under_a, d_id) = (parent(&a), d.id.clone());
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.update_role(realm, &d_id, &d_under_a).unwrap();
    });

    let joined = nodes.here.update_role(&nodes.realm, &b.id, &parent(&c));

    nodes.storage.assert_hook_ran();
    assert!(matches!(joined, Err(RbacError::CycleDetected { .. })));
}

#[test]
fn an_organization_role_added_during_a_rename_is_kept_under_the_new_name() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    let (org2, user2) = (org.clone(), user.clone());
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there
            .add_additional_role(realm, &org2, &user2, "editor", None)
            .unwrap();
    });

    nodes
        .here
        .update_role(&nodes.realm, &editor.id, &rename("writer"))
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.org_roles(&org, &user), ["writer"]);
}

#[test]
fn an_organization_role_removed_during_a_rename_stays_removed() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    nodes
        .here
        .add_additional_role(&nodes.realm, &org, &user, "editor", None)
        .unwrap();
    let (org2, user2) = (org.clone(), user.clone());
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there
            .remove_additional_role(realm, &org2, &user2, "editor")
            .unwrap();
    });

    nodes
        .here
        .update_role(&nodes.realm, &editor.id, &rename("writer"))
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.org_roles(&org, &user), [] as [&str; 0]);
}

#[test]
fn a_role_renamed_while_a_member_leaves_does_not_stay_with_the_member() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    nodes
        .here
        .add_additional_role(&nodes.realm, &org, &user, "editor", None)
        .unwrap();
    let id = editor.id.clone();
    nodes.there_before_writing("rba:org_role:", move |there, realm| {
        there.update_role(realm, &id, &rename("writer")).unwrap();
    });

    nodes
        .here
        .purge_org_roles_for_user(&nodes.realm, &org, &user)
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.org_roles(&org, &user), [] as [&str; 0]);
}

#[test]
fn an_organization_role_is_not_added_under_a_name_that_the_role_just_lost() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    let id = editor.id.clone();
    nodes.there_after_reading("rba:role:name:", move |there, realm| {
        there.update_role(realm, &id, &rename("writer")).unwrap();
        there.create_role(realm, &role("editor")).unwrap();
    });

    let added = nodes
        .here
        .add_additional_role(&nodes.realm, &org, &user, "editor", None);

    nodes.storage.assert_hook_ran();
    assert!(matches!(added, Err(RbacError::RoleNotFound)));
    assert_eq!(nodes.org_roles(&org, &user), [] as [&str; 0]);
}

#[test]
fn a_role_deleted_during_a_rename_leaves_no_name_behind() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let id = editor.id.clone();
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.delete_role(realm, &id, false).unwrap();
    });

    let renamed = nodes
        .here
        .update_role(&nodes.realm, &editor.id, &rename("writer"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(renamed, Err(RbacError::RoleNotFound)));
    assert_eq!(nodes.rows("rba:role"), [] as [&str; 0]);
}

#[test]
fn a_role_renamed_during_its_deletion_leaves_no_name_behind() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let id = editor.id.clone();
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.update_role(realm, &id, &rename("writer")).unwrap();
    });

    nodes
        .here
        .delete_role(&nodes.realm, &editor.id, false)
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.rows("rba:role"), [] as [&str; 0]);
}

#[test]
fn a_role_restored_during_its_deletion_keeps_its_name() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let restored = Role {
        id: RoleId::generate(),
        ..editor.clone()
    };
    let other = restored.clone();
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.import_role(realm, &other, true).unwrap();
    });

    nodes
        .here
        .delete_role(&nodes.realm, &editor.id, false)
        .unwrap();

    nodes.storage.assert_hook_ran();
    let named = nodes.here.get_role_by_name(&nodes.realm, "editor").unwrap();
    assert_eq!(named, Some(restored));
}

#[test]
fn a_member_added_during_the_deletion_of_a_group_leaves_no_row() {
    let nodes = TwoNodes::new();
    let staff = nodes.group("staff");
    let id = staff.clone();
    nodes.there_before_writing("rba:group:", move |there, realm| {
        there
            .add_group_member(realm, &id, &GroupMember::User(UserId::generate()))
            .unwrap();
    });

    nodes.here.delete_group(&nodes.realm, &staff).unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.rows("rba:g"), [] as [&str; 0]);
}

#[test]
fn a_large_group_is_deleted_with_all_its_rows() {
    let nodes = TwoNodes::new();
    let (parent, staff) = (nodes.group("parent"), nodes.group("staff"));
    let editor = nodes.role("editor");
    nodes
        .here
        .assign_role(&nodes.realm, &grant(Subject::Group(staff.clone()), &editor))
        .unwrap();
    nodes
        .here
        .add_group_member(&nodes.realm, &parent, &GroupMember::Group(staff.clone()))
        .unwrap();
    for _ in 0..1_100 {
        nodes
            .here
            .add_group_member(&nodes.realm, &staff, &GroupMember::User(UserId::generate()))
            .unwrap();
    }

    nodes.here.delete_group(&nodes.realm, &staff).unwrap();

    assert_eq!(nodes.rows("rba:gm:"), [] as [&str; 0]);
    assert_eq!(nodes.rows("rba:assign:"), [] as [&str; 0]);
    assert_eq!(nodes.here.get_group(&nodes.realm, &staff).unwrap(), None);
}

#[test]
fn removing_an_assignment_also_removes_a_restored_copy() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let user = UserId::generate();
    let live = nodes
        .here
        .assign_role(&nodes.realm, &grant(Subject::User(user.clone()), &editor))
        .unwrap();
    let copy = RoleAssignment {
        id: AssignmentId::generate(),
        ..live.clone()
    };
    nodes
        .here
        .import_assignment(&nodes.realm, &copy, false)
        .unwrap();

    nodes.here.unassign_role(&nodes.realm, &live.id).unwrap();

    let left = nodes
        .here
        .list_user_assignments(&nodes.realm, &user)
        .unwrap();
    assert_eq!(left, []);
}

#[test]
fn a_group_restored_over_a_renamed_one_frees_the_newer_slug() {
    let nodes = TwoNodes::new();
    let staff = nodes.group("staff");
    let backup = nodes.here.get_group(&nodes.realm, &staff).unwrap().unwrap();
    let crew = UpdateGroupRequest {
        slug: Some("crew".to_string()),
        ..UpdateGroupRequest::default()
    };
    nodes
        .here
        .update_group(&nodes.realm, &staff, &crew)
        .unwrap();

    nodes
        .here
        .import_group(&nodes.realm, &backup, true)
        .unwrap();

    let slug = format!("rba:group:slug:{}:staff", nodes.realm.as_uuid());
    assert_eq!(nodes.rows("rba:group:slug:"), [slug]);
}

#[test]
fn an_organization_role_added_while_another_role_takes_the_name_is_not_a_grant_of_that_role() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let other = Role {
        id: RoleId::generate(),
        ..editor
    };
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    let (org2, user2) = (org.clone(), user.clone());
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there
            .add_additional_role(realm, &org2, &user2, "editor", None)
            .unwrap();
    });

    nodes.here.import_role(&nodes.realm, &other, true).unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(nodes.org_roles(&org, &user), [] as [&str; 0]);
}

#[test]
fn two_role_chains_that_grow_at_once_stay_within_the_depth_limit() {
    let nodes = TwoNodes::new();
    let chain = |name: &str, length: usize| {
        let mut roles = vec![nodes.role(&format!("{name}-top"))];
        for n in 1..length {
            let child = nodes.child_of(&format!("{name}-{n}"), &[&roles[n - 1]]);
            roles.push(child);
        }
        roles
    };
    let (lower, upper) = (chain("lower", 6), chain("upper", 5));
    let above = nodes.role("above");
    let parent = |role: &Role| UpdateRoleRequest {
        parent_roles: Some(vec![role.id.clone()]),
        ..UpdateRoleRequest::default()
    };
    let (top, grow) = (upper[0].id.clone(), parent(&above));
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.update_role(realm, &top, &grow).unwrap();
    });

    let joined = nodes
        .here
        .update_role(&nodes.realm, &lower[0].id, &parent(&upper[4]));

    nodes.storage.assert_hook_ran();
    assert!(
        matches!(joined, Err(RbacError::DepthExceeded { .. })),
        "{joined:?}"
    );
}

#[test]
fn two_group_chains_that_grow_at_once_stay_within_the_depth_limit() {
    let nodes = TwoNodes::new();
    let nest = |outer: &GroupId, inner: &GroupId| {
        nodes
            .here
            .add_group_member(&nodes.realm, outer, &GroupMember::Group(inner.clone()))
    };
    let chain = |name: &str| {
        let groups: Vec<GroupId> = (0..5)
            .map(|n| nodes.group(&format!("{name}-{n}")))
            .collect();
        for pair in groups.windows(2) {
            nest(&pair[0], &pair[1]).unwrap();
        }
        groups
    };
    let (outer, inner) = (chain("outer"), chain("inner"));
    let (last, below) = (inner[4].clone(), nodes.group("below"));
    nodes.there_before_writing("rba:gm:", move |there, realm| {
        there
            .add_group_member(realm, &last, &GroupMember::Group(below))
            .unwrap();
    });

    let joined = nest(&outer[4], &inner[0]);

    nodes.storage.assert_hook_ran();
    assert!(
        matches!(joined, Err(RbacError::DepthExceeded { .. })),
        "{joined:?}"
    );
}

#[test]
fn an_organization_role_is_decided_again_when_its_name_gets_another_owner() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let (org, user) = (OrganizationId::generate(), UserId::generate());
    let other = Role {
        id: RoleId::generate(),
        ..editor
    };
    nodes.there_before_writing("rba:org_role:", move |there, realm| {
        there.import_role(realm, &other, true).unwrap();
        there.delete_role(realm, &other.id, false).unwrap();
    });

    let granted = nodes
        .here
        .add_additional_role(&nodes.realm, &org, &user, "editor", None);

    nodes.storage.assert_hook_ran();
    assert!(
        matches!(granted, Err(RbacError::RoleNotFound)),
        "{granted:?}"
    );
    assert_eq!(nodes.org_roles(&org, &user), [] as [&str; 0]);
}

#[test]
fn an_assignment_id_that_belongs_to_somebody_else_is_left_alone() {
    let nodes = TwoNodes::new();
    let (editor, viewer) = (nodes.role("editor"), nodes.role("viewer"));
    let (user, other) = (UserId::generate(), UserId::generate());
    let request = grant(Subject::User(user.clone()), &editor);
    let usual = nodes.here.assign_role(&nodes.realm, &request).unwrap();
    nodes.here.unassign_role(&nodes.realm, &usual.id).unwrap();
    let theirs = RoleAssignment {
        subject: Subject::User(other.clone()),
        role_id: viewer.id.clone(),
        ..usual
    };
    nodes
        .here
        .import_assignment(&nodes.realm, &theirs, true)
        .unwrap();

    let assigned = nodes.here.assign_role(&nodes.realm, &request).unwrap();

    let held = |user: &UserId| {
        nodes
            .here
            .list_user_assignments(&nodes.realm, user)
            .unwrap()
    };
    assert_eq!(held(&user), [assigned]);
    assert_eq!(held(&other), [theirs]);
}

#[test]
fn a_parent_role_added_during_a_restore_does_not_close_a_circle() {
    let nodes = TwoNodes::new();
    let (lowest, highest) = (nodes.role("lowest"), nodes.role("highest"));
    let middle = nodes.child_of("middle", &[&highest]);
    let mut archived = highest;
    archived.parent_roles = vec![lowest.id.clone()];
    nodes.there_before_writing("rba:hierarchy:role", move |there, realm| {
        there.import_role(realm, &archived, true).unwrap();
    });

    let joined = nodes.here.update_role(
        &nodes.realm,
        &lowest.id,
        &UpdateRoleRequest {
            parent_roles: Some(vec![middle.id]),
            ..UpdateRoleRequest::default()
        },
    );

    nodes.storage.assert_hook_ran();
    assert!(matches!(joined, Err(RbacError::CycleDetected { .. })));
}

#[test]
fn a_group_nested_during_a_restore_does_not_close_a_circle() {
    let nodes = TwoNodes::new();
    let (a, b) = (nodes.group("a"), nodes.group("b"));
    let archived = GroupMembershipEdge {
        group_id: b.clone(),
        member: GroupMember::Group(a.clone()),
    };
    nodes.there_before_writing("rba:hierarchy:group", move |there, realm| {
        there
            .import_group_membership(realm, &archived, true)
            .unwrap();
    });

    let nested = nodes
        .here
        .add_group_member(&nodes.realm, &a, &GroupMember::Group(b));

    nodes.storage.assert_hook_ran();
    assert!(matches!(nested, Err(RbacError::CycleDetected { .. })));
}

fn restored_grant(subject: Subject, role: &Role, realm: &RealmId) -> RoleAssignment {
    RoleAssignment {
        id: AssignmentId::generate(),
        realm_id: realm.clone(),
        subject,
        role_id: role.id.clone(),
        scope: Scope::Realm,
        assigned_by: None,
        assigned_at: Timestamp::from_micros(1),
    }
}

#[test]
fn a_role_assigned_by_a_restore_during_its_deletion_is_in_use() {
    let nodes = TwoNodes::new();
    let editor = nodes.role("editor");
    let user = UserId::generate();
    let archived = restored_grant(Subject::User(user.clone()), &editor, &nodes.realm);
    nodes.there_before_writing("rba:role:", move |there, realm| {
        there.import_assignment(realm, &archived, true).unwrap();
    });

    let deleted = nodes.here.delete_role(&nodes.realm, &editor.id, false);

    nodes.storage.assert_hook_ran();
    assert!(
        matches!(deleted, Err(RbacError::RoleInUse { .. })),
        "{deleted:?}"
    );
    assert_eq!(nodes.stored(&editor), editor);
}

#[test]
fn a_restored_assignment_during_the_deletion_of_its_group_leaves_no_row() {
    let nodes = TwoNodes::new();
    let (editor, team) = (nodes.role("editor"), nodes.group("team"));
    let archived = restored_grant(Subject::Group(team.clone()), &editor, &nodes.realm);
    nodes.there_before_writing("rba:group:", move |there, realm| {
        there.import_assignment(realm, &archived, true).unwrap();
    });

    nodes.here.delete_group(&nodes.realm, &team).unwrap();

    nodes.storage.assert_hook_ran();
    let left = nodes
        .here
        .list_group_assignments(&nodes.realm, &team)
        .unwrap();
    assert_eq!(left, []);
}

#[test]
fn a_restore_that_keeps_what_exists_keeps_a_permission_made_meanwhile() {
    let nodes = TwoNodes::new();
    let record = |status| PermissionRecord {
        name: Permission::new("docs.read").unwrap(),
        status,
    };
    let made = record(PermissionStatus::Active);
    nodes.there_before_writing("rba:perm:", move |there, realm| {
        there.import_permission(realm, &made, false).unwrap();
    });

    let archived = record(PermissionStatus::Archived);
    let restored = nodes
        .here
        .import_permission(&nodes.realm, &archived, false)
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(restored, ImportOutcome::Skipped);
    let again = nodes
        .here
        .import_permission(&nodes.realm, &archived, true)
        .unwrap();
    assert_eq!(again, ImportOutcome::Overwritten);
}
