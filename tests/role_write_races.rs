use std::sync::Arc;

use hearth::core::{Clock, FakeClock, OrganizationId, RealmId, Timestamp, UserId};
use hearth::rbac::prelude::*;
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine, GroupMember,
    Permission, RbacError, Role, RoleSpec, RoleStatus, Scope, Subject, UpdateGroupRequest,
    UpdateRoleRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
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
