use std::sync::Arc;

use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine, GroupId,
    GroupMember, Permission, RbacEngine, ResolvedPermissions, Scope, Subject, UpdateGroupRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

pub const ROLES: usize = 5;
pub const GROUPS: usize = 10;
pub const PERMISSIONS_PER_ROLE: usize = 6;
pub const PERMISSIONS: usize = ROLES * PERMISSIONS_PER_ROLE;

pub struct TypicalUser {
    engine: EmbeddedRbacEngine,
    realm: RealmId,
    user: UserId,
    spare_group: GroupId,
    flip: bool,
    _dir: tempfile::TempDir,
}

impl TypicalUser {
    pub fn build() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let engine = EmbeddedRbacEngine::new(storage, Arc::new(SystemClock) as Arc<dyn Clock>);
        let realm = RealmId::generate();
        let user = UserId::generate();

        let roles: Vec<_> = (0..ROLES)
            .map(|r| {
                let permissions = (0..PERMISSIONS_PER_ROLE)
                    .map(|p| Permission::new(format!("app.res_{r}.act_{p}")).expect("permission"))
                    .collect();
                engine
                    .create_role(
                        &realm,
                        &CreateRoleRequest {
                            name: format!("role-{r}"),
                            permissions,
                            ..Default::default()
                        },
                    )
                    .expect("create role")
                    .id
            })
            .collect();

        for g in 0..GROUPS {
            let group = Self::group(&engine, &realm, &format!("group-{g}"));
            engine
                .add_group_member(&realm, &group, &GroupMember::User(user.clone()))
                .expect("add member");
            engine
                .assign_role(
                    &realm,
                    &AssignRoleRequest {
                        subject: Subject::Group(group),
                        role_id: roles[g % ROLES].clone(),
                        scope: Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("assign role");
        }
        let spare_group = Self::group(&engine, &realm, "spare");

        Self {
            engine,
            realm,
            user,
            spare_group,
            flip: false,
            _dir: dir,
        }
    }

    fn group(engine: &EmbeddedRbacEngine, realm: &RealmId, slug: &str) -> GroupId {
        engine
            .create_group(
                realm,
                &CreateGroupRequest {
                    name: slug.to_string(),
                    slug: slug.to_string(),
                    description: None,
                },
            )
            .expect("create group")
            .id
    }

    pub fn resolve(&self) -> ResolvedPermissions {
        self.engine
            .resolve_permissions(&self.user, &self.realm, None, None)
            .expect("resolve permissions")
    }

    pub fn invalidate(&mut self) {
        self.flip = !self.flip;
        let description = self.flip.then(|| "flip".to_string());
        self.engine
            .update_group(
                &self.realm,
                &self.spare_group,
                &UpdateGroupRequest {
                    description: Some(description),
                    ..Default::default()
                },
            )
            .expect("update spare group");
    }
}
