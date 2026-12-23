mod api;
mod engine;
pub mod error;
pub(crate) mod keys;
pub mod prelude;
pub mod registry;
mod resolution_cache;
mod resolve;
mod seed;
mod store;
mod types;

pub use api::{
    AssignmentEngine, GroupEngine, LifecycleEngine, RbacRecordEngine, ReplicationEngine,
    ResolutionEngine, RoleEngine, UserGrantEngine,
};
pub use engine::EmbeddedRbacEngine;
pub use error::RbacError;
pub use registry::RegistryError;
pub(crate) use resolve::enforce_token_caps;
#[cfg(test)]
pub(crate) use seed::SEED_PERMISSIONS;
pub use seed::{
    is_admin_permission, is_built_in_role, seed_permission_description, ADMIN_PERMISSIONS,
    SUPERUSER_PERMISSION,
};
pub use types::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, CycleKind, Group,
    GroupId, GroupMember, GroupMembership, GroupMembershipEdge, OrphanKind, OrphanRef, Page,
    Permission, PermissionDefinition, PermissionRecord, PermissionStatus, ProtectedResource,
    RbacImportRecords, ResolvedPermissions, Role, RoleAssignment, RoleId, RoleScopeKind, RoleSpec,
    RoleStatus, RoleSubject, Scope, ScopeBundle, ScopeExport, ScopeMode, ScopeRequest, ScopeSpec,
    Subject, TraversalKind, UpdateGroupRequest, UpdateRoleRequest, UserPermissionGrant,
};

use crate::core::{RealmId, UserId};

pub trait SvBumper: Send + Sync {
    fn bump_user_sessions(&self, realm_id: &RealmId, user_id: &UserId);
}

pub trait RbacEngine:
    AssignmentEngine
    + GroupEngine
    + LifecycleEngine
    + RbacRecordEngine
    + ReplicationEngine
    + ResolutionEngine
    + RoleEngine
    + UserGrantEngine
{
}
