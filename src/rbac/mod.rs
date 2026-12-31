mod api;
mod chain;
mod engine;
pub mod error;
pub(crate) mod keys;
mod operator_turn;
pub mod prelude;
pub mod registry;
mod resolution_cache;
mod resolve;
mod seed;
mod store;
pub mod tool_permissions;
mod types;

pub use api::{
    AssignmentEngine, GroupEngine, LifecycleEngine, RbacRecordEngine, RemovalEngine,
    ReplicationEngine, ResolutionEngine, RoleEngine, UserGrantEngine,
};
pub use engine::EmbeddedRbacEngine;
pub use error::RbacError;
pub use operator_turn::OperatorTurn;
pub(crate) use registry::declared_roles_too_deep;
pub use registry::RegistryError;
pub(crate) use resolve::enforce_token_caps;
#[cfg(test)]
pub(crate) use seed::SEED_PERMISSIONS;
pub use seed::{
    is_admin_permission, seed_permission_description, ADMIN_PERMISSIONS, SUPERUSER_PERMISSION,
};
pub(crate) use seed::{is_seed_role, seed_role_scope_kind};
pub use types::OrganizationRoleGrant;
pub use types::{
    AccessRemoval, AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest,
    CycleKind, Group, GroupId, GroupMember, GroupMembership, GroupMembershipEdge, OrphanKind,
    OrphanRef, Page, Permission, PermissionDefinition, PermissionRecord, PermissionSource,
    PermissionStatus, ProtectedResource, RbacImportRecords, ResolvedPermissions, Role,
    RoleAssignment, RoleId, RoleScopeKind, RoleSpec, RoleStatus, RoleSubject, Scope, ScopeBundle,
    ScopeExport, ScopeMode, ScopeRequest, ScopeSpec, Subject, TraversalKind, UpdateGroupRequest,
    UpdateRoleRequest, UserPermissionGrant, Watched,
};

pub trait RbacEngine:
    AssignmentEngine
    + GroupEngine
    + LifecycleEngine
    + RbacRecordEngine
    + RemovalEngine
    + ReplicationEngine
    + ResolutionEngine
    + RoleEngine
    + UserGrantEngine
{
}
