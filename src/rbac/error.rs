use std::fmt;

use crate::storage::StorageError;

use super::types::{CycleKind, RoleScopeKind, TraversalKind};

#[non_exhaustive]
#[derive(Debug)]
pub enum RbacError {
    RoleNotFound,
    GroupNotFound,
    AssignmentNotFound,
    DuplicateRoleName,
    DuplicateGroupSlug,
    InvalidPermission {
        reason: String,
    },
    InvalidRoleName {
        reason: String,
    },
    InvalidGroupSlug {
        reason: String,
    },
    CycleDetected {
        kind: CycleKind,
        entity: String,
    },
    DepthExceeded {
        kind: TraversalKind,
        limit: usize,
    },
    BreadthExceeded {
        kind: TraversalKind,
        limit: usize,
    },
    TokenSizeExceeded {
        limit: String,
        limit_value: usize,
        actual: usize,
    },
    ReservedNamespace {
        permission: String,
    },
    AdminRoleNeedsRealmScope {
        permission: String,
    },
    OperatorTurnTaken,
    NotAMemberOfTheOrganization,
    RoleArchived,
    BuiltInRole {
        name: String,
    },
    RoleScopeKind {
        role: String,
        kind: RoleScopeKind,
    },
    RoleInUse {
        assignments: usize,
        child_roles: usize,
        org_roles: usize,
    },
    YamlManaged {
        kind: &'static str,
    },
    RoleMadeByHand {
        name: String,
    },
    InvalidScope {
        reason: String,
    },
    Storage(Box<dyn std::error::Error + Send + Sync>),
    Serialization {
        reason: String,
    },
}

impl fmt::Display for RbacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoleNotFound => f.write_str("role not found"),
            Self::GroupNotFound => f.write_str("group not found"),
            Self::AssignmentNotFound => f.write_str("role assignment not found"),
            Self::DuplicateRoleName => f.write_str("role name already exists in realm"),
            Self::DuplicateGroupSlug => f.write_str("group slug already exists in realm"),
            Self::InvalidPermission { reason } => write!(f, "invalid permission: {reason}"),
            Self::InvalidRoleName { reason } => write!(f, "invalid role name: {reason}"),
            Self::InvalidGroupSlug { reason } => write!(f, "invalid group slug: {reason}"),
            Self::CycleDetected { kind, entity } => {
                write!(f, "cycle detected in {kind} at entity '{entity}'")
            }
            Self::DepthExceeded { kind, limit } => {
                write!(f, "{kind} traversal exceeded depth limit of {limit}")
            }
            Self::BreadthExceeded { kind, limit } => {
                write!(f, "{kind} traversal exceeded breadth limit of {limit}")
            }
            Self::TokenSizeExceeded {
                limit,
                limit_value,
                actual,
            } => write!(
                f,
                "token size limit '{limit}' exceeded: {actual} > {limit_value}"
            ),
            Self::ReservedNamespace { permission } => write!(
                f,
                "permission '{permission}' is in the reserved namespace and may not be granted by operator roles or direct grants"
            ),
            Self::AdminRoleNeedsRealmScope { permission } => write!(
                f,
                "this role grants '{permission}', which works only in the whole realm; \
                 assign the role for the realm, not for one organization"
            ),
            Self::NotAMemberOfTheOrganization => f.write_str(
                "the user is not a member of this organization; add the user to it first",
            ),
            Self::RoleMadeByHand { name } => write!(
                f,
                "role '{name}' was made by hand, and its permissions or scope kind differ from \
                 hearth.yaml, which does not take it over: its holders would get other rights. \
                 Declare it with the permissions and scope kind that it has now, or leave it out \
                 of hearth.yaml until you have renamed or deleted it"
            ),
            Self::OperatorTurnTaken => {
                f.write_str("the administrators changed at the same moment; try again")
            }
            Self::RoleArchived => f.write_str("role is archived; restore it before assigning"),
            Self::BuiltInRole { name } => write!(
                f,
                "'{name}' is a built-in role: it keeps its name, its own permissions, its parent \
                 roles and its scope kind, and it cannot be deleted; make a role of your own instead"
            ),
            Self::RoleScopeKind { role, kind } => match kind {
                RoleScopeKind::Organization => write!(
                    f,
                    "role '{role}' has the scope kind 'organization': assign it in one \
                     organization, not for the whole realm"
                ),
                RoleScopeKind::Realm | RoleScopeKind::Any => write!(
                    f,
                    "role '{role}' has the scope kind 'realm': assign it for the whole realm, \
                     not in one organization"
                ),
            },
            Self::RoleInUse {
                assignments,
                child_roles,
                org_roles,
            } => write!(
                f,
                "role is in use ({assignments} assignments, {child_roles} child roles, \
                 {org_roles} extra organization roles); delete with cascade to remove them"
            ),
            Self::YamlManaged { kind } => write!(
                f,
                "this {kind} is managed by hearth.yaml: change or remove it there; it cannot \
                 be changed or deleted at runtime"
            ),
            Self::InvalidScope { reason } => write!(f, "invalid_scope: {reason}"),
            Self::Storage(err) => write!(f, "storage error: {err}"),
            Self::Serialization { reason } => write!(f, "serialization error: {reason}"),
        }
    }
}

impl std::error::Error for RbacError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(err) => Some(&**err),
            _ => None,
        }
    }
}

impl From<StorageError> for RbacError {
    fn from(err: StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    #[test]
    fn display_covers_simple_variants() {
        assert!(format!("{}", RbacError::RoleNotFound).contains("role"));
        assert!(format!("{}", RbacError::GroupNotFound).contains("group"));
        assert!(format!("{}", RbacError::AssignmentNotFound).contains("assignment"));
        assert!(format!("{}", RbacError::DuplicateRoleName).contains("role"));
        assert!(format!("{}", RbacError::DuplicateGroupSlug).contains("group"));
    }

    #[test]
    fn display_invalid_permission_includes_reason() {
        let e = RbacError::InvalidPermission {
            reason: "uppercase not allowed".to_string(),
        };
        let s = format!("{e}");
        assert!(s.contains("invalid permission"));
        assert!(s.contains("uppercase"));
    }

    #[test]
    fn display_cycle_detected_includes_kind_and_entity() {
        let e = RbacError::CycleDetected {
            kind: CycleKind::RoleComposition,
            entity: "role_abc".to_string(),
        };
        let s = format!("{e}");
        assert!(s.contains("role_composition"));
        assert!(s.contains("role_abc"));
    }

    #[test]
    fn display_depth_exceeded_includes_limit() {
        let e = RbacError::DepthExceeded {
            kind: TraversalKind::GroupMembership,
            limit: 10,
        };
        let s = format!("{e}");
        assert!(s.contains("group_membership"));
        assert!(s.contains("10"));
    }

    #[test]
    fn display_breadth_exceeded_includes_limit() {
        let e = RbacError::BreadthExceeded {
            kind: TraversalKind::GroupMembership,
            limit: 1000,
        };
        let s = format!("{e}");
        assert!(s.contains("1000"));
    }

    #[test]
    fn display_token_size_exceeded_includes_numbers() {
        let e = RbacError::TokenSizeExceeded {
            limit: "permissions_per_token".to_string(),
            limit_value: 100,
            actual: 127,
        };
        let s = format!("{e}");
        assert!(s.contains("permissions_per_token"));
        assert!(s.contains("100"));
        assert!(s.contains("127"));
    }

    #[test]
    fn display_reserved_namespace_includes_permission() {
        let e = RbacError::ReservedNamespace {
            permission: "hearth.admin".to_string(),
        };
        let s = format!("{e}");
        assert!(s.contains("hearth.admin"));
        assert!(s.contains("reserved"));
    }

    #[test]
    fn display_serialization_includes_reason() {
        let e = RbacError::Serialization {
            reason: "bad json".to_string(),
        };
        assert!(format!("{e}").contains("bad json"));
    }

    #[test]
    fn storage_source_chains() {
        let io = std::io::Error::other("disk gone");
        let err = RbacError::Storage(Box::new(io));
        assert!(err.source().is_some());
    }

    #[test]
    fn other_source_is_none() {
        assert!(RbacError::RoleNotFound.source().is_none());
    }

    #[test]
    fn implements_error_trait() {
        let _: &dyn std::error::Error = &RbacError::RoleNotFound;
    }

    #[test]
    fn from_storage_error_preserves_as_storage_variant() {
        let io = std::io::Error::other("underlying");
        let se = StorageError::Io(io);
        let r: RbacError = se.into();
        match r {
            RbacError::Storage(_) => {}
            other => panic!("expected Storage variant, got {other:?}"),
        }
    }
}
