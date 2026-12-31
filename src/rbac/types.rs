use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core::{OrganizationId, RealmId, Timestamp, UserId};

pub const MAX_PERMISSION_LENGTH: usize = 128;

pub const RESERVED_PREFIX: &str = "hearth.";

macro_rules! define_rbac_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(
            Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        pub struct $name(Uuid);

        impl $name {
            pub fn new(id: Uuid) -> Self {
                Self(id)
            }

            pub fn generate() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

define_rbac_id!(RoleId);

define_rbac_id!(GroupId);

define_rbac_id!(AssignmentId);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Permission(String);

impl Permission {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        Self::validate(&s)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    pub fn is_reserved(&self) -> bool {
        self.0.starts_with(RESERVED_PREFIX)
    }

    pub fn is_tool_deny(&self) -> bool {
        crate::rbac::tool_permissions::is_tool_deny(&self.0)
    }

    pub fn validate(s: &str) -> Result<(), String> {
        if s.is_empty() {
            return Err("permission must not be empty".to_string());
        }
        if s.len() > MAX_PERMISSION_LENGTH {
            return Err(format!(
                "permission exceeds maximum length of {MAX_PERMISSION_LENGTH} chars"
            ));
        }
        if s.contains(':') {
            return Err("permission must not contain ':'".to_string());
        }
        let segments: Vec<&str> = s.split('.').collect();
        if segments.len() < 2 {
            return Err("permission must contain at least one '.' separator".to_string());
        }
        if s.starts_with('.') || s.ends_with('.') {
            return Err("permission must not start or end with '.'".to_string());
        }
        for (i, segment) in segments.into_iter().enumerate() {
            if segment.is_empty() {
                return Err(format!("permission has empty segment at index {i}"));
            }
            for c in segment.chars() {
                if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                    return Err(format!(
                        "segment {i} contains invalid character '{c}' (allowed: A-Z, a-z, 0-9, _, -)"
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AsRef<str> for Permission {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    #[default]
    Active,
    Archived,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRecord {
    pub name: Permission,
    #[serde(default)]
    pub status: PermissionStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDefinition {
    pub name: Permission,
    pub display_name: String,
    pub description: Option<String>,
    pub category: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeExport {
    pub name: String,
    pub permissions: Option<Vec<Permission>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBundle {
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub permissions: Vec<Permission>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResource {
    pub resource_uri: String,
    pub display_name: String,
    #[serde(default)]
    pub scopes: Vec<ScopeBundle>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleScopeKind {
    #[default]
    Realm,
    Organization,
    Any,
}

impl RoleScopeKind {
    pub(crate) fn allows(self, scope: &Scope) -> bool {
        match scope {
            Scope::Realm => self != Self::Organization,
            Scope::Org { .. } => self != Self::Realm,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum RoleStatus {
    #[default]
    Active,
    Archived,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub id: RoleId,
    pub realm_id: RealmId,
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<Permission>,
    pub parent_roles: Vec<RoleId>,
    #[serde(default = "default_role_scope_kind")]
    pub scope_kind: RoleScopeKind,
    #[serde(default)]
    pub status: RoleStatus,
    #[serde(default)]
    pub yaml_managed: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

const fn default_role_scope_kind() -> RoleScopeKind {
    RoleScopeKind::Realm
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub realm_id: RealmId,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default)]
    pub yaml_managed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "lowercase")]
pub enum GroupMember {
    User(UserId),
    Group(GroupId),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembership {
    pub group_id: GroupId,
    pub member: GroupMember,
    pub added_at: Timestamp,
    pub added_by: Option<UserId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembershipEdge {
    pub group_id: GroupId,
    pub member: GroupMember,
}

#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum RbacImportRecords<'a> {
    Permissions(&'a [PermissionRecord]),
    Roles(&'a [Role]),
    Scopes(&'a [ScopeExport]),
    Groups(&'a [Group]),
    Assignments(&'a [RoleAssignment]),
    GroupMemberships(&'a [GroupMembershipEdge]),
    UserPermissions(&'a [UserPermissionGrant]),
    OrganizationRoles(&'a [OrganizationRoleGrant]),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationRoleGrant {
    pub org_id: OrganizationId,
    pub user_id: UserId,
    pub role_name: String,
    #[serde(default)]
    pub role_id: Option<RoleId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "lowercase")]
pub enum Subject {
    User(UserId),
    Group(GroupId),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Scope {
    Realm,
    #[serde(rename = "org")]
    Org {
        #[serde(rename = "org_id")]
        org_id: OrganizationId,
    },
}

impl Scope {
    pub(crate) fn is_in(&self, organization: &OrganizationId) -> bool {
        matches!(self, Self::Org { org_id } if org_id == organization)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleAssignment {
    pub id: AssignmentId,
    pub realm_id: RealmId,
    pub subject: Subject,
    pub role_id: RoleId,
    pub scope: Scope,
    pub assigned_at: Timestamp,
    pub assigned_by: Option<UserId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "lowercase")]
pub enum RoleSubject {
    User(UserId),
    Group(GroupId),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPermissions {
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub permissions: Vec<Permission>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphans: Vec<OrphanRef>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scope_narrowed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeMode {
    Request,
    Reissue,
}

#[derive(Clone, Copy, Debug)]
pub struct ScopeRequest<'a> {
    pub user_id: Option<&'a crate::core::UserId>,
    pub org_id: Option<&'a crate::core::OrganizationId>,
    pub requested: &'a [String],
    pub trust_level: crate::core::ClientTrustLevel,
    pub declared: &'a [String],
    pub resource: Option<&'a crate::core::Uri>,
    pub mode: ScopeMode,
    pub narrowed: bool,
    pub user_follows: bool,
    pub tool_groups: &'a crate::rbac::tool_permissions::ToolGroupMap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanKind {
    Permission,
    Role,
    RoleName,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OrphanRef {
    pub kind: OrphanKind,
    pub reference: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleSpec {
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<String>,
    pub parent_names: Vec<String>,
    pub scope_kind: RoleScopeKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeSpec {
    pub name: String,
    pub permissions: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPermissionGrant {
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub permission: Permission,
    pub scope: Scope,
    pub granted_at: Timestamp,
    pub granted_by: Option<UserId>,
}

#[derive(Clone, Copy, Debug)]
pub enum Watched<'a> {
    AdminRights,
    MembersOf(&'a GroupId),
    HoldersOf(&'a RoleId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessRemoval {
    Assignment(AssignmentId),
    Permission(UserId, Permission, Scope),
    Member(GroupId, GroupMember),
    Group(GroupId),
    Role(RoleId),
    RoleUpdate(RoleId, UpdateRoleRequest),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionSource {
    Direct,
    Role(RoleId),
    Group(GroupId),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<Permission>,
    pub parent_roles: Vec<RoleId>,
    #[serde(default = "default_role_scope_kind")]
    pub scope_kind: RoleScopeKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRoleRequest {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub permissions: Option<Vec<Permission>>,
    pub parent_roles: Option<Vec<RoleId>>,
    pub scope_kind: Option<RoleScopeKind>,
    pub status: Option<RoleStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
    pub description: Option<Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignRoleRequest {
    pub subject: Subject,
    pub role_id: RoleId,
    pub scope: Scope,
    pub assigned_by: Option<UserId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleKind {
    RoleComposition,
    GroupMembership,
}

impl fmt::Display for CycleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoleComposition => f.write_str("role_composition"),
            Self::GroupMembership => f.write_str("group_membership"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraversalKind {
    GroupMembership,
    RoleComposition,
}

impl fmt::Display for TraversalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GroupMembership => f.write_str("group_membership"),
            Self::RoleComposition => f.write_str("role_composition"),
        }
    }
}

pub use crate::core::Page;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_rejects_single_segment() {
        let err = Permission::new("docs")
            .expect_err("single-segment names belong to the OIDC scope namespace");
        assert!(err.contains("separator"), "got: {err}");
    }

    #[test]
    fn permission_accepts_dotted() {
        assert_eq!(
            Permission::new("docs.edit")
                .expect("docs.edit is valid")
                .as_str(),
            "docs.edit"
        );
        assert_eq!(
            Permission::new("org.billing.view")
                .expect("org.billing.view is valid")
                .as_str(),
            "org.billing.view"
        );
    }

    #[test]
    fn permission_accepts_digits_and_underscores_in_non_first_position() {
        assert_eq!(
            Permission::new("docs.v1")
                .expect("docs.v1 is valid")
                .as_str(),
            "docs.v1"
        );
        assert_eq!(
            Permission::new("docs.edit_self")
                .expect("docs.edit_self is valid")
                .as_str(),
            "docs.edit_self"
        );
        assert_eq!(
            Permission::new("a1b2c3.x_y")
                .expect("a1b2c3.x_y is valid")
                .as_str(),
            "a1b2c3.x_y"
        );
    }

    #[test]
    fn permission_rejects_empty() {
        let err = Permission::new("").expect_err("empty string must be rejected");
        assert!(!err.is_empty(), "got: {err}");
    }

    #[test]
    fn permission_accepts_mixed_case() {
        assert_eq!(
            Permission::new("Docs.edit")
                .expect("Docs.edit is valid")
                .as_str(),
            "Docs.edit"
        );
        assert_eq!(
            Permission::new("docs.Edit")
                .expect("docs.Edit is valid")
                .as_str(),
            "docs.Edit"
        );
    }

    #[test]
    fn permission_accepts_leading_digit() {
        assert_eq!(
            Permission::new("1docs.x")
                .expect("1docs.x is valid")
                .as_str(),
            "1docs.x"
        );
        assert_eq!(
            Permission::new("docs.1bad")
                .expect("docs.1bad is valid")
                .as_str(),
            "docs.1bad"
        );
    }

    #[test]
    fn permission_accepts_leading_underscore() {
        assert_eq!(
            Permission::new("_docs.x")
                .expect("_docs.x is valid")
                .as_str(),
            "_docs.x"
        );
        assert_eq!(
            Permission::new("docs._bad")
                .expect("docs._bad is valid")
                .as_str(),
            "docs._bad"
        );
    }

    #[test]
    fn permission_accepts_hyphen() {
        assert!(Permission::new("docs-edit.read").is_ok());
        assert!(Permission::new("docs.edit-self").is_ok());
    }

    #[test]
    fn permission_rejects_empty_segment() {
        assert!(Permission::new("docs..edit").is_err());
        assert!(Permission::new(".docs").is_err());
        assert!(Permission::new("docs.").is_err());
    }

    #[test]
    fn permission_rejects_special_chars() {
        assert!(Permission::new("docs-edit").is_err());
        assert!(Permission::new("docs edit").is_err());
        assert!(Permission::new("docs/edit").is_err());
        assert!(Permission::new("docs:edit").is_err());
    }

    #[test]
    fn permission_rejects_overlength() {
        let long = format!("a.{}", "b".repeat(MAX_PERMISSION_LENGTH));
        assert!(long.len() > MAX_PERMISSION_LENGTH);
        assert!(Permission::new(long).is_err());
    }

    #[test]
    fn permission_accepts_exactly_max_length() {
        let ok = format!("{}.{}", "a".repeat(63), "b".repeat(64));
        assert_eq!(ok.len(), MAX_PERMISSION_LENGTH);
        assert!(Permission::new(ok).is_ok());
    }

    #[test]
    fn permission_is_reserved_detects_hearth_prefix() {
        let p = Permission::new("hearth.admin").expect("valid");
        assert!(p.is_reserved());
        let q = Permission::new("docs.edit").expect("valid");
        assert!(!q.is_reserved());
        let r = Permission::new("hearthadmin.x").expect("valid");
        assert!(!r.is_reserved());
    }

    #[test]
    fn permission_serde_roundtrip() {
        let p = Permission::new("org.billing").expect("valid");
        let s = serde_json::to_string(&p).expect("serialize");
        assert_eq!(s, "\"org.billing\"");
        let back: Permission = serde_json::from_str(&s).expect("deserialize");
        assert_eq!(back, p);
    }

    #[test]
    fn permission_display_shows_raw_string() {
        let p = Permission::new("docs.edit").expect("valid");
        assert_eq!(format!("{p}"), "docs.edit");
    }

    #[test]
    fn role_id_display_is_the_bare_uuid() {
        let id = RoleId::generate();
        assert_eq!(format!("{id}"), id.as_uuid().to_string());
    }

    #[test]
    fn group_id_display_is_the_bare_uuid() {
        let id = GroupId::generate();
        assert_eq!(format!("{id}"), id.as_uuid().to_string());
    }

    #[test]
    fn assignment_id_display_is_the_bare_uuid() {
        let id = AssignmentId::generate();
        assert_eq!(format!("{id}"), id.as_uuid().to_string());
    }

    #[test]
    fn rbac_ids_generate_unique() {
        assert_ne!(RoleId::generate(), RoleId::generate());
        assert_ne!(GroupId::generate(), GroupId::generate());
        assert_ne!(AssignmentId::generate(), AssignmentId::generate());
    }

    #[test]
    fn rbac_ids_serde_roundtrip() {
        let r = RoleId::generate();
        let j = serde_json::to_string(&r).expect("ser");
        let back: RoleId = serde_json::from_str(&j).expect("de");
        assert_eq!(r, back);
    }

    #[test]
    fn scope_realm_serializes_tagged() {
        let s = Scope::Realm;
        let j = serde_json::to_value(&s).expect("ser");
        assert_eq!(j, serde_json::json!({"type": "realm"}));
    }

    #[test]
    fn scope_org_serializes_tagged_with_id() {
        let oid = OrganizationId::generate();
        let s = Scope::Org {
            org_id: oid.clone(),
        };
        let j = serde_json::to_value(&s).expect("ser");
        assert_eq!(j["type"], "org");
        assert_eq!(j["org_id"], serde_json::to_value(&oid).expect("oid"));
    }

    #[test]
    fn cycle_kind_displays_snake_case() {
        assert_eq!(
            format!("{}", CycleKind::RoleComposition),
            "role_composition"
        );
        assert_eq!(
            format!("{}", CycleKind::GroupMembership),
            "group_membership"
        );
    }

    #[test]
    fn traversal_kind_displays_snake_case() {
        assert_eq!(
            format!("{}", TraversalKind::RoleComposition),
            "role_composition"
        );
        assert_eq!(
            format!("{}", TraversalKind::GroupMembership),
            "group_membership"
        );
    }

    #[test]
    fn resolved_permissions_default_is_empty() {
        let r = ResolvedPermissions::default();
        assert_eq!(r.roles, [] as [std::string::String; 0]);
        assert_eq!(r.groups, [] as [std::string::String; 0]);
        assert_eq!(r.permissions, [] as [crate::rbac::types::Permission; 0]);
    }

    #[test]
    fn page_default_is_empty() {
        let p: Page<Role> = Page::default();
        assert_eq!(p.items, [] as [crate::rbac::types::Role; 0]);
        assert!(p.next_cursor.is_none());
    }
}
