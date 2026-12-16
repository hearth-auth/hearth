use std::collections::HashSet;

use crate::core::{RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::resolve::{self, Resolver, ScopeLookup};
use crate::rbac::seed::StoredScope;
use crate::rbac::types::{
    AssignmentId, CycleKind, Group, GroupId, GroupMember, Permission, Role, RoleAssignment, RoleId,
    RoleStatus, Subject, TraversalKind, UserPermissionGrant,
};

use super::EmbeddedRbacEngine;

impl EmbeddedRbacEngine {
    pub(super) fn load_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Option<Role>, RbacError> {
        let k = keys::encode_role(role_id);
        match self.store.get(realm_id, &k)? {
            Some(bytes) => {
                let role: Role = Self::de(&bytes)?;
                if &role.realm_id != realm_id {
                    return Ok(None);
                }
                Ok(Some(role))
            }
            None => Ok(None),
        }
    }

    pub(super) fn load_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError> {
        let k = keys::encode_role_name(realm_id, name);
        match self.store.get(realm_id, &k)? {
            Some(bytes) => Ok(Some(Self::de::<RoleId>(&bytes)?)),
            None => Ok(None),
        }
    }

    pub(super) fn refuse_yaml_managed_role(role: &Role) -> Result<(), RbacError> {
        if role.yaml_managed && role.status != RoleStatus::Archived {
            return Err(RbacError::YamlManaged { kind: "role" });
        }
        Ok(())
    }

    pub(super) fn validate_role_name(name: &str) -> Result<(), RbacError> {
        if name.is_empty() {
            return Err(RbacError::InvalidRoleName {
                reason: "role name must not be empty".to_string(),
            });
        }
        if name.len() > 128 {
            return Err(RbacError::InvalidRoleName {
                reason: "role name exceeds 128 chars".to_string(),
            });
        }
        for c in name.chars() {
            if !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
                return Err(RbacError::InvalidRoleName {
                    reason: format!("role name contains invalid char '{c}'"),
                });
            }
        }
        Ok(())
    }

    pub(super) fn validate_group_slug(slug: &str) -> Result<(), RbacError> {
        if slug.is_empty() {
            return Err(RbacError::InvalidGroupSlug {
                reason: "slug must not be empty".to_string(),
            });
        }
        if slug.len() > 128 {
            return Err(RbacError::InvalidGroupSlug {
                reason: "slug exceeds 128 chars".to_string(),
            });
        }
        for c in slug.chars() {
            if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
                return Err(RbacError::InvalidGroupSlug {
                    reason: format!("slug contains invalid char '{c}' (a-z, 0-9, -, _)"),
                });
            }
        }
        Ok(())
    }

    pub(super) fn scope_lookup(stored: &StoredScope) -> ScopeLookup {
        match &stored.permissions {
            None => ScopeLookup::NoNarrowing,
            Some(list) => ScopeLookup::Bundle(list.clone()),
        }
    }

    pub(super) fn validate_permissions_for_operator(perms: &[Permission]) -> Result<(), RbacError> {
        for p in perms {
            if p.is_reserved() {
                return Err(RbacError::ReservedNamespace {
                    permission: p.as_str().to_string(),
                });
            }
        }
        Ok(())
    }

    pub(super) fn check_role_parents_no_cycle(
        &self,
        realm_id: &RealmId,
        start: &RoleId,
        parents: &[RoleId],
    ) -> Result<(), RbacError> {
        let mut visited: HashSet<RoleId> = HashSet::new();
        for p in parents {
            if p == start {
                return Err(RbacError::CycleDetected {
                    kind: CycleKind::RoleComposition,
                    entity: start.to_string(),
                });
            }
            self.walk_role_parents(realm_id, start, p, &mut visited, 1)?;
        }
        Ok(())
    }

    fn walk_role_parents(
        &self,
        realm_id: &RealmId,
        start: &RoleId,
        current: &RoleId,
        visited: &mut HashSet<RoleId>,
        depth: usize,
    ) -> Result<(), RbacError> {
        if depth > resolve::MAX_ROLE_DEPTH {
            return Err(RbacError::DepthExceeded {
                kind: TraversalKind::RoleComposition,
                limit: resolve::MAX_ROLE_DEPTH,
            });
        }
        if !visited.insert(current.clone()) {
            return Ok(());
        }
        let Some(role) = self.load_role(realm_id, current)? else {
            return Ok(());
        };
        for parent in &role.parent_roles {
            if parent == start {
                return Err(RbacError::CycleDetected {
                    kind: CycleKind::RoleComposition,
                    entity: start.to_string(),
                });
            }
            self.walk_role_parents(realm_id, start, parent, visited, depth + 1)?;
        }
        Ok(())
    }

    pub(super) fn load_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<Group>, RbacError> {
        let k = keys::encode_group(group_id);
        match self.store.get(realm_id, &k)? {
            Some(bytes) => {
                let g: Group = Self::de(&bytes)?;
                if &g.realm_id != realm_id {
                    return Ok(None);
                }
                Ok(Some(g))
            }
            None => Ok(None),
        }
    }

    pub(super) fn load_group_id_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<GroupId>, RbacError> {
        let k = keys::encode_group_slug(realm_id, slug);
        match self.store.get(realm_id, &k)? {
            Some(bytes) => Ok(Some(Self::de::<GroupId>(&bytes)?)),
            None => Ok(None),
        }
    }

    pub(super) fn check_group_no_cycle(
        &self,
        realm_id: &RealmId,
        target_group: &GroupId,
        member: &GroupMember,
    ) -> Result<(), RbacError> {
        let GroupMember::Group(member_group) = member else {
            return Ok(());
        };
        if member_group == target_group {
            return Err(RbacError::CycleDetected {
                kind: CycleKind::GroupMembership,
                entity: target_group.to_string(),
            });
        }

        let mut visited: HashSet<GroupId> = HashSet::new();
        let mut stack: Vec<(GroupId, usize)> = vec![(member_group.clone(), 0)];

        while let Some((cur, depth)) = stack.pop() {
            if depth > resolve::MAX_GROUP_DEPTH {
                return Err(RbacError::DepthExceeded {
                    kind: TraversalKind::GroupMembership,
                    limit: resolve::MAX_GROUP_DEPTH,
                });
            }
            if !visited.insert(cur.clone()) {
                continue;
            }
            let prefix = keys::gm_forward_scan_prefix(&cur);
            let end = keys::prefix_end(&prefix);
            for entry in self.store.scan(realm_id, &prefix, &end)? {
                let decoded: GroupMember = Self::de(&entry.value)?;
                if let GroupMember::Group(child) = decoded {
                    if &child == target_group {
                        return Err(RbacError::CycleDetected {
                            kind: CycleKind::GroupMembership,
                            entity: target_group.to_string(),
                        });
                    }
                    stack.push((child, depth + 1));
                }
            }
        }

        Ok(())
    }

    pub(super) fn load_assignment(
        &self,
        realm_id: &RealmId,
        id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError> {
        let k = keys::encode_assignment(id);
        match self.store.get(realm_id, &k)? {
            Some(bytes) => {
                let a: RoleAssignment = Self::de(&bytes)?;
                if &a.realm_id != realm_id {
                    return Ok(None);
                }
                Ok(Some(a))
            }
            None => Ok(None),
        }
    }

    pub(super) fn scan_assignments_by_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let end = keys::prefix_end(prefix);
        let entries = self.store.scan(realm_id, prefix, &end)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                out.push(a);
            }
        }
        Ok(out)
    }

    pub(super) fn subject_assignments(
        &self,
        realm_id: &RealmId,
        subject: &Subject,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        match subject {
            Subject::User(u) => self.user_assignments(realm_id, u),
            Subject::Group(g) => self.group_assignments(realm_id, g),
        }
    }

    pub(super) fn load_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        let prefix = keys::user_permission_scan_prefix(realm_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            out.push(Self::de::<UserPermissionGrant>(&entry.value)?);
        }
        Ok(out)
    }
}
