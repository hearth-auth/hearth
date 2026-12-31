use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use crate::core::{RealmId, UserId};

use crate::rbac::chain::chain_levels;
use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::resolve::{self, Resolver, ScopeLookup};
use crate::rbac::seed::StoredScope;
use crate::rbac::types::{
    AssignmentId, CycleKind, Group, GroupId, GroupMember, Permission, Role, RoleAssignment, RoleId,
    RoleStatus, Scope, Subject, TraversalKind, UserPermissionGrant,
};

use crate::storage::ScanEntry;

use super::EmbeddedRbacEngine;

type RoleLinks<'a> = HashMap<&'a RoleId, HashSet<&'a RoleId>>;

fn linked<'a, C: FromIterator<&'a RoleId>>(links: &RoleLinks<'a>, id: &RoleId) -> C {
    links.get(id).into_iter().flatten().copied().collect()
}

fn refuse_deeper(depth: usize, limit: usize, kind: TraversalKind) -> Result<(), RbacError> {
    if depth > limit {
        return Err(RbacError::DepthExceeded { kind, limit });
    }
    Ok(())
}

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

    pub(crate) fn check_declared_role_name(name: &str) -> Result<(), RbacError> {
        Self::validate_role_name(name)?;
        if crate::rbac::is_seed_role(name) {
            return Err(RbacError::InvalidRoleName {
                reason: format!(
                    "'{name}' is a built-in role, which hearth.yaml cannot change; declare a role \
                     of your own, with '{name}' as its parent if it needs the same permissions"
                ),
            });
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

    pub(super) fn refuse_other_scope_kind(role: &Role, scope: &Scope) -> Result<(), RbacError> {
        if role.scope_kind.allows(scope) {
            return Ok(());
        }
        Err(RbacError::RoleScopeKind {
            role: role.name.clone(),
            kind: role.scope_kind,
        })
    }

    pub(super) fn validate_permissions_for_operator<'a>(
        perms: impl IntoIterator<Item = &'a Permission>,
    ) -> Result<(), RbacError> {
        for p in perms {
            if p.is_reserved() {
                return Err(RbacError::ReservedNamespace {
                    permission: p.as_str().to_string(),
                });
            }
        }
        Ok(())
    }

    pub(super) fn check_first_role_parents(
        &self,
        realm_id: &RealmId,
        parents: &[RoleId],
    ) -> Result<(), RbacError> {
        let above = chain_levels::<_, RbacError>(
            parents.iter().cloned().collect(),
            resolve::MAX_ROLE_DEPTH,
            |id| {
                Ok(self
                    .load_role(realm_id, id)?
                    .map_or_else(Vec::new, |r| r.parent_roles))
            },
        )?;
        refuse_deeper(
            above.len(),
            resolve::MAX_ROLE_DEPTH,
            TraversalKind::RoleComposition,
        )
    }

    pub(super) fn check_new_role_parents(
        &self,
        realm_id: &RealmId,
        role: &Role,
        parents: &[RoleId],
    ) -> Result<(), RbacError> {
        if parents.iter().all(|p| role.parent_roles.contains(p)) {
            return Ok(());
        }
        let prefix = keys::role_scan_prefix();
        let rows = self
            .store
            .scan(realm_id, prefix, &keys::prefix_end(prefix))?;
        let all = rows
            .iter()
            .filter(|row| !keys::is_role_name(&row.key))
            .map(|row| Self::de::<Role>(&row.value))
            .collect::<Result<Vec<_>, _>>()?;
        let mut parents_of = RoleLinks::new();
        let mut children_of = RoleLinks::new();
        for child in &all {
            for parent in &child.parent_roles {
                parents_of.entry(&child.id).or_default().insert(parent);
                children_of.entry(parent).or_default().insert(&child.id);
            }
        }
        let above = chain_levels::<_, RbacError>(parents.iter().collect(), all.len(), |id| {
            Ok(linked(&parents_of, id))
        })?;
        if above.iter().any(|level| level.contains(&role.id)) {
            return Err(RbacError::CycleDetected {
                kind: CycleKind::RoleComposition,
                entity: role.id.to_string(),
            });
        }
        let before =
            chain_levels::<_, RbacError>(role.parent_roles.iter().collect(), all.len(), |id| {
                Ok(linked(&parents_of, id))
            })?;
        if above.len() <= before.len() {
            return Ok(());
        }
        let below =
            chain_levels::<_, RbacError>(linked(&children_of, &role.id), all.len(), |id| {
                Ok(linked(&children_of, id))
            })?;
        refuse_deeper(
            above.len() + below.len(),
            resolve::MAX_ROLE_DEPTH,
            TraversalKind::RoleComposition,
        )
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

    pub(super) fn check_nested_group(
        &self,
        realm_id: &RealmId,
        target: &GroupId,
        nested: &GroupId,
    ) -> Result<(), RbacError> {
        let limit = resolve::MAX_GROUP_DEPTH;
        let below = chain_levels::<_, RbacError>(HashSet::from([nested.clone()]), limit, |id| {
            let prefix = keys::gm_forward_scan_prefix(id);
            let end = keys::prefix_end(&prefix);
            let mut groups = Vec::new();
            for entry in self.store.scan(realm_id, &prefix, &end)? {
                if let GroupMember::Group(child) = Self::de(&entry.value)? {
                    groups.push(child);
                }
            }
            Ok(groups)
        })?;
        if below.iter().any(|level| level.contains(target)) {
            return Err(RbacError::CycleDetected {
                kind: CycleKind::GroupMembership,
                entity: target.to_string(),
            });
        }
        let above = chain_levels::<_, RbacError>(HashSet::from([target.clone()]), limit, |id| {
            self.parent_groups_of(realm_id, &GroupMember::Group(id.clone()))
        })?;
        refuse_deeper(
            above.len() + below.len(),
            limit,
            TraversalKind::GroupMembership,
        )
    }

    pub(super) fn page_of(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ScanEntry>, Option<String>), RbacError> {
        let start = match cursor {
            Some(last) => [prefix, last.as_bytes(), &[0]].concat(),
            None => prefix.to_vec(),
        };
        let end = keys::prefix_end(prefix);
        let mut entries: Vec<ScanEntry> = Vec::new();
        let mut more = false;
        self.store
            .visit_entries(realm_id, &start, &end, &mut |key, value| {
                if entries.len() == limit {
                    more = true;
                    return ControlFlow::Break(());
                }
                entries.push(ScanEntry {
                    key: key.to_vec(),
                    value: value.to_vec(),
                });
                ControlFlow::Continue(())
            })?;
        let next = entries
            .last()
            .filter(|_| more)
            .map(|last| String::from_utf8_lossy(&last.key[prefix.len()..]).into_owned());
        Ok((entries, next))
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
