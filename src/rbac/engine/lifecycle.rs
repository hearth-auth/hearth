use std::collections::{BTreeMap, HashSet};

use crate::core::{OrganizationId, RealmId, Uri, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::registry::{classify_scope_string, ScopeKind};
use crate::rbac::seed;
use crate::rbac::types::{
    Group, GroupId, GroupMember, Permission, PermissionRecord, PermissionStatus, ProtectedResource,
    Role, RoleId, RoleSpec, RoleStatus, ScopeSpec,
};
use crate::storage::existing_or_created;

use super::roles::distinct;
use super::EmbeddedRbacEngine;

impl LifecycleEngine for EmbeddedRbacEngine {
    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError> {
        let mut removed = 0usize;
        for assignment in self.list_user_assignments(realm_id, user_id)? {
            if assignment.scope.is_in(org_id) {
                self.unassign_role(realm_id, &assignment.id)?;
                removed += 1;
            }
        }
        for grant in self.load_user_permissions(realm_id, user_id)? {
            if grant.scope.is_in(org_id) {
                self.revoke_user_permission(realm_id, user_id, &grant.permission, &grant.scope)?;
                removed += 1;
            }
        }
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        Ok(removed + self.purge_org_role_rows(realm_id, &prefix, None)?)
    }

    fn org_role_rows(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        users: &[UserId],
    ) -> Result<Vec<Vec<u8>>, RbacError> {
        if users.is_empty() {
            return Ok(Vec::new());
        }
        let mut held = Vec::new();
        for user_id in users {
            for assignment in self.list_user_assignments(realm_id, user_id)? {
                if assignment.scope.is_in(org_id) {
                    held.extend(Self::assignment_keys(&assignment));
                }
            }
            for grant in self.load_user_permissions(realm_id, user_id)? {
                if grant.scope.is_in(org_id) {
                    held.extend(Self::user_permission_keys(
                        realm_id,
                        user_id,
                        &grant.permission,
                        &grant.scope,
                    ));
                }
            }
        }
        let users: HashSet<String> = users.iter().map(|u| u.as_uuid().to_string()).collect();
        let prefix = keys::org_extra_role_org_scan_prefix(realm_id, org_id);
        let end = keys::prefix_end(&prefix);
        let mut rows = self.store.scan_keys(realm_id, &prefix, &end)?;
        rows.retain(|key| {
            std::str::from_utf8(&key[prefix.len()..])
                .ok()
                .and_then(|rest| rest.split(':').next())
                .is_some_and(|user| users.contains(user))
        });
        rows.append(&mut held);
        Ok(rows)
    }

    fn purge_org_roles_for_org(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_org_scan_prefix(realm_id, org_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
    }

    fn purge_user_from_realm(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), RbacError> {
        let _ending = crate::storage::ending_access();
        let assigned = keys::assign_user_scan_prefix(user_id);
        for row in self.subject_assignment_rows(realm_id, &assigned)? {
            self.store.write_batch(realm_id, &[], &row)?;
        }

        let member = GroupMember::User(user_id.clone());
        for row in self.parent_membership_rows(realm_id, &member)? {
            self.store.write_batch(realm_id, &[], &row)?;
        }

        for grant in self.load_user_permissions(realm_id, user_id)? {
            let rows =
                Self::user_permission_keys(realm_id, user_id, &grant.permission, &grant.scope);
            self.store.write_batch(realm_id, &[], &rows)?;
        }

        let org_role_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        self.purge_org_role_rows(realm_id, &org_role_prefix, Some(user_id))?;

        for grant in self.load_user_permissions(realm_id, user_id)? {
            self.revoke_user_permission(realm_id, user_id, &grant.permission, &grant.scope)?;
        }

        Ok(())
    }

    fn seed_realm(&self, realm_id: &RealmId) -> Result<(), RbacError> {
        seed::seed_realm(&self.store, &self.clock, realm_id)
    }

    fn reconcile_permissions(
        &self,
        realm_id: &RealmId,
        permission_names: &[String],
    ) -> Result<(), RbacError> {
        for name in permission_names {
            let perm = Permission::new(name.clone())
                .map_err(|reason| RbacError::InvalidPermission { reason })?;
            let key = keys::encode_permission(realm_id, perm.as_str());
            if let Some(raw) = self.store.get(realm_id, &key)? {
                if let Ok(mut record) = Self::de::<PermissionRecord>(&raw) {
                    if record.status == PermissionStatus::Archived {
                        record.status = PermissionStatus::Active;
                        self.store.put(realm_id, &key, &Self::ser(&record)?)?;
                    }
                }
                continue;
            }
            let record = PermissionRecord {
                name: perm,
                status: PermissionStatus::Active,
            };
            self.store.put(realm_id, &key, &Self::ser(&record)?)?;
        }
        Ok(())
    }

    fn archive_removed_permissions(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(mut record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            let perm_name = record.name.as_str();
            if perm_name.starts_with("hearth.") {
                continue;
            }
            let seeded = seed::SEED_PERMISSIONS
                .iter()
                .any(|(name, _)| *name == perm_name);
            let wanted = if seeded || yaml_names.contains(perm_name) {
                PermissionStatus::Active
            } else {
                PermissionStatus::Archived
            };
            if record.status != wanted {
                let key = keys::encode_permission(realm_id, perm_name);
                record.status = wanted;
                self.store.put(realm_id, &key, &Self::ser(&record)?)?;
            }
        }
        Ok(())
    }

    fn archive_removed_roles(
        &self,
        realm_id: &RealmId,
        yaml_names: &std::collections::HashSet<String>,
    ) -> Result<(), RbacError> {
        let now = self.clock.now();
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        for entry in entries {
            let Ok(id) = Self::de::<RoleId>(&entry.value) else {
                continue;
            };
            let Some(role) = self.load_role(realm_id, &id)? else {
                continue;
            };
            if !role.yaml_managed || role.status == RoleStatus::Archived {
                continue;
            }
            if !yaml_names.contains(&role.name) {
                self.modify_role(realm_id, &id, None, |role| {
                    role.status = RoleStatus::Archived;
                    role.updated_at = now;
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    fn holders_over_a_token_limit(
        &self,
        realm_id: &RealmId,
        roles: &[RoleId],
        max_holders: usize,
    ) -> Result<BTreeMap<(String, usize), usize>, RbacError> {
        self.count_holders_over_a_limit(realm_id, roles, max_holders)
    }

    fn reconcile_roles(&self, realm_id: &RealmId, specs: &[RoleSpec]) -> Result<(), RbacError> {
        for spec in specs {
            Self::check_declared_role_name(&spec.name)?;

            let permissions: Vec<Permission> = spec
                .permissions
                .iter()
                .map(|p| {
                    Permission::new(p.clone())
                        .map_err(|reason| RbacError::InvalidPermission { reason })
                })
                .collect::<Result<_, _>>()?;
            Self::validate_permissions_for_operator(&permissions)?;

            let mut parent_roles: Vec<RoleId> = Vec::with_capacity(spec.parent_names.len());
            for pname in &spec.parent_names {
                match self.load_role_id_by_name(realm_id, pname)? {
                    Some(pid) => parent_roles.push(pid),
                    None => {
                        return Err(RbacError::Serialization {
                            reason: format!(
                                "role '{}' references missing parent '{pname}'",
                                spec.name
                            ),
                        });
                    }
                }
            }

            let parent_roles = distinct(&parent_roles);

            let (role_id, created) = existing_or_created(
                || self.load_role_id_by_name(realm_id, &spec.name),
                || self.create_declared_role(realm_id, spec, &permissions, &parent_roles),
            )?;
            if !created {
                self.reconcile_stored_role(realm_id, &role_id, spec, &permissions, &parent_roles)?;
            }
        }
        Ok(())
    }

    fn reconcile_scopes(&self, realm_id: &RealmId, specs: &[ScopeSpec]) -> Result<(), RbacError> {
        for spec in specs {
            let permissions: Option<Vec<Permission>> = match &spec.permissions {
                None => None,
                Some(list) => Some(
                    list.iter()
                        .map(|p| {
                            Permission::new(p.clone())
                                .map_err(|reason| RbacError::InvalidPermission { reason })
                        })
                        .collect::<Result<_, _>>()?,
                ),
            };
            let stored = seed::StoredScope {
                name: spec.name.clone(),
                permissions,
            };
            let key = keys::encode_scope(realm_id, &spec.name);
            self.store.put(realm_id, &key, &Self::ser(&stored)?)?;
        }

        let declared: HashSet<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let Ok(stored) = Self::de::<seed::StoredScope>(&entry.value) else {
                continue;
            };
            let is_bundle = classify_scope_string(&stored.name) == Some(ScopeKind::Bundle);
            if is_bundle && !declared.contains(stored.name.as_str()) {
                self.store.delete(realm_id, &entry.key)?;
            }
        }
        Ok(())
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        resources: &[ProtectedResource],
    ) -> Result<(), RbacError> {
        let mut desired: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut desired_keys: HashSet<Vec<u8>> = HashSet::new();
        for resource in resources {
            let uri = Uri::try_from(resource.resource_uri.clone()).map_err(|e| {
                RbacError::Serialization {
                    reason: format!("invalid resource URI '{}': {e}", resource.resource_uri),
                }
            })?;
            let hash = uri.storage_hash();
            for bundle in &resource.scopes {
                let permissions: Option<Vec<Permission>> = if bundle.permissions.is_empty() {
                    None
                } else {
                    Some(bundle.permissions.clone())
                };
                let stored = seed::StoredScope {
                    name: bundle.name.clone(),
                    permissions,
                };
                let key = keys::encode_resource_scope(realm_id, &hash, &bundle.name);
                desired_keys.insert(key.clone());
                desired.push((key, Self::ser(&stored)?));
            }
        }

        let prefix = keys::resource_scope_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            if !desired_keys.contains(&entry.key) {
                self.store.delete(realm_id, &entry.key)?;
            }
        }
        for (key, value) in &desired {
            self.store.put(realm_id, key, value)?;
        }
        Ok(())
    }

    fn reconcile_groups(&self, realm_id: &RealmId, groups: &[Group]) -> Result<(), RbacError> {
        let now = self.clock.now();
        let mut declared = std::collections::HashSet::new();
        for group in groups {
            let slug = if group.slug.is_empty() {
                continue;
            } else {
                &group.slug
            };
            declared.insert(slug.clone());

            let (group_id, created) = existing_or_created(
                || self.load_group_id_by_slug(realm_id, slug),
                || self.create_declared_group(realm_id, group),
            )?;
            if !created {
                self.reconcile_stored_group(realm_id, &group_id, group)?;
            }
        }

        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let Ok(gid) = Self::de::<GroupId>(&entry.value) else {
                continue;
            };
            let Some(existing) = self.load_group(realm_id, &gid)? else {
                continue;
            };
            if existing.yaml_managed && !declared.contains(&existing.slug) {
                self.modify_group(realm_id, &gid, |group| {
                    group.yaml_managed = false;
                    group.updated_at = now;
                    Ok(())
                })?;
            }
        }
        Ok(())
    }
}

impl EmbeddedRbacEngine {
    fn reconcile_stored_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        spec: &RoleSpec,
        permissions: &[Permission],
        parent_roles: &[RoleId],
    ) -> Result<(), RbacError> {
        let now = self.clock.now();
        let changed = self.modify_role(realm_id, role_id, None, |role| {
            if !self.may_take_over(role, spec, permissions, parent_roles)? {
                return Err(RbacError::RoleMadeByHand {
                    name: spec.name.clone(),
                });
            }
            let before = role.clone();
            role.description.clone_from(&spec.description);
            role.permissions = permissions.to_vec();
            role.parent_roles = parent_roles.to_vec();
            role.scope_kind = spec.scope_kind;
            role.status = RoleStatus::Active;
            role.yaml_managed = true;
            if *role != before {
                role.updated_at = now;
            }
            Ok(())
        });
        match changed {
            Err(RbacError::RoleNotFound) => Ok(()),
            other => other.map(|_| ()),
        }
    }

    fn may_take_over(
        &self,
        stored: &Role,
        spec: &RoleSpec,
        permissions: &[Permission],
        parent_roles: &[RoleId],
    ) -> Result<bool, RbacError> {
        if stored.yaml_managed {
            return Ok(true);
        }
        Ok(stored.scope_kind == spec.scope_kind
            && stored.status == RoleStatus::Active
            && self.granted(&stored.realm_id, &stored.permissions, &stored.parent_roles)?
                == self.granted(&stored.realm_id, permissions, parent_roles)?)
    }

    fn granted(
        &self,
        realm_id: &RealmId,
        own: &[Permission],
        parents: &[RoleId],
    ) -> Result<HashSet<Permission>, RbacError> {
        let mut permissions: HashSet<Permission> = own.iter().cloned().collect();
        let mut seen = HashSet::new();
        let mut above = parents.to_vec();
        while let Some(id) = above.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let parent = self.load_role(realm_id, &id)?;
            if let Some(role) = parent.filter(|r| r.status == RoleStatus::Active) {
                permissions.extend(role.permissions);
                above.extend(role.parent_roles);
            }
        }
        Ok(permissions)
    }

    fn reconcile_stored_group(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
        declared: &Group,
    ) -> Result<(), RbacError> {
        let now = self.clock.now();
        let changed = self.modify_group(realm_id, group_id, |group| {
            let before = group.clone();
            group.name.clone_from(&declared.name);
            group.description.clone_from(&declared.description);
            group.yaml_managed = true;
            if *group != before {
                group.updated_at = now;
            }
            Ok(())
        });
        match changed {
            Err(RbacError::GroupNotFound) => Ok(()),
            other => other.map(|_| ()),
        }
    }

    fn create_declared_role(
        &self,
        realm_id: &RealmId,
        spec: &RoleSpec,
        permissions: &[Permission],
        parent_roles: &[RoleId],
    ) -> Result<RoleId, RbacError> {
        let now = self.clock.now();
        let role = Role {
            id: RoleId::generate(),
            realm_id: realm_id.clone(),
            name: spec.name.clone(),
            description: spec.description.clone(),
            permissions: permissions.to_vec(),
            parent_roles: parent_roles.to_vec(),
            scope_kind: spec.scope_kind,
            status: RoleStatus::Active,
            yaml_managed: true,
            created_at: now,
            updated_at: now,
        };
        self.insert_role(realm_id, &role)?;
        Ok(role.id)
    }

    fn create_declared_group(
        &self,
        realm_id: &RealmId,
        declared: &Group,
    ) -> Result<GroupId, RbacError> {
        let now = self.clock.now();
        let group = Group {
            id: GroupId::generate(),
            realm_id: realm_id.clone(),
            created_at: now,
            updated_at: now,
            yaml_managed: true,
            ..declared.clone()
        };
        self.insert_group(realm_id, &group)?;
        Ok(group.id)
    }
}
