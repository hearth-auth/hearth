use std::collections::{BTreeMap, HashSet};

use crate::core::{OrganizationId, RealmId, Uri, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::registry::{classify_scope_string, ScopeKind};
use crate::rbac::seed;
use crate::rbac::types::{
    AssignmentId, Group, GroupId, GroupMember, Permission, PermissionRecord, PermissionStatus,
    ProtectedResource, Role, RoleId, RoleSpec, RoleStatus, ScopeSpec,
};
use crate::storage::existing_or_created;

use super::roles::distinct;
use super::EmbeddedRbacEngine;

impl EmbeddedRbacEngine {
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
        self.check_first_role_parents(realm_id, &role.parent_roles)?;
        let row = (keys::encode_role(&role.id), Self::ser(&role)?);
        let name = (
            keys::encode_role_name(realm_id, &role.name),
            Self::ser(&role.id)?,
        );
        let stale = self.org_rows_named(realm_id, &role.name)?;
        if self.store.create_named(realm_id, row, name, &stale)? {
            Ok(role.id)
        } else {
            Err(RbacError::DuplicateRoleName)
        }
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
        let row = (keys::encode_group(&group.id), Self::ser(&group)?);
        let slug = (
            keys::encode_group_slug(realm_id, &group.slug),
            Self::ser(&group.id)?,
        );
        if self.store.create_named(realm_id, row, slug, &[])? {
            Ok(group.id)
        } else {
            Err(RbacError::DuplicateGroupSlug)
        }
    }
}

impl LifecycleEngine for EmbeddedRbacEngine {
    fn purge_org_roles_for_user(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<usize, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        self.purge_org_role_rows(realm_id, &prefix, None)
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
        let asgn_prefix = keys::assign_user_scan_prefix(user_id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        for e in self.store.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                self.store
                    .delete(realm_id, &keys::encode_assignment(&aid))?;
                self.store
                    .delete(realm_id, &keys::encode_assign_role(&a.role_id, &aid))?;
            }
            self.store.delete(realm_id, &e.key)?;
        }

        let member = GroupMember::User(user_id.clone());
        let gm_prefix = keys::gm_reverse_scan_prefix(&member);
        let gm_end = keys::prefix_end(&gm_prefix);
        for e in self.store.scan(realm_id, &gm_prefix, &gm_end)? {
            let group_id: GroupId = Self::de(&e.value)?;
            self.store
                .delete(realm_id, &keys::encode_gm_forward(&group_id, &member))?;
            self.store.delete(realm_id, &e.key)?;
        }

        let org_role_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        self.purge_org_role_rows(realm_id, &org_role_prefix, Some(user_id))?;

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
            if record.status != PermissionStatus::Active {
                continue;
            }
            let perm_name = record.name.as_str();
            if perm_name.starts_with("hearth.") {
                continue;
            }
            if !yaml_names.contains(perm_name) {
                record.status = PermissionStatus::Archived;
                let key = keys::encode_permission(realm_id, perm_name);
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
            let Some(mut role) = self.load_role(realm_id, &id)? else {
                continue;
            };
            if !role.yaml_managed || role.status == RoleStatus::Archived {
                continue;
            }
            if !yaml_names.contains(&role.name) {
                role.status = RoleStatus::Archived;
                role.updated_at = now;
                let role_key = keys::encode_role(&role.id);
                self.store.put(realm_id, &role_key, &Self::ser(&role)?)?;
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
        let now = self.clock.now();
        let _guard = self.lock_writes();

        for spec in specs {
            Self::validate_role_name(&spec.name)?;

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
            if created {
                continue;
            }
            let Some(mut role) = self.load_role(realm_id, &role_id)? else {
                continue;
            };
            let was_archived = role.status == RoleStatus::Archived;
            let drift = role.description != spec.description
                || role.permissions != permissions
                || role.parent_roles != parent_roles
                || role.scope_kind != spec.scope_kind
                || was_archived
                || !role.yaml_managed;
            if drift {
                self.check_new_role_parents(realm_id, &role, &parent_roles)?;
                role.description.clone_from(&spec.description);
                role.permissions = permissions;
                role.parent_roles = parent_roles;
                role.scope_kind = spec.scope_kind;
                role.status = RoleStatus::Active;
                role.yaml_managed = true;
                role.updated_at = now;
                let role_key = keys::encode_role(&role.id);
                self.store.put(realm_id, &role_key, &Self::ser(&role)?)?;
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
            if created {
                continue;
            }
            if let Some(mut existing) = self.load_group(realm_id, &group_id)? {
                let drift = existing.name != group.name
                    || existing.description != group.description
                    || !existing.yaml_managed;
                if drift {
                    existing.name.clone_from(&group.name);
                    existing.description.clone_from(&group.description);
                    existing.yaml_managed = true;
                    existing.updated_at = now;
                    let group_key = keys::encode_group(&existing.id);
                    self.store
                        .put(realm_id, &group_key, &Self::ser(&existing)?)?;
                }
            }
        }

        let prefix = keys::group_slug_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let Ok(gid) = Self::de::<GroupId>(&entry.value) else {
                continue;
            };
            let Some(mut existing) = self.load_group(realm_id, &gid)? else {
                continue;
            };
            if existing.yaml_managed && !declared.contains(&existing.slug) {
                existing.yaml_managed = false;
                existing.updated_at = now;
                let group_key = keys::encode_group(&existing.id);
                self.store
                    .put(realm_id, &group_key, &Self::ser(&existing)?)?;
            }
        }
        Ok(())
    }
}
