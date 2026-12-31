use std::collections::BTreeSet;

use crate::core::{OrganizationId, RealmId, Uri, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::resolve::{self, Resolver, ScopeLookup};
use crate::rbac::types::{
    GroupId, GroupMember, Permission, PermissionRecord, PermissionStatus, ResolvedPermissions,
    Role, RoleAssignment, RoleId, UserPermissionGrant,
};

use super::EmbeddedRbacEngine;

impl Resolver for EmbeddedRbacEngine {
    fn resolve_full_cached(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
    ) -> Result<ResolvedPermissions, RbacError> {
        self.store.resolve_cached(user_id, realm_id, org_id, || {
            resolve::resolve_full(self, user_id, realm_id, org_id)
        })
    }

    fn parent_groups_of(
        &self,
        realm_id: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<GroupId>, RbacError> {
        let prefix = keys::gm_reverse_scan_prefix(member);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let gid: GroupId = Self::de(&entry.value)?;
            out.push(gid);
        }
        Ok(out)
    }

    fn user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_user_scan_prefix(user_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_group_scan_prefix(group_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        self.load_role(realm_id, role_id)
    }

    fn get_group_slug(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<String>, RbacError> {
        Ok(self.load_group(realm_id, group_id)?.map(|g| g.slug))
    }

    fn scope_permissions(
        &self,
        realm_id: &RealmId,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        let key = keys::encode_scope(realm_id, scope_name);
        match self.store.get(realm_id, &key)? {
            None => Ok(ScopeLookup::Missing),
            Some(bytes) => Ok(Self::scope_lookup(&Self::de(&bytes)?)),
        }
    }

    fn user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        self.load_user_permissions(realm_id, user_id)
    }

    fn get_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError> {
        self.load_role_id_by_name(realm_id, name)
    }

    fn permission_archived(
        &self,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<bool, RbacError> {
        let key = keys::encode_permission(realm_id, permission.as_str());
        match self.store.get(realm_id, &key)? {
            None => Ok(false),
            Some(raw) => {
                let record: PermissionRecord = Self::de(&raw)?;
                Ok(record.status == PermissionStatus::Archived)
            }
        }
    }

    fn first_unknown_permission(
        &self,
        realm_id: &RealmId,
        permissions: BTreeSet<Permission>,
    ) -> Result<Option<Permission>, RbacError> {
        let mut unknown = BTreeSet::new();
        for permission in permissions {
            let key = keys::encode_permission(realm_id, permission.as_str());
            if permission.is_reserved() || self.store.get(realm_id, &key)?.is_some() {
                continue;
            }
            let held = keys::user_permission_holders_prefix(realm_id, permission.as_str());
            let end = keys::prefix_end(&held);
            if self.store.scan_keys(realm_id, &held, &end)?.is_empty() {
                unknown.insert(permission);
            }
        }
        if unknown.is_empty() {
            return Ok(None);
        }
        let prefix = keys::role_scan_prefix();
        for row in self
            .store
            .scan(realm_id, prefix, &keys::prefix_end(prefix))?
        {
            if keys::is_role_name(&row.key) {
                continue;
            }
            for permission in &Self::de::<Role>(&row.value)?.permissions {
                unknown.remove(permission);
            }
        }
        Ok(unknown.pop_first())
    }

    fn additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        let prefix = keys::org_extra_role_scan_prefix(realm_id, org_id, user_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.store.scan(realm_id, &prefix, &end)? {
            let name: String = Self::de(&entry.value)?;
            out.push(name);
        }
        Ok(out)
    }

    fn resource_scope_permissions(
        &self,
        realm_id: &RealmId,
        resource_uri: &Uri,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        let hash = resource_uri.storage_hash();
        let key = keys::encode_resource_scope(realm_id, &hash, scope_name);
        match self.store.get(realm_id, &key)? {
            None => Ok(ScopeLookup::Missing),
            Some(bytes) => Ok(Self::scope_lookup(&Self::de(&bytes)?)),
        }
    }
}
