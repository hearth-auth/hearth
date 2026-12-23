use std::collections::HashSet;

use crate::core::{OrganizationId, RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{Permission, RoleId, Scope, UserPermissionGrant};

use crate::storage::Precondition;

use super::conditional::Change;
use super::EmbeddedRbacEngine;

impl UserGrantEngine for EmbeddedRbacEngine {
    fn grant_user_permission(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        if grant.permission.is_reserved() {
            return Err(RbacError::ReservedNamespace {
                permission: grant.permission.as_str().to_string(),
            });
        }
        self.seed_user_permission_unchecked(realm_id, grant)
    }

    fn seed_user_permission_unchecked(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        let primary = keys::encode_user_permission(
            realm_id,
            &grant.user_id,
            &grant.scope,
            grant.permission.as_str(),
        );
        let reverse = keys::encode_user_permission_by_perm(
            realm_id,
            grant.permission.as_str(),
            &grant.scope,
            &grant.user_id,
        );
        let bytes = Self::ser(grant)?;
        self.store
            .put_batch(realm_id, &[(primary, bytes), (reverse, Vec::new())])?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %grant.user_id,
            permission = grant.permission.as_str(),
            scope_type = match &grant.scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_granted",
            "user permission granted"
        );
        Ok(grant.clone())
    }

    fn revoke_user_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> Result<(), RbacError> {
        let primary = keys::encode_user_permission(realm_id, user_id, scope, permission.as_str());
        let reverse =
            keys::encode_user_permission_by_perm(realm_id, permission.as_str(), scope, user_id);
        self.store.write_batch(realm_id, &[], &[primary, reverse])?;
        tracing::info!(
            realm_id = %realm_id,
            user_id = %user_id,
            permission = permission.as_str(),
            scope_type = match scope {
                Scope::Realm => "realm",
                Scope::Org { .. } => "org",
            },
            action = "user_permission_revoked",
            "user permission revoked"
        );
        Ok(())
    }

    fn list_user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        self.load_user_permissions(realm_id, user_id)
    }

    fn add_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
        _granted_by: Option<&UserId>,
    ) -> Result<(), RbacError> {
        self.add_additional_role_while(realm_id, org_id, user_id, role_name, &[])
            .map(|_| ())
    }

    fn add_additional_role_while(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
        unchanged: &[Precondition],
    ) -> Result<bool, RbacError> {
        if role_name.is_empty() {
            return Err(RbacError::InvalidRoleName {
                reason: "role name must not be empty".to_string(),
            });
        }
        let grant = (
            keys::encode_org_extra_role(realm_id, org_id, user_id, role_name),
            Self::ser(&role_name)?,
        );
        loop {
            for row in unchanged {
                if self.store.get(realm_id, &row.key)? != row.expected {
                    return Ok(false);
                }
            }
            let name = self.row_as_read(realm_id, keys::encode_role_name(realm_id, role_name))?;
            let Some(owner) = &name.expected else {
                return Err(RbacError::RoleNotFound);
            };
            let role_id: RoleId = Self::de(owner)?;
            let (role, role_unchanged) = self.load_role_row(realm_id, &role_id)?;
            if role.name != role_name {
                return Err(RbacError::RoleNotFound);
            }
            let mut change = Change {
                conditions: [unchanged, &[name, role_unchanged]].concat(),
                puts: vec![grant.clone()],
                ..Change::default()
            };
            change.mark_role_used(&role_id);
            if self.commit(realm_id, &change)? {
                break;
            }
        }
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role added"
        );
        Ok(true)
    }

    fn remove_additional_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role_name: &str,
    ) -> Result<(), RbacError> {
        let key = keys::encode_org_extra_role(realm_id, org_id, user_id, role_name);
        self.store.delete(realm_id, &key)?;
        tracing::info!(
            realm_id = %realm_id,
            org_id = %org_id,
            user_id = %user_id,
            role = %role_name,
            "org member additional role removed"
        );
        Ok(())
    }

    fn list_additional_roles(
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

    fn list_additional_role_holders(
        &self,
        realm_id: &RealmId,
        role_names: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.store.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let holder = role_names
                .iter()
                .find_map(|name| Self::org_role_key_holder(&key, name));
            if let Some(user) = holder {
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }

    fn list_permission_grantees(
        &self,
        realm_id: &RealmId,
        permissions: &[&str],
        limit: usize,
    ) -> Result<Vec<UserId>, RbacError> {
        let prefix = keys::user_permission_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.store.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let Some(rest) = key
                .strip_prefix(prefix.as_slice())
                .and_then(|r| std::str::from_utf8(r).ok())
            else {
                continue;
            };
            let mut parts = rest.splitn(3, ':');
            let (Some(user), Some(_scope), Some(perm)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if !permissions.contains(&perm) {
                continue;
            }
            if let Ok(uuid) = uuid::Uuid::parse_str(user) {
                let user = UserId::new(uuid);
                if seen.insert(user.clone()) {
                    out.push(user);
                }
            }
        }
        Ok(out)
    }
}
