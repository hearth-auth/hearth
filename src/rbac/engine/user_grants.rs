use std::collections::HashSet;

use crate::core::{OrganizationId, RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{AccessRemoval, Permission, RoleId, Scope, UserPermissionGrant, Watched};

use crate::storage::Precondition;

use super::conditional::Change;
use super::EmbeddedRbacEngine;

impl UserGrantEngine for EmbeddedRbacEngine {
    fn grant_user_permission(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        Self::refuse_reserved(grant)?;
        self.seed_user_permission_unchecked(realm_id, grant)
    }

    fn grant_user_permission_while(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
        unchanged: &[Precondition],
    ) -> Result<bool, RbacError> {
        Self::refuse_reserved(grant)?;
        while self.rows_unchanged(realm_id, unchanged)? {
            let rights = self.row_to_watch(realm_id, Watched::AdminRights)?;
            let change = Change {
                conditions: [unchanged, &[rights]].concat(),
                puts: Self::user_permission_rows(realm_id, grant)?,
                ..Change::default()
            };
            if self.commit(realm_id, &change)? {
                Self::log_user_permission(realm_id, grant);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn seed_user_permission_unchecked(
        &self,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<UserPermissionGrant, RbacError> {
        self.store
            .put_batch(realm_id, &Self::user_permission_rows(realm_id, grant)?)?;
        Self::log_user_permission(realm_id, grant);
        Ok(grant.clone())
    }

    fn revoke_user_permission(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        permission: &Permission,
        scope: &Scope,
    ) -> Result<(), RbacError> {
        let _ending = crate::storage::ending_access();
        let removal = AccessRemoval::Permission(user_id.clone(), permission.clone(), scope.clone());
        self.remove_access(realm_id, &removal, None)?;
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
            if !self.rows_unchanged(realm_id, unchanged)? {
                return Ok(false);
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
            Self::refuse_other_scope_kind(
                &role,
                &Scope::Org {
                    org_id: org_id.clone(),
                },
            )?;
            let mut change = Change {
                conditions: [unchanged, &[name, role_unchanged]].concat(),
                puts: vec![grant.clone()],
                ..Change::default()
            };
            change.mark_role_used(&role_id);
            let given = || self.resolve_role_permissions(realm_id, &role_id);
            let rights = self.unless_it_gives_admin_rights(realm_id, given)?;
            change.conditions.extend(rights);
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
        let _ending = crate::storage::ending_access();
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
        let names: HashSet<&str> = role_names.iter().copied().collect();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for key in self.store.scan_keys(realm_id, &prefix, &end)? {
            if out.len() >= limit {
                break;
            }
            let Some((_org, user, role)) = Self::org_role_key_parts(&key) else {
                continue;
            };
            if names.contains(role) && seen.insert(user.clone()) {
                out.push(user);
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

impl EmbeddedRbacEngine {
    fn refuse_reserved(grant: &UserPermissionGrant) -> Result<(), RbacError> {
        if grant.permission.is_reserved() {
            return Err(RbacError::ReservedNamespace {
                permission: grant.permission.as_str().to_string(),
            });
        }
        Ok(())
    }

    fn log_user_permission(realm_id: &RealmId, grant: &UserPermissionGrant) {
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
    }
}
