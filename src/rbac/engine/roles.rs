use crate::core::RealmId;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{
    CreateRoleRequest, Page, Role, RoleId, RoleStatus, Subject, UpdateRoleRequest,
};

use super::EmbeddedRbacEngine;

impl RoleEngine for EmbeddedRbacEngine {
    fn create_role(&self, realm_id: &RealmId, req: &CreateRoleRequest) -> Result<Role, RbacError> {
        Self::validate_role_name(&req.name)?;
        Self::validate_permissions_for_operator(&req.permissions)?;

        let now = self.clock.now();
        let role = Role {
            id: RoleId::generate(),
            realm_id: realm_id.clone(),
            name: req.name.clone(),
            description: req.description.clone(),
            permissions: req.permissions.clone(),
            parent_roles: req.parent_roles.clone(),
            scope_kind: req.scope_kind,
            status: RoleStatus::Active,
            yaml_managed: false,
            created_at: now,
            updated_at: now,
        };

        self.insert_role(realm_id, &role)?;
        Ok(role)
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        self.load_role(realm_id, role_id)
    }

    fn get_role_by_name(&self, realm_id: &RealmId, name: &str) -> Result<Option<Role>, RbacError> {
        let Some(id) = self.load_role_id_by_name(realm_id, name)? else {
            return Ok(None);
        };
        self.load_role(realm_id, &id)
    }

    fn update_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
    ) -> Result<Role, RbacError> {
        if let Some(name) = &req.name {
            Self::validate_role_name(name)?;
        }
        if let Some(permissions) = &req.permissions {
            Self::validate_permissions_for_operator(permissions)?;
        }
        let now = self.clock.now();
        self.modify_role(realm_id, role_id, |role| {
            Self::refuse_yaml_managed_role(role)?;
            if let Some(name) = &req.name {
                role.name.clone_from(name);
            }
            if let Some(description) = &req.description {
                role.description.clone_from(description);
            }
            if let Some(permissions) = &req.permissions {
                role.permissions.clone_from(permissions);
            }
            if let Some(parents) = &req.parent_roles {
                role.parent_roles.clone_from(parents);
            }
            if let Some(scope_kind) = req.scope_kind {
                role.scope_kind = scope_kind;
            }
            if let Some(status) = req.status {
                role.status = status;
            }
            role.updated_at = now;
            Ok(())
        })
    }

    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError> {
        let subjects = self.remove_role(realm_id, role_id, cascade)?;
        for subject in &subjects {
            match subject {
                Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
                Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
            }
        }
        Ok(())
    }

    fn list_roles(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Role>, RbacError> {
        let prefix = keys::role_name_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let start = match cursor {
            Some(c) => {
                let mut v = prefix.clone();
                v.extend_from_slice(c.as_bytes());
                v.push(0);
                v
            }
            None => prefix.clone(),
        };
        let entries = self.store.scan(realm_id, &start, &end)?;

        let mut items = Vec::new();
        let mut next_cursor = None;
        for entry in entries {
            if items.len() >= limit {
                let name_bytes = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(name_bytes).to_string());
                break;
            }
            let id: RoleId = Self::de(&entry.value)?;
            if let Some(role) = self.load_role(realm_id, &id)? {
                items.push(role);
            }
        }

        Ok(Page { items, next_cursor })
    }
}
