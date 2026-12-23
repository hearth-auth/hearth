use std::collections::HashSet;

use crate::core::RealmId;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::types::{
    CreateRoleRequest, Page, Role, RoleId, RoleStatus, Subject, UpdateRoleRequest,
};

use super::{EmbeddedRbacEngine, RoleReferences};

impl RoleEngine for EmbeddedRbacEngine {
    fn create_role(&self, realm_id: &RealmId, req: &CreateRoleRequest) -> Result<Role, RbacError> {
        Self::validate_role_name(&req.name)?;
        Self::validate_permissions_for_operator(&req.permissions)?;

        if self.load_role_id_by_name(realm_id, &req.name)?.is_some() {
            return Err(RbacError::DuplicateRoleName);
        }

        for p in &req.parent_roles {
            if self.load_role(realm_id, p)?.is_none() {
                return Err(RbacError::RoleNotFound);
            }
        }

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

        self.check_role_parents_no_cycle(realm_id, &role.id, &role.parent_roles)?;

        self.store_named_role(realm_id, &role)?;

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
        let _guard = self
            .assign_write_lock
            .lock()
            .expect("assign write lock poisoned");
        let Some(mut role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let mut old_name: Option<String> = None;
        if let Some(new_name) = &req.name {
            Self::validate_role_name(new_name)?;
            if new_name != &role.name {
                if self.load_role_id_by_name(realm_id, new_name)?.is_some() {
                    return Err(RbacError::DuplicateRoleName);
                }
                old_name = Some(std::mem::replace(&mut role.name, new_name.clone()));
            }
        }

        if let Some(desc) = &req.description {
            role.description.clone_from(desc);
        }

        if let Some(perms) = &req.permissions {
            Self::validate_permissions_for_operator(perms)?;
            role.permissions.clone_from(perms);
        }

        if let Some(parents) = &req.parent_roles {
            for p in parents {
                if self.load_role(realm_id, p)?.is_none() {
                    return Err(RbacError::RoleNotFound);
                }
            }
            self.check_role_parents_no_cycle(realm_id, role_id, parents)?;
            role.parent_roles.clone_from(parents);
        }

        if let Some(scope_kind) = req.scope_kind {
            role.scope_kind = scope_kind;
        }

        if let Some(status) = req.status {
            role.status = status;
        }

        role.updated_at = self.clock.now();

        let mut puts = vec![(keys::encode_role(&role.id), Self::ser(&role)?)];
        let mut deletes = Vec::new();
        if let Some(old_name) = old_name {
            puts.push((
                keys::encode_role_name(realm_id, &role.name),
                Self::ser(&role.id)?,
            ));
            deletes.push(keys::encode_role_name(realm_id, &old_name));
            let held = self.org_rows_named(realm_id, &old_name)?;
            let renamed: HashSet<Vec<u8>> = held
                .iter()
                .map(|key| {
                    let holder = &key[..key.len() - old_name.len()];
                    [holder, role.name.as_bytes()].concat()
                })
                .collect();
            let mut stale = self.org_rows_named(realm_id, &role.name)?;
            stale.retain(|key| !renamed.contains(key));
            deletes.extend(stale);
            deletes.extend(held);
            let value = Self::ser(&role.name)?;
            puts.extend(renamed.into_iter().map(|key| (key, value.clone())));
        }
        self.store.write_batch(realm_id, &puts, &deletes)?;

        Ok(role)
    }

    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError> {
        let Some(role) = self.load_role(realm_id, role_id)? else {
            return Err(RbacError::RoleNotFound);
        };
        Self::refuse_yaml_managed_role(&role)?;

        let RoleReferences {
            assignments,
            children,
            org_rows,
        } = self.role_references(realm_id, &role)?;
        if !cascade && (!assignments.is_empty() || !children.is_empty() || !org_rows.is_empty()) {
            return Err(RbacError::RoleInUse {
                assignments: assignments.len(),
                child_roles: children.len(),
                org_roles: org_rows.len(),
            });
        }

        let now = self.clock.now();
        let mut puts = Vec::with_capacity(children.len());
        for mut child in children {
            child.parent_roles.retain(|p| p != role_id);
            child.updated_at = now;
            puts.push((keys::encode_role(&child.id), Self::ser(&child)?));
        }
        let mut deletes = org_rows;
        let mut subjects = Vec::new();
        for (role_idx, assignment, aid) in assignments {
            deletes.push(role_idx);
            deletes.push(keys::encode_assignment(&aid));
            if let Some(a) = assignment {
                deletes.push(match &a.subject {
                    Subject::User(u) => keys::encode_assign_user(u, &aid),
                    Subject::Group(g) => keys::encode_assign_group(g, &aid),
                });
                subjects.push(a.subject);
            }
        }
        deletes.push(keys::encode_role(role_id));
        deletes.push(keys::encode_role_name(realm_id, &role.name));
        self.store.write_batch(realm_id, &puts, &deletes)?;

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
