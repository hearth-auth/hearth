use std::collections::HashSet;

use crate::core::RealmId;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::seed::{is_seed_role, seed_role_parents, seed_role_permissions};
use crate::rbac::types::{
    CreateRoleRequest, Page, Permission, Role, RoleId, RoleStatus, UpdateRoleRequest,
};
use crate::storage::takes_away;

use super::EmbeddedRbacEngine;

pub(super) fn distinct(parents: &[RoleId]) -> Vec<RoleId> {
    let mut seen = HashSet::new();
    parents
        .iter()
        .filter(|p| seen.insert(*p))
        .cloned()
        .collect()
}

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
            parent_roles: distinct(&req.parent_roles),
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
        self.edit_role(realm_id, role_id, req, None)
    }

    fn delete_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cascade: bool,
    ) -> Result<(), RbacError> {
        let _ending = crate::storage::ending_access();
        self.remove_role(realm_id, role_id, cascade, None)
    }

    fn list_roles(
        &self,
        realm_id: &RealmId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Role>, RbacError> {
        let prefix = keys::role_name_scan_prefix(realm_id);
        let (entries, next_cursor) = self.page_of(realm_id, &prefix, cursor, limit)?;
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let id: RoleId = Self::de(&entry.value)?;
            if let Some(role) = self.load_role(realm_id, &id)? {
                items.push(role);
            }
        }
        Ok(Page { items, next_cursor })
    }
}

impl EmbeddedRbacEngine {
    pub(super) fn edit_role(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        req: &UpdateRoleRequest,
        turn: Option<&crate::rbac::OperatorTurn>,
    ) -> Result<Role, RbacError> {
        if let Some(name) = &req.name {
            Self::validate_role_name(name)?;
        }
        let ends_access = turn.is_some()
            || req.status == Some(RoleStatus::Archived)
            || self
                .get_role(realm_id, role_id)?
                .is_some_and(|held| takes_away(req.permissions.as_ref(), &held.permissions));
        let _ending = ends_access.then(crate::storage::ending_access);
        let now = self.clock.now();
        self.modify_role(realm_id, role_id, turn, |role| {
            Self::refuse_yaml_managed_role(role)?;
            let before = role.clone();
            with_update(role, req);
            if is_seed_role(&before.name) {
                self.keep_built_in(&before, role)?;
            }
            if let Some(permissions) = &req.permissions {
                let own = seed_role_permissions(&before.name);
                let others = permissions.iter().filter(|p| !own.contains(&p.as_str()));
                Self::validate_permissions_for_operator(others)?;
            }
            if *role != before {
                role.yaml_managed = false;
            }
            role.updated_at = now;
            Ok(())
        })
    }
}

impl EmbeddedRbacEngine {
    fn keep_built_in(&self, before: &Role, after: &Role) -> Result<(), RbacError> {
        let own_permission =
            |p: &&Permission| seed_role_permissions(&before.name).contains(&p.as_str());
        let mut lost_permissions = before
            .permissions
            .iter()
            .filter(own_permission)
            .filter(|p| !after.permissions.contains(p));
        let mut lost_parent = false;
        for name in seed_role_parents(&before.name) {
            let parent = self.load_role_id_by_name(&before.realm_id, name)?;
            lost_parent |= parent.is_some_and(|id| {
                before.parent_roles.contains(&id) && !after.parent_roles.contains(&id)
            });
        }
        if lost_parent
            || lost_permissions.next().is_some()
            || (&after.name, after.scope_kind, after.status)
                != (&before.name, before.scope_kind, before.status)
        {
            return Err(RbacError::BuiltInRole {
                name: before.name.clone(),
            });
        }
        Ok(())
    }
}

pub(super) fn with_update(role: &mut Role, req: &UpdateRoleRequest) {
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
        role.parent_roles = distinct(parents);
    }
    if let Some(scope_kind) = req.scope_kind {
        role.scope_kind = scope_kind;
    }
    if let Some(status) = req.status {
        role.status = status;
    }
}
