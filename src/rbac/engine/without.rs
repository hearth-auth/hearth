use std::collections::BTreeSet;

use crate::core::{OrganizationId, RealmId, Uri, UserId};
use crate::rbac::error::RbacError;
use crate::rbac::resolve::{Resolver, ScopeLookup};
use crate::rbac::types::{
    AccessRemoval, GroupId, GroupMember, Permission, Role, RoleAssignment, RoleId,
    UserPermissionGrant,
};

use super::roles::with_update;
use super::EmbeddedRbacEngine;

pub(super) struct Without<'a> {
    pub(super) engine: &'a EmbeddedRbacEngine,
    pub(super) removal: Option<&'a AccessRemoval>,
}

impl Without<'_> {
    fn kept(&self, mut assignments: Vec<RoleAssignment>) -> Vec<RoleAssignment> {
        if let Some(AccessRemoval::Assignment(id)) = self.removal {
            assignments.retain(|a| &a.id != id);
        }
        assignments
    }
}

impl Resolver for Without<'_> {
    fn parent_groups_of(
        &self,
        realm_id: &RealmId,
        member: &GroupMember,
    ) -> Result<Vec<GroupId>, RbacError> {
        let mut groups = self.engine.parent_groups_of(realm_id, member)?;
        match self.removal {
            Some(AccessRemoval::Group(gone)) => groups.retain(|g| g != gone),
            Some(AccessRemoval::Member(group, who)) if who == member => {
                groups.retain(|g| g != group);
            }
            _ => {}
        }
        Ok(groups)
    }

    fn user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        Ok(self.kept(self.engine.user_assignments(realm_id, user_id)?))
    }

    fn group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        Ok(self.kept(self.engine.group_assignments(realm_id, group_id)?))
    }

    fn get_role(&self, realm_id: &RealmId, role_id: &RoleId) -> Result<Option<Role>, RbacError> {
        let role = Resolver::get_role(self.engine, realm_id, role_id)?;
        Ok(match self.removal {
            Some(AccessRemoval::Role(gone)) if gone == role_id => None,
            Some(AccessRemoval::RoleUpdate(edited, req)) if edited == role_id => {
                role.map(|mut role| {
                    with_update(&mut role, req);
                    role
                })
            }
            _ => role,
        })
    }

    fn get_group_slug(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Option<String>, RbacError> {
        self.engine.get_group_slug(realm_id, group_id)
    }

    fn scope_permissions(
        &self,
        realm_id: &RealmId,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        self.engine.scope_permissions(realm_id, scope_name)
    }

    fn resource_scope_permissions(
        &self,
        realm_id: &RealmId,
        resource_uri: &Uri,
        scope_name: &str,
    ) -> Result<ScopeLookup, RbacError> {
        self.engine
            .resource_scope_permissions(realm_id, resource_uri, scope_name)
    }

    fn user_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<UserPermissionGrant>, RbacError> {
        let mut grants = self.engine.user_permissions(realm_id, user_id)?;
        if let Some(AccessRemoval::Permission(user, permission, scope)) = self.removal {
            if user == user_id {
                grants.retain(|g| &g.permission != permission || &g.scope != scope);
            }
        }
        Ok(grants)
    }

    fn get_role_id_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<RoleId>, RbacError> {
        self.engine.get_role_id_by_name(realm_id, name)
    }

    fn permission_archived(
        &self,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<bool, RbacError> {
        self.engine.permission_archived(realm_id, permission)
    }

    fn first_unknown_permission(
        &self,
        realm_id: &RealmId,
        permissions: BTreeSet<Permission>,
    ) -> Result<Option<Permission>, RbacError> {
        self.engine.first_unknown_permission(realm_id, permissions)
    }

    fn additional_roles(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Vec<String>, RbacError> {
        self.engine.additional_roles(realm_id, org_id, user_id)
    }
}
