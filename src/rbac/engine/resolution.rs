use std::collections::{BTreeSet, HashSet};

use crate::core::{OrganizationId, RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::prelude::*;
use crate::rbac::resolve::{self, Resolver};
use crate::rbac::types::{
    AccessRemoval, GroupId, GroupMember, Permission, PermissionSource, ResolvedPermissions, RoleId,
    ScopeRequest, Watched,
};
use crate::rbac::{is_admin_permission, keys};
use crate::storage::Precondition;

use super::without::Without;
use super::EmbeddedRbacEngine;

impl ResolutionEngine for EmbeddedRbacEngine {
    fn resolve_permissions(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        requested_scope: Option<&str>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_permissions(self, user_id, realm_id, org_id, requested_scope)
    }

    fn resolve_uncapped(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
    ) -> Result<ResolvedPermissions, RbacError> {
        self.resolve_full_cached(user_id, realm_id, org_id)
    }

    fn resolve_without(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        org_id: Option<&OrganizationId>,
        removal: Option<&AccessRemoval>,
    ) -> Result<ResolvedPermissions, RbacError> {
        let after = Without {
            engine: self,
            removal,
        };
        resolve::resolve_full(&after, user_id, realm_id, org_id)
    }

    fn row_to_watch(
        &self,
        realm_id: &RealmId,
        watched: Watched<'_>,
    ) -> Result<Precondition, RbacError> {
        let key = match watched {
            Watched::AdminRights => keys::RIGHTS.to_vec(),
            Watched::MembersOf(group) => keys::encode_group_last_use(group),
            Watched::HoldersOf(role) => keys::encode_role_last_use(role),
        };
        self.row_as_read(realm_id, key)
    }

    fn permission_sources(
        &self,
        user_id: &UserId,
        realm_id: &RealmId,
        permission: &Permission,
    ) -> Result<Vec<PermissionSource>, RbacError> {
        resolve::permission_sources(self, realm_id, user_id, permission)
    }

    fn resolve_with_scopes(
        &self,
        realm_id: &RealmId,
        request: &ScopeRequest<'_>,
    ) -> Result<ResolvedPermissions, RbacError> {
        resolve::resolve_with_scopes(self, realm_id, request)
    }

    fn scope_definitions(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<Vec<String>, RbacError> {
        resolve::scope_definitions(self, realm_id, scopes, resource)
    }

    fn resolve_role_permissions(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
    ) -> Result<Vec<Permission>, RbacError> {
        Ok(resolve::permissions_on_record(self, realm_id, role_id)?
            .into_iter()
            .collect())
    }

    fn group_conferred_permissions(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<Permission>, RbacError> {
        let mut conferred: BTreeSet<Permission> = BTreeSet::new();
        let mut visited: HashSet<GroupId> = HashSet::new();
        let mut queue: Vec<GroupId> = vec![group_id.clone()];
        while let Some(gid) = queue.pop() {
            if !visited.insert(gid.clone()) {
                continue;
            }
            for assignment in self.group_assignments(realm_id, &gid)? {
                conferred.extend(resolve::permissions_on_record(
                    self,
                    realm_id,
                    &assignment.role_id,
                )?);
            }
            for parent in self.parent_groups_of(realm_id, &GroupMember::Group(gid.clone()))? {
                queue.push(parent);
            }
        }
        Ok(conferred.into_iter().collect())
    }
}

impl EmbeddedRbacEngine {
    pub(super) fn unless_it_gives_admin_rights(
        &self,
        realm_id: &RealmId,
        given: impl FnOnce() -> Result<Vec<Permission>, RbacError>,
    ) -> Result<Option<Precondition>, RbacError> {
        let rights = self.row_to_watch(realm_id, Watched::AdminRights)?;
        let gives_admin = given()?.iter().any(|p| is_admin_permission(p.as_str()));
        Ok((!gives_admin).then_some(rights))
    }
}
