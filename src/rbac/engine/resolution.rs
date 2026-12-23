use std::collections::{BTreeSet, HashSet};

use crate::core::{OrganizationId, RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::prelude::*;
use crate::rbac::resolve::{self, Resolver};
use crate::rbac::types::{
    GroupId, GroupMember, Permission, ResolvedPermissions, RoleId, ScopeRequest,
};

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

    fn realm_wide_permissions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<Permission>, RbacError> {
        Ok(self
            .resolve_full_cached(user_id, realm_id, None)?
            .permissions)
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
        Ok(resolve::expand_role_permissions(self, realm_id, role_id)?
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
                conferred.extend(resolve::expand_role_permissions(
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
