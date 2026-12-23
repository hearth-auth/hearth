use std::ops::ControlFlow;
use std::sync::Arc;

use crate::core::{Clock, ImportOutcome, OrganizationId, RealmId, UserId};
use crate::storage::StorageEngine;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::store::{RbacStore, Rows, StagedRows};
use crate::rbac::types::{
    AssignmentId, GroupMembershipEdge, OrganizationRoleGrant, Role, RoleAssignment, RoleId,
    Subject, UserPermissionGrant,
};

use super::{EmbeddedRbacEngine, RoleReferences};

impl EmbeddedRbacEngine {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store: RbacStore::new(storage),
            clock,
        }
    }

    pub(super) fn no_result() -> RbacError {
        RbacError::Storage(Box::new(std::io::Error::other(
            "a one-record import returned no result",
        )))
    }

    pub(super) fn outcome(exists: bool) -> ImportOutcome {
        if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        }
    }

    pub(super) fn stage_assignment(
        store: &RbacStore,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let pri = keys::encode_assignment(&assignment.id);
        let exists = store.get(realm_id, &pri)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let subject_idx = match &assignment.subject {
            Subject::User(u) => keys::encode_assign_user(u, &assignment.id),
            Subject::Group(g) => keys::encode_assign_group(g, &assignment.id),
        };
        let role_idx = keys::encode_assign_role(&assignment.role_id, &assignment.id);
        Ok(Some((
            vec![
                (pri, Self::ser(assignment)?),
                (subject_idx, Self::ser(&assignment.id)?),
                (role_idx, Self::ser(&assignment.id)?),
            ],
            Self::outcome(exists),
        )))
    }

    pub(super) fn stage_group_membership(
        store: &RbacStore,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let forward = keys::encode_gm_forward(&edge.group_id, &edge.member);
        let exists = store.get(realm_id, &forward)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let reverse = keys::encode_gm_reverse(&edge.member, &edge.group_id);
        Ok(Some((
            vec![
                (forward, Self::ser(&edge.member)?),
                (reverse, Self::ser(&edge.group_id)?),
                (
                    keys::GROUP_HIERARCHY.to_vec(),
                    uuid::Uuid::new_v4().as_bytes().to_vec(),
                ),
                (
                    keys::encode_group_last_use(&edge.group_id),
                    uuid::Uuid::new_v4().as_bytes().to_vec(),
                ),
            ],
            Self::outcome(exists),
        )))
    }

    pub(super) fn user_permission_rows(
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
    ) -> Result<Rows, RbacError> {
        let UserPermissionGrant {
            user_id,
            permission,
            scope,
            ..
        } = grant;
        let permission = permission.as_str();
        Ok(vec![
            (
                keys::encode_user_permission(realm_id, user_id, scope, permission),
                Self::ser(grant)?,
            ),
            (
                keys::encode_user_permission_by_perm(realm_id, permission, scope, user_id),
                Vec::new(),
            ),
        ])
    }

    pub(super) fn stage_user_permission(
        store: &RbacStore,
        realm_id: &RealmId,
        grant: &UserPermissionGrant,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let grant = UserPermissionGrant {
            realm_id: realm_id.clone(),
            ..grant.clone()
        };
        let rows = Self::user_permission_rows(realm_id, &grant)?;
        let exists = store.get(realm_id, &rows[0].0)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        Ok(Some((rows, Self::outcome(exists))))
    }

    pub(super) fn stage_organization_role(
        store: &RbacStore,
        realm_id: &RealmId,
        grant: &OrganizationRoleGrant,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let key =
            keys::encode_org_extra_role(realm_id, &grant.org_id, &grant.user_id, &grant.role_name);
        let exists = store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let holder = store
            .get(
                realm_id,
                &keys::encode_role_name(realm_id, &grant.role_name),
            )?
            .map(|bytes| Self::de::<RoleId>(&bytes))
            .transpose()?;
        let Some(role_id) = holder.filter(|role_id| Some(role_id) == grant.role_id.as_ref()) else {
            return Err(RbacError::RoleNotFound);
        };
        Ok(Some((
            vec![
                (key, Self::ser(&grant.role_name)?),
                (
                    keys::encode_role_last_use(&role_id),
                    uuid::Uuid::new_v4().as_bytes().to_vec(),
                ),
            ],
            Self::outcome(exists),
        )))
    }

    pub(super) fn purge_org_role_rows(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        only_user: Option<&UserId>,
    ) -> Result<usize, RbacError> {
        let end = keys::prefix_end(prefix);
        let mut removed = 0usize;
        loop {
            let mut found = self.store.scan_keys(realm_id, prefix, &end)?;
            if let Some(user_id) = only_user {
                found.retain(|key| Self::org_role_key_names_user(key, user_id));
            }
            if found.is_empty() {
                return Ok(removed);
            }
            removed += found.len();
            self.store.write_batch(realm_id, &[], &found)?;
        }
    }

    fn org_role_key_names_user(key: &[u8], user_id: &UserId) -> bool {
        let Ok(text) = std::str::from_utf8(key) else {
            return false;
        };
        let Some(rest) = text.strip_prefix(keys::ORG_ROLE_PREFIX) else {
            return false;
        };
        let mut parts = rest.splitn(4, ':');
        let (_realm, _org, user) = (parts.next(), parts.next(), parts.next());
        user.is_some_and(|u| u == user_id.as_uuid().to_string())
    }

    pub(super) fn role_references(
        &self,
        realm_id: &RealmId,
        role: &Role,
        owns_name: bool,
    ) -> Result<RoleReferences, RbacError> {
        let asgn_prefix = keys::assign_role_scan_prefix(&role.id);
        let asgn_end = keys::prefix_end(&asgn_prefix);
        let mut assignments = Vec::new();
        for e in self.store.scan(realm_id, &asgn_prefix, &asgn_end)? {
            let aid: AssignmentId = Self::de(&e.value)?;
            assignments.push((e.key, self.load_assignment(realm_id, &aid)?, aid));
        }
        let name_prefix = keys::role_name_scan_prefix(realm_id);
        let name_end = keys::prefix_end(&name_prefix);
        let mut children = Vec::new();
        for e in self.store.scan(realm_id, &name_prefix, &name_end)? {
            let id: RoleId = Self::de(&e.value)?;
            match self.load_role_row(realm_id, &id) {
                Ok(child) if child.0.parent_roles.contains(&role.id) => children.push(child),
                Ok(_) | Err(RbacError::RoleNotFound) => {}
                Err(e) => return Err(e),
            }
        }
        let org_rows = if owns_name {
            self.org_rows_named(realm_id, &role.name)?
        } else {
            Vec::new()
        };
        Ok(RoleReferences {
            assignments,
            children,
            org_rows,
        })
    }

    pub(super) fn org_rows_named(
        &self,
        realm_id: &RealmId,
        role_name: &str,
    ) -> Result<Vec<Vec<u8>>, RbacError> {
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut rows = Vec::new();
        self.store.visit_keys(realm_id, &prefix, &end, &mut |key| {
            if key.ends_with(role_name.as_bytes())
                && Self::org_role_key_holder(key, role_name).is_some()
            {
                rows.push(key.to_vec());
            }
            ControlFlow::Continue(())
        })?;
        Ok(rows)
    }

    pub(super) fn org_role_key_holder(key: &[u8], role_name: &str) -> Option<UserId> {
        let (_org, user, role) = Self::org_role_key_parts(key)?;
        (role == role_name).then_some(user)
    }

    pub(super) fn org_role_key_parts(key: &[u8]) -> Option<(OrganizationId, UserId, &str)> {
        let text = std::str::from_utf8(key).ok()?;
        let rest = text.strip_prefix(keys::ORG_ROLE_PREFIX)?;
        let mut parts = rest.splitn(4, ':').skip(1);
        let org = uuid::Uuid::parse_str(parts.next()?).ok()?;
        let user = uuid::Uuid::parse_str(parts.next()?).ok()?;
        Some((OrganizationId::new(org), UserId::new(user), parts.next()?))
    }

    pub(super) fn ser<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, RbacError> {
        serde_json::to_vec(v).map_err(|e| RbacError::Serialization {
            reason: e.to_string(),
        })
    }

    pub(super) fn de<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, RbacError> {
        serde_json::from_slice(bytes).map_err(|e| RbacError::Serialization {
            reason: e.to_string(),
        })
    }
}
