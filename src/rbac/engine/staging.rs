use std::sync::{Arc, OnceLock, Weak};

use crate::core::{Clock, ImportOutcome, RealmId, UserId};
use crate::storage::StorageEngine;

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::store::{RbacStore, Rows, StagedRows};
use crate::rbac::types::{
    AssignmentId, Group, GroupId, GroupMember, GroupMembershipEdge, OrganizationRoleGrant, Role,
    RoleAssignment, RoleId, Subject, UserPermissionGrant,
};
use crate::rbac::SvBumper;

use super::{EmbeddedRbacEngine, RoleReferences};

impl EmbeddedRbacEngine {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store: RbacStore::new(storage),
            clock,
            sv_bumper: OnceLock::new(),
            assign_write_lock: std::sync::Mutex::new(()),
        }
    }

    pub(super) fn no_result() -> RbacError {
        RbacError::Storage(Box::new(std::io::Error::other(
            "a one-record import returned no result",
        )))
    }

    fn outcome(exists: bool) -> ImportOutcome {
        if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        }
    }

    pub(super) fn stage_group(
        store: &RbacStore,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<Option<StagedRows>, RbacError> {
        let group_key = keys::encode_group(&group.id);
        let exists = store.get(realm_id, &group_key)?.is_some();
        if exists && !overwrite {
            return Ok(None);
        }
        let slug_key = keys::encode_group_slug(realm_id, &group.slug);
        Ok(Some((
            vec![
                (group_key, Self::ser(group)?),
                (slug_key, Self::ser(&group.id)?),
            ],
            Self::outcome(exists),
        )))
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
        if holder.is_none() || holder != grant.role_id {
            return Err(RbacError::RoleNotFound);
        }
        Ok(Some((
            vec![(key, Self::ser(&grant.role_name)?)],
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
        let entries = self.store.scan(realm_id, prefix, &end)?;
        let mut removed = 0usize;
        for entry in &entries {
            if let Some(user_id) = only_user {
                if !Self::org_role_key_names_user(&entry.key, user_id) {
                    continue;
                }
            }
            self.store.delete(realm_id, &entry.key)?;
            removed += 1;
        }
        Ok(removed)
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
            if let Some(r) = self.load_role(realm_id, &id)? {
                if r.parent_roles.contains(&role.id) {
                    children.push(r);
                }
            }
        }
        let org_prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let org_end = keys::prefix_end(&org_prefix);
        let org_rows = self
            .store
            .scan_keys(realm_id, &org_prefix, &org_end)?
            .into_iter()
            .filter(|k| Self::org_role_key_holder(k, &role.name).is_some())
            .collect();
        Ok(RoleReferences {
            assignments,
            children,
            org_rows,
        })
    }

    pub(super) fn org_role_key_holder(key: &[u8], role_name: &str) -> Option<UserId> {
        let text = std::str::from_utf8(key).ok()?;
        let rest = text.strip_prefix(keys::ORG_ROLE_PREFIX)?;
        let mut parts = rest.splitn(4, ':');
        let (_realm, _org, user, role) = (parts.next(), parts.next(), parts.next()?, parts.next()?);
        if role != role_name {
            return None;
        }
        uuid::Uuid::parse_str(user).ok().map(UserId::new)
    }

    pub fn init_sv_bumper(&self, bumper: &Arc<dyn SvBumper>) {
        let _ = self.sv_bumper.set(Arc::downgrade(bumper));
    }

    pub(super) fn bump_sv_for_user(&self, realm_id: &RealmId, user_id: &UserId) {
        if let Some(b) = self.sv_bumper.get().and_then(Weak::upgrade) {
            b.bump_user_sessions(realm_id, user_id);
        }
    }

    pub(super) fn bump_sv_for_group_members(&self, realm_id: &RealmId, group_id: &GroupId) {
        let prefix = keys::gm_forward_scan_prefix(group_id);
        let end = keys::prefix_end(&prefix);
        let Ok(entries) = self.store.scan(realm_id, &prefix, &end) else {
            return;
        };
        for entry in &entries {
            if let Ok(GroupMember::User(uid)) = Self::de::<GroupMember>(&entry.value) {
                self.bump_sv_for_user(realm_id, &uid);
            }
        }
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
