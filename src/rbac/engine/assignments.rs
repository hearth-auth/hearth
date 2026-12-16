use crate::core::{OrganizationId, RealmId, UserId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::resolve;
use crate::rbac::types::{
    AssignRoleRequest, AssignmentId, GroupId, Page, RoleAssignment, RoleId, RoleStatus,
    RoleSubject, Subject,
};

use super::EmbeddedRbacEngine;

impl AssignmentEngine for EmbeddedRbacEngine {
    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError> {
        match self.load_role(realm_id, &req.role_id)? {
            None => return Err(RbacError::RoleNotFound),
            Some(role) if role.status != RoleStatus::Active => {
                return Err(RbacError::RoleArchived);
            }
            Some(_) => {}
        }
        if let Subject::Group(g) = &req.subject {
            if self.load_group(realm_id, g)?.is_none() {
                return Err(RbacError::GroupNotFound);
            }
        }

        let assignment = {
            let _guard = self
                .assign_write_lock
                .lock()
                .expect("assign write lock poisoned");

            let existing = self
                .subject_assignments(realm_id, &req.subject)?
                .into_iter()
                .find(|a| a.role_id == req.role_id && a.scope == req.scope);
            if let Some(existing) = existing {
                return Ok(existing);
            }

            let now = self.clock.now();
            let id = AssignmentId::generate();
            let assignment = RoleAssignment {
                id: id.clone(),
                realm_id: realm_id.clone(),
                subject: req.subject.clone(),
                role_id: req.role_id.clone(),
                scope: req.scope.clone(),
                assigned_at: now,
                assigned_by: req.assigned_by.clone(),
            };

            let pri = keys::encode_assignment(&id);
            let subject_idx = match &assignment.subject {
                Subject::User(u) => keys::encode_assign_user(u, &id),
                Subject::Group(g) => keys::encode_assign_group(g, &id),
            };
            let role_idx = keys::encode_assign_role(&assignment.role_id, &id);

            self.store.put_batch(
                realm_id,
                &[
                    (pri, Self::ser(&assignment)?),
                    (subject_idx, Self::ser(&id)?),
                    (role_idx, Self::ser(&id)?),
                ],
            )?;

            assignment
        };

        match &assignment.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(assignment)
    }

    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError> {
        let Some(a) = self.load_assignment(realm_id, assignment_id)? else {
            return Err(RbacError::AssignmentNotFound);
        };

        self.store
            .delete(realm_id, &keys::encode_assignment(assignment_id))?;
        let subject_idx = match &a.subject {
            Subject::User(u) => keys::encode_assign_user(u, assignment_id),
            Subject::Group(g) => keys::encode_assign_group(g, assignment_id),
        };
        self.store.delete(realm_id, &subject_idx)?;
        self.store.delete(
            realm_id,
            &keys::encode_assign_role(&a.role_id, assignment_id),
        )?;

        match &a.subject {
            Subject::User(uid) => self.bump_sv_for_user(realm_id, uid),
            Subject::Group(gid) => self.bump_sv_for_group_members(realm_id, gid),
        }

        Ok(())
    }

    fn get_assignment(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<Option<RoleAssignment>, RbacError> {
        self.load_assignment(realm_id, assignment_id)
    }

    fn list_user_org_contexts(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<OrganizationId>, RbacError> {
        Ok(resolve::org_contexts(self, realm_id, user_id)?
            .into_iter()
            .collect())
    }

    fn list_user_assignments(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_user_scan_prefix(user_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn list_group_assignments(
        &self,
        realm_id: &RealmId,
        group_id: &GroupId,
    ) -> Result<Vec<RoleAssignment>, RbacError> {
        let prefix = keys::assign_group_scan_prefix(group_id);
        self.scan_assignments_by_prefix(realm_id, &prefix)
    }

    fn list_role_members(
        &self,
        realm_id: &RealmId,
        role_id: &RoleId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<RoleSubject>, RbacError> {
        let prefix = keys::assign_role_scan_prefix(role_id);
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
                let suffix = &entry.key[prefix.len()..];
                next_cursor = Some(String::from_utf8_lossy(suffix).to_string());
                break;
            }
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                let subject = match a.subject {
                    Subject::User(u) => RoleSubject::User(u),
                    Subject::Group(g) => RoleSubject::Group(g),
                };
                items.push(subject);
            }
        }
        Ok(Page { items, next_cursor })
    }
}
