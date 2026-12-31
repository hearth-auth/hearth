use crate::core::{OrganizationId, RealmId, UserId};

use super::conditional::Change;
use super::EmbeddedRbacEngine;
use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::resolve;
use crate::rbac::types::{
    AccessRemoval, AssignRoleRequest, AssignmentId, GroupId, Page, RoleAssignment, RoleId,
    RoleStatus, RoleSubject, Subject,
};
use crate::storage::Precondition;

impl AssignmentEngine for EmbeddedRbacEngine {
    fn claim_first_administrator(
        &self,
        system_realm: &RealmId,
        user_id: &UserId,
    ) -> Result<UserId, RbacError> {
        let mark = keys::FIRST_ADMINISTRATOR.to_vec();
        let claim = Change {
            conditions: vec![Precondition::absent(mark.clone())],
            puts: vec![(mark, user_id.as_uuid().as_bytes().to_vec())],
            ..Change::default()
        };
        if self.commit(system_realm, &claim)? {
            return Ok(user_id.clone());
        }
        self.first_administrator(system_realm)?
            .ok_or(RbacError::AssignmentNotFound)
    }

    fn first_administrator(&self, system_realm: &RealmId) -> Result<Option<UserId>, RbacError> {
        let stored = self.store.get(system_realm, keys::FIRST_ADMINISTRATOR)?;
        stored
            .map(|id| {
                uuid::Uuid::from_slice(&id)
                    .map(UserId::new)
                    .map_err(|e| RbacError::Serialization {
                        reason: e.to_string(),
                    })
            })
            .transpose()
    }

    fn assign_role(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
    ) -> Result<RoleAssignment, RbacError> {
        loop {
            if let Some(assignment) = self.assign_role_while(realm_id, req, &[])? {
                return Ok(assignment);
            }
        }
    }

    fn assign_role_while(
        &self,
        realm_id: &RealmId,
        req: &AssignRoleRequest,
        unchanged: &[Precondition],
    ) -> Result<Option<RoleAssignment>, RbacError> {
        let mut assignment = RoleAssignment {
            id: Self::assignment_id(realm_id, req)?,
            realm_id: realm_id.clone(),
            subject: req.subject.clone(),
            role_id: req.role_id.clone(),
            scope: req.scope.clone(),
            assigned_at: self.clock.now(),
            assigned_by: req.assigned_by.clone(),
        };
        loop {
            if !self.rows_unchanged(realm_id, unchanged)? {
                return Ok(None);
            }
            let (role, role_unchanged) = self.load_role_row(realm_id, &req.role_id)?;
            if role.status != RoleStatus::Active {
                return Err(RbacError::RoleArchived);
            }
            Self::refuse_other_scope_kind(&role, &req.scope)?;
            let [primary, subject_idx, role_idx] = Self::assignment_keys(&assignment);
            let row = self.row_as_read(realm_id, primary.clone())?;
            if let Some(bytes) = &row.expected {
                let held: RoleAssignment = Self::de(bytes)?;
                if (&held.subject, &held.role_id, &held.scope)
                    != (&req.subject, &req.role_id, &req.scope)
                {
                    assignment.id = AssignmentId::generate();
                    continue;
                }
            }
            let id = Self::ser(&assignment.id)?;
            let mut change = Change {
                conditions: [unchanged, &[role_unchanged, row]].concat(),
                puts: vec![
                    (primary, Self::ser(&assignment)?),
                    (subject_idx, id.clone()),
                    (role_idx, id),
                ],
                ..Change::default()
            };
            change.mark_role_used(&req.role_id);
            match &req.subject {
                Subject::Group(g) => {
                    change.conditions.push(self.load_group_row(realm_id, g)?.1);
                    change.mark_group_used(g);
                }
                Subject::User(_) => {
                    let given = || self.resolve_role_permissions(realm_id, &req.role_id);
                    let rights = self.unless_it_gives_admin_rights(realm_id, given)?;
                    change.conditions.extend(rights);
                }
            }
            let existing = self
                .subject_assignments(realm_id, &req.subject)?
                .into_iter()
                .find(|a| a.role_id == req.role_id && a.scope == req.scope);
            if let Some(existing) = existing {
                return Ok(Some(existing));
            }
            if self.commit(realm_id, &change)? {
                return Ok(Some(assignment));
            }
        }
    }

    fn unassign_role(
        &self,
        realm_id: &RealmId,
        assignment_id: &AssignmentId,
    ) -> Result<(), RbacError> {
        let removal = AccessRemoval::Assignment(assignment_id.clone());
        self.remove_access(realm_id, &removal, None)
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
        let (entries, next_cursor) = self.page_of(realm_id, &prefix, cursor, limit)?;
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let aid: AssignmentId = Self::de(&entry.value)?;
            if let Some(a) = self.load_assignment(realm_id, &aid)? {
                items.push(match a.subject {
                    Subject::User(u) => RoleSubject::User(u),
                    Subject::Group(g) => RoleSubject::Group(g),
                });
            }
        }
        Ok(Page { items, next_cursor })
    }
}
