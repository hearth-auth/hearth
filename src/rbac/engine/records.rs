use std::collections::{BTreeSet, HashSet};

use crate::core::{ImportOutcome, RealmId};

use crate::rbac::error::RbacError;
use crate::rbac::keys;
use crate::rbac::prelude::*;
use crate::rbac::seed::StoredScope;
use crate::rbac::types::{
    Group, GroupMember, GroupMembershipEdge, OrganizationRoleGrant, OrphanKind, OrphanRef,
    Permission, PermissionRecord, PermissionStatus, RbacImportRecords, Role, RoleAssignment,
    RoleId, RoleStatus, ScopeExport, UserPermissionGrant,
};

use super::conditional::Change;
use super::EmbeddedRbacEngine;

impl RbacRecordEngine for EmbeddedRbacEngine {
    fn export_all_permissions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<PermissionRecord>, RbacError> {
        let prefix = keys::permission_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(record) = Self::de::<PermissionRecord>(&entry.value) else {
                continue;
            };
            out.push(record);
        }
        Ok(out)
    }

    fn export_all_scopes(&self, realm_id: &RealmId) -> Result<Vec<ScopeExport>, RbacError> {
        let prefix = keys::scope_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self.store.scan(realm_id, &prefix, &end)?;
        let mut out = Vec::new();
        for entry in entries {
            let Ok(stored) = Self::de::<StoredScope>(&entry.value) else {
                continue;
            };
            out.push(ScopeExport {
                name: stored.name,
                permissions: stored.permissions,
            });
        }
        Ok(out)
    }

    fn export_all_group_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, GroupMembershipEdge>,
    ) -> Result<(), RbacError> {
        let prefix = keys::gm_forward_realm_scan_prefix();
        let end = keys::prefix_end(&prefix);
        self.store
            .visit_entries(realm_id, &prefix, &end, &mut |key, value| {
                let (Some(group_id), Ok(member)) = (
                    keys::decode_gm_forward_group(key),
                    Self::de::<GroupMember>(value),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(GroupMembershipEdge { group_id, member })
            })?;
        Ok(())
    }

    fn orphaned_references(&self, realm_id: &RealmId) -> Result<Vec<OrphanRef>, RbacError> {
        let scan = |prefix: Vec<u8>| {
            let end = keys::prefix_end(&prefix);
            self.store.scan(realm_id, &prefix, &end)
        };
        let mut archived_perms: HashSet<String> = HashSet::new();
        for entry in scan(keys::permission_scan_prefix(realm_id))? {
            if let Ok(record) = Self::de::<PermissionRecord>(&entry.value) {
                if record.status == PermissionStatus::Archived {
                    archived_perms.insert(record.name.as_str().to_string());
                }
            }
        }
        let mut roles: std::collections::HashMap<RoleId, Role> = std::collections::HashMap::new();
        for entry in scan(keys::role_name_scan_prefix(realm_id))? {
            if let Ok(id) = Self::de::<RoleId>(&entry.value) {
                if let Some(role) = self.load_role(realm_id, &id)? {
                    roles.insert(id, role);
                }
            }
        }

        let mut out: BTreeSet<OrphanRef> = BTreeSet::new();
        let role_ref = |out: &mut BTreeSet<OrphanRef>, id: &RoleId| match roles.get(id) {
            None => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: id.to_string(),
                });
            }
            Some(role) if role.status == RoleStatus::Archived => {
                out.insert(OrphanRef {
                    kind: OrphanKind::Role,
                    reference: role.name.clone(),
                });
            }
            Some(_) => {}
        };
        let archived_perm = |out: &mut BTreeSet<OrphanRef>, p: &Permission| {
            if archived_perms.contains(p.as_str()) {
                out.insert(OrphanRef {
                    kind: OrphanKind::Permission,
                    reference: p.as_str().to_string(),
                });
            }
        };

        for role in roles.values().filter(|r| r.status != RoleStatus::Archived) {
            for p in &role.permissions {
                archived_perm(&mut out, p);
            }
            for parent in &role.parent_roles {
                role_ref(&mut out, parent);
            }
        }
        for assignment in self.export_all_assignments(realm_id)? {
            role_ref(&mut out, &assignment.role_id);
        }
        for entry in scan(keys::user_permission_realm_scan_prefix(realm_id))? {
            if let Ok(grant) = Self::de::<UserPermissionGrant>(&entry.value) {
                archived_perm(&mut out, &grant.permission);
            }
        }
        for entry in scan(keys::org_extra_role_realm_scan_prefix(realm_id))? {
            let Ok(name) = Self::de::<String>(&entry.value) else {
                continue;
            };
            match self.load_role_id_by_name(realm_id, &name)? {
                Some(id) => role_ref(&mut out, &id),
                None => {
                    out.insert(OrphanRef {
                        kind: OrphanKind::RoleName,
                        reference: name,
                    });
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    fn visit_all_assignments(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RoleAssignment>,
    ) -> Result<(), RbacError> {
        let prefix = keys::ASSIGN_PRI_PREFIX.as_bytes().to_vec();
        let end = keys::prefix_end(&prefix);
        self.store
            .visit_entries(
                realm_id,
                &prefix,
                &end,
                &mut |_, value| match Self::de::<RoleAssignment>(value) {
                    Ok(assignment) => visit(assignment),
                    Err(_) => std::ops::ControlFlow::Continue(()),
                },
            )?;
        Ok(())
    }

    fn export_all_user_permissions(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, UserPermissionGrant>,
    ) -> Result<(), RbacError> {
        let prefix = keys::user_permission_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        self.store
            .visit_entries(realm_id, &prefix, &end, &mut |_, value| {
                if let Ok(grant) = Self::de::<UserPermissionGrant>(value) {
                    return visit(grant);
                }
                tracing::warn!(%realm_id, "skipping an unreadable user permission grant");
                std::ops::ControlFlow::Continue(())
            })?;
        Ok(())
    }

    fn export_all_organization_roles(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationRoleGrant>,
    ) -> Result<(), RbacError> {
        let prefix = keys::org_extra_role_realm_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut failure = None;
        self.store
            .visit_entries(realm_id, &prefix, &end, &mut |key, _| {
                if let Some((org_id, user_id, role_name)) = keys::decode_org_extra_role(key) {
                    let role_id = match self.load_role_id_by_name(realm_id, role_name) {
                        Ok(role_id) => role_id,
                        Err(e) => {
                            failure = Some(e);
                            return std::ops::ControlFlow::Break(());
                        }
                    };
                    return visit(OrganizationRoleGrant {
                        org_id,
                        user_id,
                        role_name: role_name.to_string(),
                        role_id,
                    });
                }
                tracing::warn!(%realm_id, "skipping an unreadable organization role grant");
                std::ops::ControlFlow::Continue(())
            })?;
        failure.map_or(Ok(()), Err)
    }

    fn import_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.restore_role(realm_id, role, overwrite)
    }

    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_permission(realm_id, record.name.as_str());
        self.import_definition(realm_id, &key, &Self::ser(record)?, overwrite)
    }

    fn import_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Groups(std::slice::from_ref(group)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_assignment(
        &self,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::Assignments(std::slice::from_ref(assignment)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn import_scope(
        &self,
        realm_id: &RealmId,
        scope: &ScopeExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_scope(realm_id, &scope.name);
        let stored = StoredScope {
            name: scope.name.clone(),
            permissions: scope.permissions.clone(),
        };
        self.import_definition(realm_id, &key, &Self::ser(&stored)?, overwrite)
    }

    fn import_group_membership(
        &self,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        self.import_records(
            realm_id,
            RbacImportRecords::GroupMemberships(std::slice::from_ref(edge)),
            overwrite,
        )
        .pop()
        .unwrap_or_else(|| Err(Self::no_result()))
    }

    fn preview_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        let keys: Vec<Vec<u8>> = match records {
            RbacImportRecords::Permissions(records) => records
                .iter()
                .map(|r| keys::encode_permission(realm_id, r.name.as_str()))
                .collect(),
            RbacImportRecords::Roles(roles) => {
                roles.iter().map(|r| keys::encode_role(&r.id)).collect()
            }
            RbacImportRecords::Scopes(scopes) => scopes
                .iter()
                .map(|s| keys::encode_scope(realm_id, &s.name))
                .collect(),
            RbacImportRecords::Groups(groups) => {
                groups.iter().map(|g| keys::encode_group(&g.id)).collect()
            }
            RbacImportRecords::Assignments(assignments) => assignments
                .iter()
                .map(|a| keys::encode_assignment(&a.id))
                .collect(),
            RbacImportRecords::GroupMemberships(edges) => edges
                .iter()
                .map(|e| keys::encode_gm_forward(&e.group_id, &e.member))
                .collect(),
            RbacImportRecords::UserPermissions(grants) => grants
                .iter()
                .map(|g| {
                    let permission = g.permission.as_str();
                    keys::encode_user_permission(realm_id, &g.user_id, &g.scope, permission)
                })
                .collect(),
            RbacImportRecords::OrganizationRoles(grants) => {
                return grants
                    .iter()
                    .map(|grant| self.preview_organization_role(realm_id, grant, overwrite))
                    .collect();
            }
        };
        keys.iter()
            .map(|key| match self.store.get(realm_id, key)? {
                Some(_) if !overwrite => Ok(ImportOutcome::Skipped),
                row => Ok(Self::outcome(row.is_some())),
            })
            .collect()
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        match records {
            RbacImportRecords::Permissions(records) => records
                .iter()
                .map(|record| self.import_permission(realm_id, record, overwrite))
                .collect(),
            RbacImportRecords::Roles(roles) => roles
                .iter()
                .map(|role| self.import_role(realm_id, role, overwrite))
                .collect(),
            RbacImportRecords::Scopes(scopes) => scopes
                .iter()
                .map(|scope| self.import_scope(realm_id, scope, overwrite))
                .collect(),
            RbacImportRecords::Groups(groups) => {
                self.store.import_staged(realm_id, groups, |group| {
                    self.stage_group(realm_id, group, overwrite)
                })
            }
            RbacImportRecords::Assignments(assignments) => {
                self.store
                    .import_staged(realm_id, assignments, |assignment| {
                        Self::stage_assignment(&self.store, realm_id, assignment, overwrite)
                    })
            }
            RbacImportRecords::GroupMemberships(edges) => {
                self.store.import_staged(realm_id, edges, |edge| {
                    Self::stage_group_membership(&self.store, realm_id, edge, overwrite)
                })
            }
            RbacImportRecords::UserPermissions(grants) => {
                self.store.import_staged(realm_id, grants, |grant| {
                    Self::stage_user_permission(&self.store, realm_id, grant, overwrite)
                })
            }
            RbacImportRecords::OrganizationRoles(grants) => {
                self.store.import_staged(realm_id, grants, |grant| {
                    Self::stage_organization_role(&self.store, realm_id, grant, overwrite)
                })
            }
        }
    }
}

impl EmbeddedRbacEngine {
    fn preview_organization_role(
        &self,
        realm_id: &RealmId,
        grant: &OrganizationRoleGrant,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let name = &grant.role_name;
        let key = keys::encode_org_extra_role(realm_id, &grant.org_id, &grant.user_id, name);
        let exists = self.store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let Some(role_id) = &grant.role_id else {
            return Err(RbacError::RoleNotFound);
        };
        let gets_the_name = match self.load_role_id_by_name(realm_id, name)? {
            Some(holder) => holder == *role_id,
            None => {
                overwrite
                    || self
                        .store
                        .get(realm_id, &keys::encode_role(role_id))?
                        .is_none()
            }
        };
        if gets_the_name {
            Ok(Self::outcome(exists))
        } else {
            Err(RbacError::RoleNotFound)
        }
    }

    fn import_definition(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        loop {
            let row = self.row_as_read(realm_id, key.to_vec())?;
            let exists = row.expected.is_some();
            if exists && !overwrite {
                return Ok(ImportOutcome::Skipped);
            }
            let change = Change {
                conditions: vec![row],
                puts: vec![(key.to_vec(), value.to_vec())],
                ..Change::default()
            };
            if self.commit(realm_id, &change)? {
                return Ok(Self::outcome(exists));
            }
        }
    }
}
