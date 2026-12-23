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
        let role_key = keys::encode_role(&role.id);
        let exists = self.store.get(realm_id, &role_key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let name_key = keys::encode_role_name(realm_id, &role.name);
        self.store.put_batch(
            realm_id,
            &[
                (role_key, Self::ser(role)?),
                (name_key, Self::ser(&role.id)?),
            ],
        )?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError> {
        let key = keys::encode_permission(realm_id, record.name.as_str());
        let exists = self.store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.store.put(realm_id, &key, &Self::ser(record)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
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
        let exists = self.store.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let stored = StoredScope {
            name: scope.name.clone(),
            permissions: scope.permissions.clone(),
        };
        self.store.put(realm_id, &key, &Self::ser(&stored)?)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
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

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>> {
        match records {
            RbacImportRecords::Groups(groups) => {
                self.store.import_staged(realm_id, groups, |group| {
                    Self::stage_group(&self.store, realm_id, group, overwrite)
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
