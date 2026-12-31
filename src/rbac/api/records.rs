use crate::core::{ImportOutcome, RealmId};
use crate::rbac::{
    Group, GroupMembershipEdge, OrganizationRoleGrant, OrphanRef, PermissionRecord, RbacError,
    RbacImportRecords, Role, RoleAssignment, ScopeExport, UserPermissionGrant,
};

pub trait RbacRecordEngine: Send + Sync {
    fn export_all_permissions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<PermissionRecord>, RbacError>;

    fn export_all_scopes(&self, realm_id: &RealmId) -> Result<Vec<ScopeExport>, RbacError>;

    fn visit_all_assignments(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RoleAssignment>,
    ) -> Result<(), RbacError>;

    fn export_all_assignments(&self, realm_id: &RealmId) -> Result<Vec<RoleAssignment>, RbacError> {
        let mut out = Vec::new();
        self.visit_all_assignments(realm_id, &mut |assignment| {
            out.push(assignment);
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    fn orphaned_references(&self, realm_id: &RealmId) -> Result<Vec<OrphanRef>, RbacError>;

    fn export_all_group_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, GroupMembershipEdge>,
    ) -> Result<(), RbacError>;

    fn export_all_user_permissions(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, UserPermissionGrant>,
    ) -> Result<(), RbacError>;

    fn export_all_organization_roles(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationRoleGrant>,
    ) -> Result<(), RbacError>;

    fn import_role(
        &self,
        realm_id: &RealmId,
        role: &Role,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn import_permission(
        &self,
        realm_id: &RealmId,
        record: &PermissionRecord,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn import_group(
        &self,
        realm_id: &RealmId,
        group: &Group,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn import_assignment(
        &self,
        realm_id: &RealmId,
        assignment: &RoleAssignment,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn import_scope(
        &self,
        realm_id: &RealmId,
        scope: &ScopeExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn import_group_membership(
        &self,
        realm_id: &RealmId,
        edge: &GroupMembershipEdge,
        overwrite: bool,
    ) -> Result<ImportOutcome, RbacError>;

    fn preview_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>>;

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: RbacImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, RbacError>>;
}
