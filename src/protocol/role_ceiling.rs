use crate::core::RealmId;
use crate::rbac::{Permission, RbacEngine, RbacError, RoleId};

pub(crate) fn role_definition_ceiling_violation(
    rbac: &dyn RbacEngine,
    realm_id: &RealmId,
    held: &[String],
    permissions: &[Permission],
    parent_roles: &[RoleId],
) -> Result<Option<String>, RbacError> {
    if held.iter().any(|p| p == "hearth.admin") {
        return Ok(None);
    }
    let holds = |p: &Permission| held.iter().any(|h| h.as_str() == p.as_str());
    if let Some(p) = permissions.iter().find(|p| !holds(p)) {
        return Ok(Some(p.as_str().to_string()));
    }
    for parent in parent_roles {
        let inherited = rbac.resolve_role_permissions(realm_id, parent)?;
        if let Some(p) = inherited.iter().find(|p| !holds(p)) {
            return Ok(Some(p.as_str().to_string()));
        }
    }
    Ok(None)
}
