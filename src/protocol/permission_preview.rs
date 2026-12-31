use crate::core::{ClientTrustLevel, OrganizationId, UserId};
use crate::identity::Realm;
use crate::rbac::{
    enforce_token_caps, RbacEngine, RbacError, ResolvedPermissions, ScopeMode, ScopeRequest,
};

pub(crate) fn permissions_of_a_first_party_token(
    rbac: &dyn RbacEngine,
    realm: &Realm,
    user_id: &UserId,
    org_id: Option<&OrganizationId>,
    scope: Option<&str>,
) -> Result<ResolvedPermissions, RbacError> {
    let requested: Vec<String> = scope
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let resolved = rbac.resolve_with_scopes(
        realm.id(),
        &ScopeRequest {
            user_id: Some(user_id),
            org_id,
            requested: &requested,
            trust_level: ClientTrustLevel::FirstParty,
            declared: &[],
            resource: None,
            mode: ScopeMode::Request,
            narrowed: false,
            user_follows: false,
            tool_groups: &realm.config().tool_groups,
        },
    )?;
    enforce_token_caps(&resolved.permissions, &resolved.roles, &resolved.groups)?;
    Ok(resolved)
}
