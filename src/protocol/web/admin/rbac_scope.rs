use crate::core::OrganizationId;

pub(super) fn parse_rbac_scope(scope: &str) -> Result<crate::rbac::Scope, String> {
    if scope == "realm" {
        return Ok(crate::rbac::Scope::Realm);
    }
    if let Some(rest) = scope.strip_prefix("org:") {
        let uuid = rest
            .parse::<uuid::Uuid>()
            .map_err(|_| format!("invalid org UUID: {rest}"))?;
        return Ok(crate::rbac::Scope::Org {
            org_id: OrganizationId::new(uuid),
        });
    }
    Err(format!("unrecognised scope: {scope}"))
}
