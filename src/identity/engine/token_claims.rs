use serde::Serialize;

use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;

pub(crate) fn validate_claim_payload(
    target: ClaimTarget,
    roles: &[String],
    groups: &[String],
    permissions: &[String],
) -> Result<(), IdentityError> {
    const MAX_PERMISSIONS: usize = 100;
    const MAX_ROLES: usize = 50;
    const MAX_GROUPS: usize = 50;
    const MAX_CLAIM_BYTES: usize = 8192;

    let target_prefix = match target {
        ClaimTarget::AccessToken => "access_token",
        ClaimTarget::IdToken => "id_token",
        ClaimTarget::UserInfo => "userinfo",
    };

    if permissions.len() > MAX_PERMISSIONS {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_permissions_per_token"),
            limit_value: MAX_PERMISSIONS,
            actual: permissions.len(),
        });
    }
    if roles.len() > MAX_ROLES {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_roles_per_token"),
            limit_value: MAX_ROLES,
            actual: roles.len(),
        });
    }
    if groups.len() > MAX_GROUPS {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_groups_per_token"),
            limit_value: MAX_GROUPS,
            actual: groups.len(),
        });
    }

    let payload = ClaimPayloadSize {
        roles,
        groups,
        permissions,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|e| IdentityError::Internal {
        reason: format!("token size serialization failed: {e}"),
    })?;
    if bytes.len() > MAX_CLAIM_BYTES {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_claims_bytes_per_token"),
            limit_value: MAX_CLAIM_BYTES,
            actual: bytes.len(),
        });
    }

    Ok(())
}

#[derive(Serialize)]
pub(super) struct ClaimPayloadSize<'a> {
    pub(super) roles: &'a [String],
    pub(super) groups: &'a [String],
    pub(super) permissions: &'a [String],
}
