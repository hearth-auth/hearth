use crate::core::{OrganizationId, RealmId, Uri, UserId};
use crate::identity::oidc::OAuthClient;
use crate::identity::prelude::*;
use crate::identity::types::{AuthorizationScopes, ConsentKey};
use crate::identity::{ClientTrustLevel, IdentityError};
use crate::rbac::tool_permissions::ToolGroupMap;
use crate::rbac::{RbacError, ResolvedPermissions, ScopeMode, ScopeRequest};

use super::EmbeddedIdentityEngine;

pub(super) struct ScopeGrant<'a> {
    pub(super) user_id: Option<&'a UserId>,
    pub(super) client: Option<&'a OAuthClient>,
    pub(super) requested: &'a [String],
    pub(super) resource: Option<&'a Uri>,
    pub(super) org_id: Option<&'a OrganizationId>,
    pub(super) mode: ScopeMode,
    pub(super) narrowed: bool,
    pub(super) issuing: bool,
}

pub(super) fn scope_list(scope: Option<&str>) -> Vec<String> {
    scope
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

impl EmbeddedIdentityEngine {
    pub(super) fn grant_scopes(
        &self,
        realm_id: &RealmId,
        grant: &ScopeGrant<'_>,
    ) -> Result<ResolvedPermissions, IdentityError> {
        let (trust_level, declared) = grant
            .client
            .map_or((ClientTrustLevel::FirstParty, &[][..]), |c| {
                (c.trust_level(), c.declared_scopes())
            });
        let tool_groups = self.tool_groups(realm_id)?;
        let resolved = self
            .rbac
            .resolve_with_scopes(
                realm_id,
                &ScopeRequest {
                    user_id: grant.user_id,
                    org_id: grant.org_id,
                    requested: grant.requested,
                    trust_level,
                    declared,
                    resource: grant.resource,
                    mode: grant.mode,
                    narrowed: grant.narrowed,
                    tool_groups: &tool_groups,
                },
            )
            .map_err(|e| match e {
                RbacError::InvalidScope { reason } => match grant.mode {
                    ScopeMode::Request => IdentityError::InvalidScope { reason },
                    ScopeMode::Reissue => IdentityError::InvalidGrant { reason },
                },
                RbacError::TokenSizeExceeded {
                    limit,
                    limit_value,
                    actual,
                } => IdentityError::TokenTooLarge {
                    limit: format!("access_token_{limit}"),
                    limit_value,
                    actual,
                },
                e => IdentityError::Internal {
                    reason: format!("rbac resolve failed: {e}"),
                },
            })?;
        self.audit_orphans(realm_id, &resolved.orphans)?;
        if grant.issuing {
            crate::rbac::enforce_token_caps(
                &resolved.permissions,
                &resolved.roles,
                &resolved.groups,
            )
            .map_err(|e| match e {
                RbacError::TokenSizeExceeded {
                    limit,
                    limit_value,
                    actual,
                } => IdentityError::TokenTooLarge {
                    limit: format!("access_token_{limit}"),
                    limit_value,
                    actual,
                },
                e => IdentityError::Internal {
                    reason: format!("rbac caps failed: {e}"),
                },
            })?;
        }
        Ok(resolved)
    }

    pub(super) fn tool_groups(&self, realm_id: &RealmId) -> Result<ToolGroupMap, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .map(|realm| realm.config().tool_groups.clone())
            .unwrap_or_default())
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn resolve_org_parameter(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        organization: &str,
    ) -> Result<OrganizationId, IdentityError> {
        let org = match organization.parse::<OrganizationId>() {
            Ok(id) => self.get_organization(realm_id, &id)?,
            Err(_) => self.get_organization_by_slug(realm_id, organization)?,
        };
        let org_id = org
            .map(|o| o.id().clone())
            .ok_or(IdentityError::OrganizationAccessDenied)?;
        if self.org_context_holds(realm_id, &org_id, user_id)? {
            Ok(org_id)
        } else {
            Err(IdentityError::OrganizationAccessDenied)
        }
    }

    pub(super) fn org_context_holds(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let active = self
            .get_organization(realm_id, org_id)?
            .is_some_and(|o| o.status() == crate::identity::OrganizationStatus::Active);
        Ok(active && self.get_membership(realm_id, org_id, user_id)?.is_some())
    }

    pub(super) fn grant_family_narrowed(&self, realm_id: &RealmId, fid: Option<&str>) -> bool {
        let Some(fid) = fid else {
            return false;
        };
        self.storage
            .get(realm_id, &crate::identity::keys::encode_grant_family(fid))
            .ok()
            .flatten()
            .and_then(|bytes| {
                serde_json::from_slice::<crate::identity::oidc::StoredGrantFamily>(&bytes).ok()
            })
            .is_none_or(|family| family.scope_narrowed)
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn resolve_authorization_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> Result<AuthorizationScopes, IdentityError> {
        let client = self
            .get_client(realm_id, client_id)?
            .ok_or(IdentityError::InvalidClient)?;
        let org_id = organization
            .map(|o| self.resolve_org_parameter(realm_id, user_id, o))
            .transpose()?;
        Self::validate_client_scope_request(&client, scope)?;
        let resource = resource
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;
        let requested = scope_list(Some(scope));
        let granted = self.grant_scopes(
            realm_id,
            &ScopeGrant {
                user_id: Some(user_id),
                client: Some(&client),
                requested: &requested,
                resource: resource.as_ref(),
                org_id: org_id.as_ref(),
                mode: ScopeMode::Request,
                narrowed: false,
                issuing: false,
            },
        )?;
        let consent = self.consent_state(
            realm_id,
            &client,
            &ConsentKey {
                user_id: user_id.clone(),
                client_id: client_id.clone(),
                org_id: org_id.clone(),
                resource,
            },
            &granted.granted_scopes,
        )?;
        Ok(AuthorizationScopes {
            scopes: granted.granted_scopes,
            consent,
            org_id,
        })
    }
}
