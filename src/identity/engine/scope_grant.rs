use crate::core::{ClientId, OrganizationId, RealmId, Timestamp, Uri, UserId};
use crate::identity::oidc::OAuthClient;
use crate::identity::prelude::*;
use crate::identity::tokens::{parse_issued_client_id, TokenClaims};
use crate::identity::types::{AuthorizationScopes, ConsentKey, ConsentRecord, ConsentState, User};
use crate::identity::{ClientTrustLevel, IdentityError};
use crate::rbac::tool_permissions::{remove_denied_tools, ToolGroupMap};
use crate::rbac::{Permission, RbacError, ResolvedPermissions, ScopeMode, ScopeRequest};

use super::oauth_endpoints::resolution_error;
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

pub(super) fn parse_org_claim(org: &str) -> Option<OrganizationId> {
    uuid::Uuid::parse_str(org.strip_prefix("org_").unwrap_or(org))
        .ok()
        .map(OrganizationId::new)
}

fn add_denies(
    permissions: &mut Vec<Permission>,
    others: Vec<Permission>,
    tool_groups: &ToolGroupMap,
) {
    for deny in others.into_iter().filter(Permission::is_tool_deny) {
        if !permissions.contains(&deny) {
            permissions.push(deny);
        }
    }
    remove_denied_tools(permissions, tool_groups);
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
                    user_follows: grant.user_id.is_none() && !grant.issuing,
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
        let consent = self.consent_to_ask(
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
            scope_narrowed: granted.scope_narrowed,
        })
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn token_grant(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&OrganizationId>,
    ) -> Result<Option<(User, Option<OAuthClient>, ResolvedPermissions)>, IdentityError> {
        let Ok(user_id) = Self::parse_user_id_claim(claims) else {
            return Ok(None);
        };
        let Some(user) = self.get_user(realm_id, &user_id)? else {
            return Ok(None);
        };
        let client = match claims.client_id() {
            None => None,
            Some(raw) => {
                let Some(client_id) = parse_issued_client_id(raw) else {
                    return Ok(None);
                };
                let Some(client) = self.get_client(realm_id, &client_id)? else {
                    return Ok(None);
                };
                Some(client)
            }
        };
        let resource = claims
            .aud
            .resource(&self.config.token.audience)
            .and_then(|r| Uri::try_from(r.to_string()).ok());
        match self.grant_scopes(
            realm_id,
            &ScopeGrant {
                user_id: Some(&user_id),
                client: client.as_ref(),
                requested: &scope_list(claims.scope.as_deref()),
                resource: resource.as_ref(),
                org_id,
                mode: ScopeMode::Reissue,
                narrowed: claims.act.is_some()
                    || self.grant_family_narrowed(realm_id, claims.fid.as_deref()),
                issuing: true,
            },
        ) {
            Ok(mut resolved) => {
                if org_id.is_none() {
                    let left = claims.oid.as_deref().and_then(parse_org_claim);
                    self.remove_what_denies_cover(
                        realm_id,
                        &user_id,
                        left.as_ref(),
                        &mut resolved,
                    )?;
                }
                Ok(Some((user, client, resolved)))
            }
            Err(IdentityError::InvalidGrant { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn keep_what_was_agreed(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        user: &User,
        app: &OAuthClient,
        org_id: Option<&OrganizationId>,
        resolved: &mut ResolvedPermissions,
    ) -> Result<bool, IdentityError> {
        if !app.has_consent_step() {
            return Ok(true);
        }
        let Some(row) = self.consent_behind(realm_id, claims, user.id(), app, org_id)? else {
            return Ok(false);
        };
        let agreed = &row.disclosure.permissions;
        resolved
            .permissions
            .retain(|p| p.is_tool_deny() || agreed.iter().any(|a| a == p.as_str()));
        Ok(true)
    }

    fn consent_behind(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        user_id: &UserId,
        app: &OAuthClient,
        org_id: Option<&OrganizationId>,
    ) -> Result<Option<ConsentRecord>, IdentityError> {
        let key = ConsentKey {
            user_id: user_id.clone(),
            client_id: app.client_id().clone(),
            org_id: org_id.cloned(),
            resource: claims
                .aud
                .resource(&self.config.token.audience)
                .and_then(|r| Uri::try_from(r.to_string()).ok()),
        };
        self.find_consent(realm_id, app, &key)
    }

    pub(super) fn agreed_since(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        app: &ClientId,
        time: Timestamp,
    ) -> Result<bool, IdentityError> {
        let Some(app) = self.get_client(realm_id, app)? else {
            return Ok(false);
        };
        if !app.has_consent_step() {
            return Ok(true);
        }
        let user_id = Self::parse_user_id_claim(claims)?;
        let org_id = self.active_org_of_token(realm_id, claims);
        let row = self.consent_behind(realm_id, claims, &user_id, &app, org_id.as_ref())?;
        Ok(row.is_some_and(|row| row.granted_at <= time))
    }

    pub(super) fn scopes_at_target(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&OrganizationId>,
    ) -> Result<String, IdentityError> {
        let user_id = Self::parse_user_id_claim(claims).ok();
        let client = match claims.client_id().and_then(parse_issued_client_id) {
            Some(client_id) => self.get_client(realm_id, &client_id)?,
            None => None,
        };
        let resource = claims
            .aud
            .resource(&self.config.token.audience)
            .and_then(|r| Uri::try_from(r.to_string()).ok());
        let mut kept = Vec::new();
        for scope in scope_list(claims.scope.as_deref()) {
            match self.grant_scopes(
                realm_id,
                &ScopeGrant {
                    user_id: user_id.as_ref(),
                    client: client.as_ref(),
                    requested: std::slice::from_ref(&scope),
                    resource: resource.as_ref(),
                    org_id,
                    mode: ScopeMode::Reissue,
                    narrowed: true,
                    issuing: false,
                },
            ) {
                Ok(_) => kept.push(scope),
                Err(IdentityError::InvalidGrant { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        if kept.is_empty() {
            return Err(IdentityError::EmptyScopeIntersection);
        }
        if let (Some(user_id), Some(client)) = (user_id, &client) {
            let key = ConsentKey {
                user_id,
                client_id: client.client_id().clone(),
                org_id: org_id.cloned(),
                resource,
            };
            if self.consent_state(realm_id, client, &key, &kept)? == ConsentState::Missing {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "the user has not consented to these scopes at this target".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
        }
        Ok(kept.join(" "))
    }

    pub(super) fn remove_what_denies_cover(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        other_org: Option<&OrganizationId>,
        resolved: &mut ResolvedPermissions,
    ) -> Result<(), IdentityError> {
        let denies = match other_org {
            Some(org_id) => {
                self.rbac
                    .resolve_permissions(user_id, realm_id, Some(org_id), None)
                    .map_err(resolution_error)?
                    .permissions
            }
            None => Vec::new(),
        };
        add_denies(
            &mut resolved.permissions,
            denies,
            &self.tool_groups(realm_id)?,
        );
        Ok(())
    }

    pub(super) fn permissions_within_token(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        permissions: &[Permission],
    ) -> Result<bool, IdentityError> {
        let org_id = self.active_org_of_token(realm_id, claims);
        let held = self
            .token_grant(realm_id, claims, org_id.as_ref())?
            .map(|(_, _, resolved)| resolved.permissions)
            .unwrap_or_default();
        let delegated = claims.act.is_some();
        Ok(permissions.iter().all(|p| {
            held.contains(p) && (!delegated || claims.permissions.iter().any(|c| c == p.as_str()))
        }))
    }
}
