use std::collections::BTreeSet;

use serde::Serialize;

use crate::core::{CustomClaims, RealmId};
use crate::identity::claims_config::{
    resolve_claims_for_target, ClaimEvaluationContext, ClaimTarget,
};
use crate::identity::error::IdentityError;
use crate::identity::oidc::OAuthClient;
use crate::identity::prelude::*;
use crate::identity::types::User;
use crate::identity::validation;
use crate::rbac::registry::{classify_scope_string, ScopeKind};

use super::EmbeddedIdentityEngine;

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

impl EmbeddedIdentityEngine {
    pub(super) fn claim_profile_overrides(
        &self,
        realm_id: &RealmId,
    ) -> Vec<crate::identity::claims_config::ClaimMapping> {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|realm| realm.config().claim_profile.clone())
            .map(|profile| {
                profile
                    .mappings
                    .into_iter()
                    .filter(|m| !crate::rbac::registry::TIER1_CLAIMS.contains(&m.claim.as_str()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn apply_claim_profile(
        &self,
        realm_id: &RealmId,
        user: &User,
        client: &OAuthClient,
        resolved: &crate::rbac::ResolvedPermissions,
        granted_scopes: &BTreeSet<String>,
        oid: Option<&str>,
        target: ClaimTarget,
    ) -> (Vec<String>, Vec<String>, Vec<String>, CustomClaims) {
        let permissions: Vec<String> = resolved
            .permissions
            .iter()
            .map(|permission| permission.as_str().to_string())
            .collect();
        let overrides = self.claim_profile_overrides(realm_id);
        let ctx = ClaimEvaluationContext {
            user,
            client,
            roles: &resolved.roles,
            groups: &resolved.groups,
            permissions: &permissions,
            granted_scopes,
            oid,
        };
        let mut claims = resolve_claims_for_target(target, &overrides, &ctx);
        let roles = claims.texts("roles");
        let groups = claims.texts("groups");
        let permissions = claims.texts("permissions");
        claims.remove("roles");
        claims.remove("groups");
        claims.retain(|name| !crate::rbac::registry::TIER1_CLAIMS.contains(&name));
        (roles, groups, permissions, claims)
    }

    pub(in crate::identity) fn fire_pre_token_webhook(
        &self,
        realm_id: &RealmId,
        user_id: &str,
        client_id: &str,
        grant_type: &'static str,
        scope: Option<&str>,
        session_id: Option<&str>,
        existing_roles: &[String],
        existing_groups: &[String],
        existing_permissions: &[String],
        existing_custom: &CustomClaims,
    ) -> Result<CustomClaims, IdentityError> {
        use crate::identity::pre_token_webhook::{ExistingClaims, PreTokenWebhookRequest};
        use crate::identity::types::PreTokenWebhookErrorPolicy;

        let Some(cfg) = self
            .get_realm(realm_id)?
            .as_ref()
            .and_then(|r| r.config().pre_token_webhook.as_ref())
            .cloned()
        else {
            return Ok(CustomClaims::new());
        };

        let request = PreTokenWebhookRequest {
            event: "pre_token",
            realm_id: realm_id.to_string(),
            user_id: user_id.to_string(),
            client_id: client_id.to_string(),
            grant_type,
            scope: scope.map(str::to_string),
            session_id: session_id.map(str::to_string),
            existing_claims: ExistingClaims {
                roles: existing_roles.to_vec(),
                groups: existing_groups.to_vec(),
                permissions: existing_permissions.to_vec(),
                custom: existing_custom.clone(),
            },
        };

        match self.pre_token_client.call(
            &cfg.url,
            cfg.timeout_ms,
            cfg.hmac_secret.as_deref(),
            &request,
        ) {
            Ok(extra) => Ok(extra),
            Err(e) => match cfg.on_error {
                PreTokenWebhookErrorPolicy::FailOpen => {
                    tracing::warn!(
                        realm_id = %realm_id,
                        url = %cfg.url,
                        error = %e,
                        "pre-token webhook failed (fail_open): issuing token without extra claims"
                    );
                    Ok(CustomClaims::new())
                }
                PreTokenWebhookErrorPolicy::FailClosed => {
                    Err(IdentityError::PreTokenWebhookFailed {
                        reason: e.to_string(),
                    })
                }
            },
        }
    }

    pub(super) fn validate_client_scope_request(
        client: &OAuthClient,
        raw_scope: &str,
    ) -> Result<(), IdentityError> {
        validation::validate_scope_tokens(raw_scope)?;
        let requested: Vec<&str> = raw_scope
            .split_whitespace()
            .filter(|scope| !scope.is_empty())
            .collect();
        if client.is_agent() {
            if let Some(scope) = requested.iter().find(|scope| {
                !client
                    .declared_scopes()
                    .iter()
                    .any(|listed| listed == *scope)
            }) {
                return Err(IdentityError::InvalidScope {
                    reason: format!("scope '{scope}' is not listed for this agent"),
                });
            }
        } else if client.trust_level() == crate::identity::ClientTrustLevel::ThirdParty
            && requested.is_empty()
        {
            return Err(IdentityError::InvalidScope {
                reason: "third-party clients must request at least one scope".to_string(),
            });
        }
        for scope in requested {
            if classify_scope_string(scope) == Some(ScopeKind::OidcStandard) {
                continue;
            }

            if !client.declared_scopes().is_empty()
                && !client
                    .declared_scopes()
                    .iter()
                    .any(|declared| declared == scope)
            {
                return Err(IdentityError::InvalidScope {
                    reason: format!("client did not declare scope '{scope}'"),
                });
            }

            if client.trust_level() == crate::identity::ClientTrustLevel::ThirdParty
                && classify_scope_string(scope) == Some(ScopeKind::Permission)
            {
                return Err(IdentityError::InvalidScope {
                    reason: format!(
                        "third-party clients cannot request raw permission scope '{scope}'"
                    ),
                });
            }
        }
        Ok(())
    }

    pub(super) fn effective_token_ttl_secs(&self, realm_id: &RealmId) -> (i64, i64) {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            let cfg = realm.config();
            let access = cfg
                .access_token_ttl_micros
                .map_or(self.config.token.access_token_ttl_secs, |m| m / 1_000_000);
            let refresh = cfg
                .refresh_token_ttl_micros
                .map_or(self.config.token.refresh_token_ttl_secs, |m| m / 1_000_000);
            return (access, refresh);
        }
        (
            self.config.token.access_token_ttl_secs,
            self.config.token.refresh_token_ttl_secs,
        )
    }
}
