use std::collections::BTreeSet;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, RealmId, SessionId, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{OAuthClient, RefreshBindContext};
use crate::identity::prelude::*;
use crate::identity::tokens::{IssueTokenRequest, TokenConfig, TokenPair};
use crate::identity::types::OrganizationStatus;

use super::{
    audit_metadata, scope_grant, validate_claim_payload, EmbeddedIdentityEngine,
    TokenIssuanceContext, CLOCK_SKEW_SECS,
};

impl EmbeddedIdentityEngine {
    pub(super) fn issue_tokens_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError> {
        self.issue_tokens_with_context(
            realm_id,
            user_id,
            session_id,
            &TokenIssuanceContext::default(),
        )
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn issue_tokens_with_context_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let session = self
            .get_session(realm_id, session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        if session.user_id() != user_id {
            return Err(IdentityError::InvalidToken);
        }

        let now = self.clock.now();
        let resolved_client = if let Some(ref cid) = ctx.client_id {
            Some(
                self.get_client(realm_id, cid)?
                    .ok_or(IdentityError::InvalidClient)?,
            )
        } else {
            None
        };
        let rbac_org = self.active_org_context(
            realm_id,
            ctx.oid
                .as_deref()
                .and_then(|oid| oid.parse::<crate::core::OrganizationId>().ok()),
        );
        let grant_scopes: Vec<String> = ctx.granted_scopes.iter().cloned().collect();
        let resolved = self.grant_scopes(
            realm_id,
            &scope_grant::ScopeGrant {
                user_id: Some(user_id),
                client: resolved_client.as_ref(),
                requested: &grant_scopes,
                resource: ctx.resource.as_ref(),
                org_id: rbac_org.as_ref(),
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: true,
            },
        )?;
        let granted_set: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        let sentinel_client =
            OAuthClient::new(ClientId::generate(), "session".to_string(), Vec::new(), now);
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);

        let oid_ref = ctx.oid.as_deref();

        let org_slug_owned: Option<String> = if let Some(oid_str) = oid_ref {
            match oid_str.parse::<crate::core::OrganizationId>() {
                Ok(org_id) => match self.get_organization(realm_id, &org_id) {
                    Ok(Some(org)) if org.status() != OrganizationStatus::Active => {
                        return Err(IdentityError::OrganizationSuspended);
                    }
                    Ok(Some(org)) => Some(org.slug().to_string()),
                    Ok(None) => {
                        tracing::warn!(
                            oid = oid_str,
                            "org not found during token issuance; org_groups omitted"
                        );
                        None
                    }
                    Err(e) => {
                        tracing::warn!(
                            oid = oid_str,
                            error = %e,
                            "org lookup failed during token issuance; org_groups omitted"
                        );
                        None
                    }
                },
                Err(_) => {
                    tracing::warn!(
                        oid = oid_str,
                        "oid is not a valid OrganizationId; org_groups omitted"
                    );
                    None
                }
            }
        } else {
            None
        };
        let org_slug_ref = org_slug_owned.as_deref();

        use crate::identity::oidc::AccessTokenAuthorization;
        let authz_mode = effective_client.access_token_authorization();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &crate::rbac::ResolvedPermissions::default()
        };
        let empty_perm_strs: Vec<String> = Vec::new();

        let (roles, groups, permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            effective_client,
            access_resolved,
            &granted_set,
            oid_ref,
            ClaimTarget::AccessToken,
        );
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;

        let scope_str: String = resolved.granted_scopes.join(" ");
        let client_id_str = ctx
            .client_id
            .as_ref()
            .map(crate::identity::tokens::issued_client_id)
            .unwrap_or_default();
        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &user_id.to_string(),
            &client_id_str,
            "password",
            if scope_str.is_empty() {
                None
            } else {
                Some(scope_str.as_str())
            },
            Some(&session_id.as_uuid().to_string()),
            &roles,
            &groups,
            &permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = ctx.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }

        let token_audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::ClientOrigin {
                ip: session.ip_address(),
                ua: session.user_agent_raw(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&token_audit_ctx),
            AuditAction::TokenIssued,
            "token",
            &session_id.as_uuid().to_string(),
        )?;
        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);
        let effective_token_cfg = TokenConfig {
            access_token_ttl_secs: access_ttl_secs,
            refresh_token_ttl_secs: refresh_ttl_secs,
            ..self.config.token.clone()
        };
        let realm_issuer = self.realm_issuer_url(realm_id);
        let effective_perms = if authz_mode == AccessTokenAuthorization::Embedded {
            &permissions
        } else {
            &empty_perm_strs
        };
        let sv_claim = self.get_realm(realm_id).ok().flatten().and_then(|realm| {
            if realm.config().session_version.enabled {
                Some(self.get_session_sv(realm_id, session_id))
            } else {
                None
            }
        });
        let realm_signing_key = self.get_signing_key_or_default(realm_id);
        let family_id = uuid::Uuid::new_v4().to_string();
        let pair = realm_signing_key.issue_token_pair(&IssueTokenRequest {
            sub: &user_id.to_string(),
            sid: &session_id.to_string(),
            tid: &realm_id.to_string(),
            oid: oid_ref,
            now,
            config: &effective_token_cfg,
            issuer_override: Some(realm_issuer),
            roles: if authz_mode == AccessTokenAuthorization::Embedded {
                &roles
            } else {
                &[]
            },
            groups: if authz_mode == AccessTokenAuthorization::Embedded {
                &groups
            } else {
                &[]
            },
            org_slug: org_slug_ref,
            permissions: effective_perms,
            custom,
            resource: ctx.resource.as_ref(),
            dpop_jkt: ctx.dpop_jkt.clone(),
            sv: sv_claim,
            scope: if scope_str.is_empty() {
                None
            } else {
                Some(scope_str)
            },
            fid: Some(family_id.clone()),
        })?;

        let family = crate::identity::oidc::StoredGrantFamily {
            family_id: family_id.clone(),
            current_refresh_hash: Self::sha256_hex(pair.refresh_token().as_bytes()),
            session_id: session_id.clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + effective_token_cfg.refresh_token_ttl_secs * 1_000_000,
            ),
            client_id: ctx.client_id.clone(),
            resources: ctx.resource.iter().cloned().collect(),
            amr_values: Vec::new(),
            bound_jkt: ctx.dpop_jkt.clone(),
            scope_narrowed: resolved.scope_narrowed,
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(
                realm_id,
                &keys::encode_grant_family(&family_id),
                &family_bytes,
            )
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(session_id, &family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;

        Ok(pair)
    }

    pub(super) fn refresh_tokens_for_resource_inner(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError> {
        self.require_serving_reads()?;

        let claims = self.verify_token_signature_for_realm(realm_id, refresh_token)?;

        if claims.token_type != "refresh" {
            return Err(IdentityError::InvalidToken);
        }

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Err(IdentityError::InvalidToken);
        }

        if !claims.aud.contains(&self.config.token.audience) {
            return Err(IdentityError::InvalidToken);
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
        }
        if claims.iat > now_secs + CLOCK_SKEW_SECS {
            return Err(IdentityError::InvalidToken);
        }
        if claims.iat > claims.exp {
            return Err(IdentityError::InvalidToken);
        }

        let session_id = claims
            .sid
            .parse::<SessionId>()
            .map_err(|_| IdentityError::InvalidToken)?;
        let user_id = Self::parse_user_id_claim(&claims)?;

        let session = self
            .load_session_raw(realm_id, &session_id)?
            .ok_or(IdentityError::InvalidToken)?;
        if session.user_id() != &user_id {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(ref fid) = claims.fid {
            self.rotate_grant_family(
                realm_id,
                fid,
                refresh_token,
                &session_id,
                &user_id,
                now_secs,
                &claims,
                dpop_jkt,
                bind_ctx,
                resource,
            )
        } else {
            tracing::info!(
                realm_id = %realm_id,
                "refresh token presented without a grant family; refused"
            );
            Err(IdentityError::TokenRevoked)
        }
    }
}

impl TokenEngine for EmbeddedIdentityEngine {}
