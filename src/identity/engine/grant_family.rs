use std::collections::BTreeSet;

use crate::core::{ClientId, RealmId, SessionId, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{OAuthClient, RefreshBindContext, StoredGrantFamily};
use crate::identity::prelude::*;
use crate::identity::tokens::{Audience, TokenClaims, TokenPair};
use crate::identity::types::ConsentKey;

use super::{refresh_commit, scope_grant, validate_claim_payload, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn rotate_grant_family(
        &self,
        realm_id: &RealmId,
        fid: &str,
        refresh_token: &str,
        session_id: &SessionId,
        user_id: &UserId,
        now_secs: i64,
        claims: &TokenClaims,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError> {
        let rotation_lock = self.grant_family_lock(realm_id, fid);
        // INVARIANT: guard held only across the sync rotation window; no .await in scope.
        let rotation_guard = rotation_lock.lock().expect("grant family lock poisoned");

        let family_key = keys::encode_grant_family(fid);
        let family_bytes = self
            .storage
            .get(realm_id, &family_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::TokenRevoked)?;
        let family: StoredGrantFamily =
            serde_json::from_slice(&family_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if self.grant_family_is_revoked(realm_id, &family)? {
            return Err(IdentityError::TokenRevoked);
        }

        if let Some(ref client_id) = family.client_id {
            let Some(client) = self.get_client(realm_id, client_id)? else {
                return Err(IdentityError::TokenRevoked);
            };
            Self::refuse_inactive_client(&client)?;
            if !client.allows_refresh_token() {
                return Err(IdentityError::UnsupportedGrantType);
            }
            Self::require_dpop_for_bound_client(Some(&client), dpop_jkt)?;

            let authenticated = bind_ctx.and_then(|c| c.authenticated_client_id.as_ref());
            if authenticated.is_some_and(|presented| presented != client_id) {
                return Err(IdentityError::InvalidGrant {
                    reason: "the refresh token was issued to another client".to_string(),
                });
            }
            if !client.is_public() && authenticated.is_none() {
                return Err(IdentityError::InvalidClient);
            }
        }

        if !Self::refresh_token_matches_hash(refresh_token, &family.current_refresh_hash) {
            return Err(self.revoke_replayed_family(
                realm_id,
                &family_key,
                family,
                rotation_guard,
                session_id,
            ));
        }

        if let Some(ref required_jkt) = family.bound_jkt {
            if dpop_jkt != Some(required_jkt.as_str()) {
                return Err(IdentityError::DPopBindingMismatch);
            }
        }

        if let Some(jti) = bind_ctx.and_then(|c| c.dpop_jti.as_deref()) {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        {
            let row_lock = self.session_row_lock(realm_id, session_id);
            // INVARIANT: guard held only across the sync load + check; no .await in scope.
            let _row = row_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.refreshable_session_locked(realm_id, session_id)?;
        }

        use crate::identity::oidc::AccessTokenAuthorization;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.require_grant_resource(realm_id, resource, family.resources.first())?;

        let resolved_client = if let Some(ref cid) = family.client_id {
            self.get_client(realm_id, cid)?
        } else {
            None
        };
        let org_id = claims
            .oid
            .as_deref()
            .map(str::parse::<crate::core::OrganizationId>)
            .transpose()
            .map_err(|_| IdentityError::InvalidGrant {
                reason: "the grant names an invalid organization".to_string(),
            })?;
        if let Some(ref org) = org_id {
            if !self.org_context_holds(realm_id, org, user_id)? {
                return Err(IdentityError::InvalidGrant {
                    reason: "the organization of the grant is no longer available".to_string(),
                });
            }
        }
        let grant_scopes = scope_grant::scope_list(claims.scope.as_deref());
        let consent_key = resolved_client.as_ref().map(|c| ConsentKey {
            user_id: user_id.clone(),
            client_id: c.client_id().clone(),
            org_id: org_id.clone(),
            resource: family.resources.first().cloned(),
        });
        if let (Some(client), Some(key)) = (resolved_client.as_ref(), consent_key.as_ref()) {
            self.require_refresh_scopes_defined(realm_id, client, key, &grant_scopes)?;
        }
        let resolved = self.grant_scopes(
            realm_id,
            &scope_grant::ScopeGrant {
                user_id: Some(user_id),
                client: resolved_client.as_ref(),
                requested: &grant_scopes,
                resource: family.resources.first(),
                org_id: org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: family.scope_narrowed,
                issuing: true,
            },
        )?;
        if let (Some(client), Some(key)) = (resolved_client.as_ref(), consent_key.as_ref()) {
            self.require_refresh_disclosure(realm_id, client, key, &resolved.granted_scopes)?;
        }
        let refreshed_scope = claims
            .scope
            .as_ref()
            .map(|_| resolved.granted_scopes.join(" "));
        let sentinel_client = OAuthClient::new(
            ClientId::generate(),
            "session".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);
        let authz_mode = effective_client.access_token_authorization();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &crate::rbac::ResolvedPermissions::default()
        };

        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();
        let (roles, groups, permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            effective_client,
            access_resolved,
            &granted_scopes,
            claims.oid.as_deref(),
            ClaimTarget::AccessToken,
        );
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;

        let client_id_str = family
            .client_id
            .as_ref()
            .map(crate::identity::tokens::issued_client_id)
            .unwrap_or_default();
        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &user_id.to_string(),
            &client_id_str,
            "refresh_token",
            refreshed_scope.as_deref(),
            Some(&session_id.as_uuid().to_string()),
            &roles,
            &groups,
            &permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = family.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }

        let embedded = authz_mode == AccessTokenAuthorization::Embedded;
        let effective_perms: Vec<String> = if embedded { permissions } else { Vec::new() };
        let effective_roles = if embedded { roles } else { Vec::new() };
        let effective_groups = if embedded { groups } else { Vec::new() };

        let org_slug: Option<String> = claims.oid.as_deref().and_then(|oid_str| {
            let org_id = oid_str.parse::<crate::core::OrganizationId>().ok()?;
            match self.get_organization(realm_id, &org_id) {
                Ok(Some(org)) => Some(org.slug().to_string()),
                _ => {
                    tracing::warn!(
                        oid = oid_str,
                        "org unresolved on refresh; org_groups omitted"
                    );
                    None
                }
            }
        });
        let org_groups: Vec<String> = match org_slug {
            Some(slug) if !effective_groups.is_empty() => effective_groups
                .iter()
                .map(|g| format!("/{slug}/{g}"))
                .collect(),
            _ => Vec::new(),
        };

        let signing_key = self.get_signing_key_or_default(realm_id);
        let iat = now_secs;

        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);

        let aud = if family.resources.is_empty() {
            Audience::single(self.config.token.audience.clone())
        } else {
            Audience::with_resource(self.config.token.audience.clone(), &family.resources[0])
        };

        let new_access_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: aud.clone(),
            exp: iat + access_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: refreshed_scope.clone(),
            nonce: None,
            azp: None,
            roles: effective_roles.clone(),
            groups: effective_groups.clone(),
            org_groups,
            permissions: effective_perms.clone(),
            act: None,
            amr: family.amr_values.clone(),
            cnf: dpop_jkt.map(|jkt| crate::identity::tokens::CnfClaim {
                jkt: jkt.to_string(),
            }),
            custom: custom.clone(),
            sv: claims.sv,
        };
        let new_refresh_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + refresh_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "refresh".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: refreshed_scope.clone(),
            nonce: None,
            azp: None,
            roles: effective_roles,
            groups: effective_groups,
            org_groups: Vec::new(),
            permissions: effective_perms,
            act: None,
            amr: Vec::new(),
            cnf: family
                .bound_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            custom,
            sv: None,
        };

        let new_access = signing_key.issue_token(&new_access_claims)?;
        let new_refresh = signing_key.issue_token(&new_refresh_claims)?;

        let mut rotated = family.clone();
        rotated.current_refresh_hash = Self::sha256_hex(new_refresh.as_bytes());
        rotated.expires_at = crate::core::Timestamp::from_micros(
            self.clock.now().as_micros() + refresh_ttl_secs * 1_000_000,
        );
        let updated = serde_json::to_vec(&rotated).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let presented_hash = Self::sha256_hex(refresh_token.as_bytes());
        let commit = self.commit_refresh_rotation(
            realm_id,
            session_id,
            &keys::encode_consumed_refresh(&presented_hash),
            crate::core::Timestamp::from_micros(claims.exp.saturating_mul(1_000_000)),
            (family_key.clone(), updated),
        )?;
        if let refresh_commit::RotationCommit::AlreadyClaimed = commit {
            if self.grant_family_is_revoked(realm_id, &family)? {
                return Err(IdentityError::TokenRevoked);
            }
            return Err(self.revoke_replayed_family(
                realm_id,
                &family_key,
                family,
                rotation_guard,
                session_id,
            ));
        }

        Ok(TokenPair::new(new_access, new_refresh))
    }

    pub(super) fn revoke_replayed_family(
        &self,
        realm_id: &RealmId,
        family_key: &[u8],
        mut family: StoredGrantFamily,
        rotation_guard: std::sync::MutexGuard<'_, ()>,
        session_id: &SessionId,
    ) -> IdentityError {
        if let Err(e) = self.mark_grant_family_revoked(realm_id, &family) {
            return e;
        }
        family.revoked = true;
        let written = serde_json::to_vec(&family)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
            .and_then(|updated| {
                self.storage
                    .put(realm_id, family_key, &updated)
                    .map_err(Self::storage_err)
            });
        if let Err(e) = written {
            return e;
        }
        drop(rotation_guard);
        if let Err(e) = self.revoke_session(realm_id, session_id) {
            tracing::error!(
                error = %e,
                session_id = %session_id.as_uuid(),
                "refresh-token theft detected, but the session cascade \
                 failed; the session may still be live"
            );
        }
        IdentityError::TokenRevoked
    }

    pub(super) fn refresh_token_matches_hash(refresh_token: &str, stored_hash: &str) -> bool {
        crate::core::ct_eq_secret_str(&Self::sha256_hex(refresh_token.as_bytes()), stored_hash)
    }
}
