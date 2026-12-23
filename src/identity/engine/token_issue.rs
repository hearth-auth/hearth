use std::collections::BTreeSet;
use std::sync::Arc;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, CustomClaims, RealmId, SessionId, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{OAuthClient, RefreshBindContext};
use crate::identity::prelude::*;
use crate::identity::tokens::{IssueTokenRequest, TokenClaims, TokenConfig, TokenPair};
use crate::identity::types::{OrganizationStatus, RealmStatus, Session};

use super::{
    audit_metadata, scope_grant, validate_claim_payload, EmbeddedIdentityEngine,
    TokenIssuanceContext, CLOCK_SKEW_SECS,
};

impl TokenEngine for EmbeddedIdentityEngine {
    fn issue_tokens(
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

    fn issue_tokens_with_context(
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
        let (resolved_client, resolved) = self.issuance_scopes(realm_id, user_id, ctx)?;
        let granted_set: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        let sentinel_client =
            OAuthClient::new(ClientId::generate(), "session".to_string(), Vec::new(), now);
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);

        let oid_ref = ctx.oid.as_deref();

        let org_slug_owned = self.issuance_org_slug(realm_id, oid_ref)?;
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
        let custom = self.issuance_custom_claims(
            realm_id,
            user_id,
            session_id,
            ctx,
            &scope_str,
            (&roles, &groups, &permissions),
            custom,
        )?;

        self.audit_token_issued(realm_id, user_id, session_id, &session)?;
        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);
        let effective_token_cfg = TokenConfig {
            access_token_ttl_secs: access_ttl_secs,
            refresh_token_ttl_secs: refresh_ttl_secs,
            ..self.config.token.clone()
        };
        let realm_issuer = self.realm_issuer_url(realm_id);
        let embedded = authz_mode == AccessTokenAuthorization::Embedded;
        let effective_perms = if embedded {
            &permissions
        } else {
            &empty_perm_strs
        };
        let sv_claim = self.session_version_claim(realm_id, session_id);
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
            roles: if embedded { &roles } else { &[] },
            groups: if embedded { &groups } else { &[] },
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

        self.store_issued_grant_family(
            realm_id,
            session_id,
            ctx,
            &family_id,
            pair.refresh_token(),
            now,
            effective_token_cfg.refresh_token_ttl_secs,
            resolved.scope_narrowed,
        )?;

        Ok(pair)
    }

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &crate::identity::OperatorTokenIssuer,
    ) -> Result<crate::identity::OperatorToken, IdentityError> {
        self.issue_operator_token_impl(user_id, ttl, issuer)
    }

    fn validate_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Arc<TokenClaims>, IdentityError> {
        let claims = self.validated_access_claims(realm_id, token)?;
        if !claims.aud.contains(&self.config.token.audience) {
            return Err(IdentityError::InvalidToken);
        }
        Ok(claims)
    }

    fn validate_resource_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Arc<TokenClaims>, IdentityError> {
        let claims = self.validated_access_claims(realm_id, token)?;
        if !self.is_for_hearth_or_a_resource(realm_id, &claims.aud)? {
            return Err(IdentityError::InvalidToken);
        }
        Ok(claims)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, refresh_token),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_grant_type = "refresh_token",
        )
    )]
    fn refresh_tokens(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<TokenPair, IdentityError> {
        self.refresh_tokens_for_resource(realm_id, refresh_token, dpop_jkt, bind_ctx, None)
    }

    fn refresh_tokens_for_resource(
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

    fn check_and_record_dpop_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
    ) -> Result<(), IdentityError> {
        use crate::identity::dpop::DPOP_MAX_AGE_SECS;

        self.get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        let jti_key = keys::encode_dpop_jti(jti);
        let lock = self.jwt_bearer_jti_lock(realm_id);
        let _guard = lock.lock().expect("jti lock poisoned");

        let expires_at = now_secs.saturating_add(DPOP_MAX_AGE_SECS);
        if self
            .storage
            .put_if_absent(realm_id, &jti_key, &expires_at.to_le_bytes())
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::DPopProofReplay)
        }
    }

    fn get_realm_dpop_nonce_secret(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError> {
        {
            let cache = self
                .dpop_nonce_cache
                .lock()
                .expect("dpop_nonce_cache poisoned");
            if let Some(secret) = cache.get(realm_id) {
                return Ok(*secret);
            }
        }

        self.get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        let secret_key = keys::dpop_nonce_secret_key();
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);

        let secret: [u8; 32] = if let Some(raw) = self
            .storage
            .get(realm_id, &secret_key)
            .map_err(Self::storage_err)?
        {
            let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| IdentityError::Internal {
                    reason: format!(
                        "dpop nonce secret has wrong length {} (expected 32)",
                        plaintext.len()
                    ),
                })?
        } else {
            use ring::rand::SecureRandom as _;
            let rng = ring::rand::SystemRandom::new();
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes).map_err(|_| IdentityError::Internal {
                reason: "dpop nonce secret: ring CSPRNG error".to_string(),
            })?;
            let stored = crate::identity::key_encryption::wrap_key(&bytes, kek)?;
            self.storage
                .put(realm_id, &secret_key, &stored)
                .map_err(Self::storage_err)?;
            bytes
        };

        let mut cache = self
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned");
        cache.insert(realm_id.clone(), secret);
        Ok(secret)
    }

    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.add_blocked_dpop_jkt(realm_id, jkt)
    }

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.remove_blocked_dpop_jkt(realm_id, jkt)
    }
}

impl EmbeddedIdentityEngine {
    fn issuance_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ctx: &TokenIssuanceContext,
    ) -> Result<(Option<OAuthClient>, crate::rbac::ResolvedPermissions), IdentityError> {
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
        Ok((resolved_client, resolved))
    }

    fn issuance_org_slug(
        &self,
        realm_id: &RealmId,
        oid_ref: Option<&str>,
    ) -> Result<Option<String>, IdentityError> {
        Ok(if let Some(oid_str) = oid_ref {
            if let Ok(org_id) = oid_str.parse::<crate::core::OrganizationId>() {
                match self.get_organization(realm_id, &org_id) {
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
                }
            } else {
                tracing::warn!(
                    oid = oid_str,
                    "oid is not a valid OrganizationId; org_groups omitted"
                );
                None
            }
        } else {
            None
        })
    }

    fn issuance_custom_claims(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
        scope_str: &str,
        (roles, groups, permissions): (&[String], &[String], &[String]),
        custom: CustomClaims,
    ) -> Result<CustomClaims, IdentityError> {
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
                Some(scope_str)
            },
            Some(&session_id.as_uuid().to_string()),
            roles,
            groups,
            permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = ctx.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }
        Ok(custom)
    }

    fn audit_token_issued(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        session: &Session,
    ) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn store_issued_grant_family(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
        family_id: &str,
        refresh_token: &str,
        now: crate::core::Timestamp,
        refresh_ttl_secs: i64,
        scope_narrowed: bool,
    ) -> Result<(), IdentityError> {
        let family = crate::identity::oidc::StoredGrantFamily {
            family_id: family_id.to_string(),
            current_refresh_hash: Self::sha256_hex(refresh_token.as_bytes()),
            session_id: session_id.clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + refresh_ttl_secs * 1_000_000,
            ),
            client_id: ctx.client_id.clone(),
            resources: ctx.resource.iter().cloned().collect(),
            amr_values: Vec::new(),
            bound_jkt: ctx.dpop_jkt.clone(),
            scope_narrowed,
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(
                realm_id,
                &keys::encode_grant_family(family_id),
                &family_bytes,
            )
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(session_id, family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;
        Ok(())
    }
}

impl EmbeddedIdentityEngine {
    fn validated_access_claims(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Arc<TokenClaims>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.token_validate",
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        self.require_serving_reads()?;

        self.sync_epochs_debounced(realm_id);

        let claims: Arc<TokenClaims> = {
            let maybe_key = Self::token_cache_hash(token);
            let cached = maybe_key.and_then(|k| self.token_claims_cache.get(&k));
            if let Some(arc) = cached {
                arc
            } else {
                let gen_at_verify = self.token_claims_cache_generation();
                let (c, via_retiring_key) =
                    self.verify_token_signature_for_realm_detailed(realm_id, token)?;
                let arc = Arc::new(c);
                if let (Some(k), false) = (maybe_key, via_retiring_key) {
                    self.token_claims_cache_insert(k, &Arc::clone(&arc), gen_at_verify);
                }
                arc
            }
        };

        if claims.token_type != "access" {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(act) = &claims.act {
            let ceiling = usize::from(self.config.max_act_chain_depth);
            if act.depth_up_to(ceiling) > ceiling {
                return Err(IdentityError::InvalidToken);
            }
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
        if let Some(nbf) = claims.nbf {
            if now_secs < nbf - CLOCK_SKEW_SECS {
                return Err(IdentityError::InvalidToken);
            }
        }

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Err(IdentityError::InvalidToken);
        }

        {
            let status_cache = self.realm_status_cache.load();
            if let Some(&status) = status_cache.get(realm_id) {
                if status != RealmStatus::Active {
                    return Err(IdentityError::RealmSuspended);
                }
            }
        }

        let oidc_base = self.config.oidc.issuer.as_str();
        let issuer_ok = claims.iss == self.config.token.issuer
            || claims
                .iss
                .strip_prefix(oidc_base)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with("/realms/"));
        if !issuer_ok {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(ref cnf) = claims.cnf {
            if self.blocked_dpop_jkt_cache.contains_key(cnf.jkt.as_str()) {
                return Err(IdentityError::DPopJktBlocked);
            }
        }

        if self.is_audience_cut_off(realm_id, &claims) {
            return Err(IdentityError::InvalidToken);
        }

        let session_id = Self::parse_session_id_claim(&claims)?;
        let Some(sid) = session_id else {
            self.verify_client_credentials_token(realm_id, &claims)?;
            return Ok(claims);
        };

        if self.is_token_jti_revoked(realm_id, &claims) {
            return Err(IdentityError::InvalidToken);
        }

        let session = self
            .get_session_arc(realm_id, &sid)?
            .ok_or(IdentityError::InvalidToken)?;

        let user_id = Self::parse_user_id_claim(&claims)?;
        if session.user_id() != &user_id {
            return Err(IdentityError::InvalidToken);
        }

        Ok(claims)
    }
}
