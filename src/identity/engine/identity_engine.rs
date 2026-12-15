use std::sync::Arc;

use crate::core::{RealmId, SessionId, UserId, WebhookId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::RefreshBindContext;
use crate::identity::prelude::*;
use crate::identity::tokens::{TokenClaims, TokenPair};
use crate::identity::types::{RealmStatus, Session, SessionContext};

use super::{EmbeddedIdentityEngine, TokenIssuanceContext, CLOCK_SKEW_SECS, SESSION_PAGE_WALK_MAX};

impl IdentityEngine for EmbeddedIdentityEngine {
    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError> {
        self.create_session_gated(realm_id, user_id, context, false)
    }

    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        Ok(self
            .get_session_arc(realm_id, session_id)?
            .map(|arc| (*arc).clone()))
    }

    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        self.revoke_session_inner(realm_id, session_id)
    }

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError> {
        self.refresh_session_inner(realm_id, session_id)
    }

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        self.list_sessions_by_user_inner(realm_id, user_id, page)
    }

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        self.list_sessions_by_realm_inner(realm_id, page)
    }

    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError> {
        self.session_page_walk(realm_id, dir, status, cursor, limit, SESSION_PAGE_WALK_MAX)
    }

    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError> {
        self.revoke_all_user_sessions_inner(realm_id, user_id, keep)
    }

    fn issue_tokens(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError> {
        self.issue_tokens_inner(realm_id, user_id, session_id)
    }

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &crate::identity::OperatorTokenIssuer,
    ) -> Result<crate::identity::OperatorToken, IdentityError> {
        self.issue_operator_token_impl(user_id, ttl, issuer)
    }

    fn issue_tokens_with_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError> {
        self.issue_tokens_with_context_inner(realm_id, user_id, session_id, ctx)
    }

    fn validate_token(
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
            match cached {
                Some(arc) => arc,
                None => {
                    let gen_at_verify = self.token_claims_cache_generation();
                    let (c, via_retiring_key) =
                        self.verify_token_signature_for_realm_detailed(realm_id, token)?;
                    let arc = Arc::new(c);
                    if let (Some(k), false) = (maybe_key, via_retiring_key) {
                        self.token_claims_cache_insert(k, Arc::clone(&arc), gen_at_verify);
                    }
                    arc
                }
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

        if !claims.aud.contains(&self.config.token.audience) {
            return Err(IdentityError::InvalidToken);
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
        self.refresh_tokens_for_resource_inner(
            realm_id,
            refresh_token,
            dpop_jkt,
            bind_ctx,
            resource,
        )
    }

    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &crate::identity::CreateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.create_webhook_inner(realm_id, req)
    }

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<crate::identity::Webhook>, IdentityError> {
        self.get_webhook_inner(realm_id, webhook_id)
    }

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<crate::identity::Webhook>, IdentityError> {
        self.list_webhooks_inner(realm_id, page)
    }

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &crate::identity::UpdateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.update_webhook_inner(realm_id, webhook_id, req)
    }

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError> {
        self.delete_webhook_inner(realm_id, webhook_id)
    }

    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<crate::identity::session_version::SvDeltaResponse>, IdentityError> {
        self.sv_list_deltas_inner(realm_id, since, limit)
    }

    fn sv_snapshot(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::session_version::SvSnapshotResponse, IdentityError> {
        self.sv_store.snapshot(realm_id)
    }

    fn sv_bump_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError> {
        self.sv_bump_session_inner(realm_id, session_id)
    }

    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError> {
        self.sv_bump_all_inner(realm_id)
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
            .map(|k| k.as_bytes());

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
        self.block_dpop_jkt_inner(realm_id, jkt)
    }

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.unblock_dpop_jkt_inner(realm_id, jkt)
    }
}
