use std::collections::BTreeSet;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::audit::{Actor, AuditMetadata, CreateAuditEvent};
use crate::core::{ClientId, CustomClaims, RealmId, SessionId, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::OAuthClient;
use crate::identity::operator_token::{
    OperatorToken, OperatorTokenIssuer, OPERATOR_TOKEN_MAX_TTL, OPERATOR_TOKEN_MIN_TTL,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{IssueTokenRequest, TokenConfig};
use crate::identity::types::{Session, SessionContext, SessionLimits, SessionOrigin, UserStatus};

use super::{validate_claim_payload, EmbeddedIdentityEngine};

type ProfileClaims = (Vec<String>, Vec<String>, Vec<String>, CustomClaims);

impl EmbeddedIdentityEngine {
    pub(super) fn issue_operator_token_impl(
        &self,
        user_id: &UserId,
        ttl: Duration,
        issuer: &OperatorTokenIssuer,
    ) -> Result<OperatorToken, IdentityError> {
        if !(OPERATOR_TOKEN_MIN_TTL..=OPERATOR_TOKEN_MAX_TTL).contains(&ttl) {
            return Err(IdentityError::InvalidInput {
                reason: format!(
                    "the token lifetime must be between {} and {} seconds",
                    OPERATOR_TOKEN_MIN_TTL.as_secs(),
                    OPERATOR_TOKEN_MAX_TTL.as_secs()
                ),
            });
        }
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);

        let realm_id = keys::system_realm_id();
        self.require_active_realm(&realm_id)?;
        let now = self.clock.now();
        let (roles, groups, permissions, custom) =
            self.operator_token_claims(&realm_id, user_id, now)?;

        let session_id = SessionId::new(crate::core::random_secret_uuid());
        let expires_at = now.add_micros(ttl_secs * 1_000_000);
        let session = Session::new(
            session_id.clone(),
            user_id.clone(),
            now,
            expires_at,
            &SessionContext {
                user_agent_raw: Some(issuer.issued_via().to_string()),
                ..SessionContext::default()
            },
            SessionLimits::default(),
            SessionOrigin::OperatorToken,
        );

        let token_config = TokenConfig {
            access_token_ttl_secs: ttl_secs,
            refresh_token_ttl_secs: ttl_secs,
            ..self.config.token.clone()
        };
        let sv_claim = self.get_realm(&realm_id).ok().flatten().and_then(|realm| {
            realm
                .config()
                .session_version
                .enabled
                .then(|| self.get_session_sv(&realm_id, &session_id))
        });
        let pair = self
            .get_signing_key_or_default(&realm_id)
            .issue_token_pair(&IssueTokenRequest {
                sub: &user_id.to_string(),
                sid: &session_id.to_string(),
                tid: &realm_id.to_string(),
                oid: None,
                now,
                config: &token_config,
                issuer_override: Some(self.realm_issuer_url(&realm_id)),
                roles: &roles,
                groups: &groups,
                org_slug: None,
                permissions: &permissions,
                custom,
                resource: None,
                dpop_jkt: None,
                sv: sv_claim,
                scope: None,
                fid: None,
            })?;
        let access_token = Zeroizing::new(pair.access_token().to_string());
        drop(pair);
        let jti = crate::identity::tokens::decode_claims_unverified(&access_token)?.jti;

        let user_session_key = keys::encode_user_session(user_id, &session_id);
        let mut index = vec![(user_session_key, Vec::new())];
        index.extend(Self::session_created_index_puts(&session));
        self.persist_session_with(&realm_id, &session, index)?;

        self.audit_operator_token(&realm_id, user_id, issuer, ttl, jti.as_deref(), &session)?;

        tracing::info!(
            operator_user_id = %user_id.as_uuid(),
            session_id = %session_id.as_uuid(),
            issued_via = issuer.issued_via(),
            ttl_secs,
            "issued a system-realm operator token"
        );
        Ok(OperatorToken::new(
            access_token,
            jti,
            user_id.clone(),
            session_id,
            expires_at,
        ))
    }

    fn operator_token_claims(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        now: crate::core::Timestamp,
    ) -> Result<ProfileClaims, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        match user.status() {
            UserStatus::Active => {}
            UserStatus::PendingVerification => return Err(IdentityError::UserNotVerified),
            UserStatus::Disabled => return Err(IdentityError::Unauthorized),
        }

        let resolved = self
            .rbac
            .resolve_permissions(user_id, realm_id, None, None)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac resolve failed: {e}"),
            })?;
        let sentinel_client =
            OAuthClient::new(ClientId::generate(), "session".to_string(), Vec::new(), now);
        let (roles, groups, permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            &sentinel_client,
            &resolved,
            &BTreeSet::new(),
            None,
            ClaimTarget::AccessToken,
        );
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;
        if !permissions.iter().any(|p| p == "hearth.admin") {
            return Err(IdentityError::Unauthorized);
        }
        Ok((roles, groups, permissions, custom))
    }

    fn audit_operator_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        issuer: &OperatorTokenIssuer,
        ttl: Duration,
        jti: Option<&str>,
        session: &Session,
    ) -> Result<(), IdentityError> {
        let session_id = session.id();
        let (actor, console_session_id) = match issuer {
            OperatorTokenIssuer::HostCli => (Actor::System.label(), None),
            OperatorTokenIssuer::Console { console_session_id } => (
                Actor::User(user_id.clone()).label(),
                Some(console_session_id.as_uuid().to_string()),
            ),
        };
        let metadata = AuditMetadata::of(&super::audit_metadata::OperatorTokenIssued {
            console_session_id,
            issued_via: issuer.issued_via(),
            operator_user_id: user_id.as_uuid().to_string(),
            ttl_secs: ttl.as_secs(),
            jti: jti.map(str::to_string),
        });
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor,
            action: crate::audit::AuditAction::TokenIssued,
            resource_type: "token".to_string(),
            resource_id: session_id.as_uuid().to_string(),
            metadata: Some(metadata),
        };
        if let Err(e) = self.audit.append(&event) {
            let mut undo_keys = vec![
                keys::encode_session_id(session_id),
                keys::encode_live_session(session_id),
                keys::encode_user_session(user_id, session_id),
            ];
            undo_keys.extend(keys::session_created_keys(session_id, session.created_at()));
            let undo = self.storage.write_batch(realm_id, &[], &undo_keys);
            self.session_cache_invalidate(realm_id, session_id);
            if let Err(undo_err) = undo {
                tracing::error!(
                    error = %undo_err,
                    session_id = %session_id.as_uuid(),
                    "could not remove the session of an operator token whose issuance \
                     was not audited; revoke it"
                );
            }
            return Err(IdentityError::AuditFailure {
                action: event.action.as_str().to_string(),
                reason: e.to_string(),
            });
        }
        Ok(())
    }
}
