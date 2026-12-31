use super::validate_claim_payload;
use crate::identity::claims_config::ClaimTarget;
use aws_lc_rs::rand::SecureRandom;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{ClientId, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{OAuthClient, OidcTokenResponse, StoredDeviceCode};
use crate::identity::prelude::*;
use crate::identity::tokens::{issued_client_id, Audience, TokenClaims};
use crate::identity::MfaProof;
use crate::storage::Precondition;

use super::id_token_keys::IdTokenSigner;
use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn approve_device_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        approved_in: Option<&crate::identity::Session>,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        use crate::identity::oidc::DeviceCodeStatus;

        let uc_key = keys::encode_user_code(user_code);
        let dc_hash_bytes = self
            .storage
            .get(realm_id, &uc_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        let dc_hash = String::from_utf8(dc_hash_bytes)
            .map_err(|_| IdentityError::InvalidAuthorizationCode)?;

        let lock = self.code_exchange_lock(&dc_hash);
        // INVARIANT: sync window only — no `.await` between here and return.
        let _decision_guard = lock.hold();

        let dc_key = keys::encode_device_code(&dc_hash);
        let dc_bytes = self
            .storage
            .get(realm_id, &dc_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        let stored: StoredDeviceCode =
            serde_json::from_slice(&dc_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let now = self.clock.now();
        if now >= stored.expires_at {
            return Err(IdentityError::DeviceCodeExpired);
        }

        if stored.status != DeviceCodeStatus::Pending {
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        let client = self
            .get_client(realm_id, &stored.client_id)?
            .ok_or(IdentityError::InvalidClient)?;
        Self::refuse_inactive_client(&client)?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_device_decision(&dc_hash),
            stored.expires_at,
        )? {
            return Err(IdentityError::InvalidAuthorizationCode);
        }
        self.decide_device_code(realm_id, &dc_key, |stored| {
            stored.status = DeviceCodeStatus::Approved {
                user_id: user_id.clone(),
            };
            stored.access_generation = access_generation;
            stored.browser_address = client_ip.map(str::to_string);
            if let Some(session) = approved_in {
                stored.approved_in = Some(session.id().clone());
                stored.mfa_proof = session.mfa_proof();
                stored.amr_values = session.sign_in().amr_values(session.mfa_proof());
                stored.signed_in_at = session.signed_in_at();
                stored.auth_time_source = session.auth_time();
            }
        })?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::AuthorizationCodeExchanged,
            "device",
            &Self::audit_code_reference(&dc_hash),
        )?;

        Ok(())
    }

    fn decide_device_code(
        &self,
        realm_id: &RealmId,
        dc_key: &[u8],
        decide: impl Fn(&mut StoredDeviceCode),
    ) -> Result<(), IdentityError> {
        loop {
            let row = self.row_as_seen(realm_id, dc_key.to_vec())?;
            let bytes = row
                .expected
                .as_deref()
                .ok_or(IdentityError::DeviceCodeExpired)?;
            let mut stored: StoredDeviceCode =
                serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            decide(&mut stored);
            let decided =
                serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if self.write_if(realm_id, &[row], &[(dc_key.to_vec(), decided)], &[])? {
                return Ok(());
            }
        }
    }

    fn device_code_key_for_user_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<(String, Vec<u8>)>, IdentityError> {
        let Some(dc_hash_bytes) = self
            .storage
            .get(realm_id, &keys::encode_user_code(user_code))
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let Ok(dc_hash) = String::from_utf8(dc_hash_bytes) else {
            return Ok(None);
        };
        let dc_key = keys::encode_device_code(&dc_hash);
        Ok(Some((dc_hash, dc_key)))
    }

    fn load_pending_device_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<(Vec<u8>, StoredDeviceCode)>, IdentityError> {
        use crate::identity::oidc::DeviceCodeStatus;

        let Some((_, dc_key)) = self.device_code_key_for_user_code(realm_id, user_code)? else {
            return Ok(None);
        };
        let Some(dc_bytes) = self
            .storage
            .get(realm_id, &dc_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let stored: StoredDeviceCode =
            serde_json::from_slice(&dc_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now() >= stored.expires_at {
            return Err(IdentityError::DeviceCodeExpired);
        }
        if stored.status != DeviceCodeStatus::Pending {
            return Err(IdentityError::InvalidAuthorizationCode);
        }
        Ok(Some((dc_key, stored)))
    }

    fn redeem_approved_device_code(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
        polling_client: &OAuthClient,
        stored: &StoredDeviceCode,
        dc_hash: &str,
        code_row: Precondition,
        user_id: &UserId,
        poll_guard: std::sync::MutexGuard<'_, ()>,
    ) -> Result<OidcTokenResponse, IdentityError> {
        Self::require_dpop_for_bound_client(Some(polling_client), dpop_jkt)?;
        if !polling_client.allows_grant_type(crate::identity::oidc::GRANT_DEVICE_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }
        self.check_grant_mfa_policy(realm_id, user_id, Some(client_id), stored.mfa_proof)?;
        let id_token_signer = self.id_token_signer(
            realm_id,
            Some(polling_client),
            self.get_or_load_realm_signing_key(realm_id)?,
        )?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_device_code(dc_hash),
            stored.expires_at,
        )? {
            return Err(IdentityError::DeviceCodeExpired);
        }
        drop(poll_guard);

        let session = self.create_derived_session(
            realm_id,
            user_id,
            stored.mfa_proof,
            (stored.signed_in_at, stored.auth_time_source),
            stored.access_generation,
            stored.approved_in.as_ref(),
            stored.browser_address.clone(),
        )?;
        let answer = self.device_token_response(
            realm_id,
            polling_client,
            dpop_jkt,
            stored,
            code_row,
            user_id,
            session.id(),
            &id_token_signer,
        );
        if answer.is_err() {
            tracing::info!(realm_id = %realm_id, "device grant refused; its session is ended");
            self.end_refused_session(realm_id, session.id());
        }
        answer
    }

    fn spend_device_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        code_row: Precondition,
    ) -> Result<(), IdentityError> {
        let spent = [code_row.key.clone(), keys::encode_user_code(user_code)];
        if self.write_if(realm_id, &[code_row], &[], &spent)? {
            Ok(())
        } else {
            Err(IdentityError::DeviceCodeExpired)
        }
    }

    fn device_token_response(
        &self,
        realm_id: &RealmId,
        device_client: &OAuthClient,
        dpop_jkt: Option<&str>,
        stored: &StoredDeviceCode,
        code_row: Precondition,
        user_id: &UserId,
        session_id: &SessionId,
        id_token_signer: &IdTokenSigner,
    ) -> Result<OidcTokenResponse, IdentityError> {
        let client_id = device_client.client_id();
        let ctx = super::TokenIssuanceContext {
            client_id: Some(client_id.clone()),
            granted_scopes: super::scope_grant::scope_list(stored.scope.as_deref())
                .into_iter()
                .collect(),
            dpop_jkt: dpop_jkt.map(str::to_string),
            amr: stored.amr_values.clone(),
            resource: stored.resource.clone(),
            ..Default::default()
        };
        let token_pair = self.issue_tokens_with_context(realm_id, user_id, session_id, &ctx)?;
        self.spend_device_code(realm_id, &stored.user_code, code_row)?;
        let access_claims =
            crate::identity::tokens::decode_claims_unverified(token_pair.access_token())?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let (_, resolved) = self.issuance_scopes(realm_id, user_id, &ctx)?;
        let (roles, groups, permissions, mut custom) = self.apply_claim_profile(
            realm_id,
            &user,
            device_client,
            &resolved,
            &resolved.granted_scopes.iter().cloned().collect(),
            None,
            ClaimTarget::IdToken,
        )?;
        validate_claim_payload(ClaimTarget::IdToken, &roles, &groups, &permissions)?;
        super::oauth_token::insert_auth_time(
            &mut custom,
            stored
                .auth_time_source
                .known(stored.signed_in_at)
                .filter(|at| at.as_micros() > 0),
        );

        let access_ttl_secs = access_claims.exp - access_claims.iat;
        let id_token_claims = TokenClaims {
            aud: Audience::single(issued_client_id(client_id)),
            token_type: "id_token".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            azp: Some(issued_client_id(client_id)),
            roles,
            groups,
            permissions,
            org_groups: Vec::new(),
            cnf: None,
            custom,
            ..access_claims
        };
        let id_token =
            id_token_signer
                .sign(&id_token_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue ID token: {e}"),
                })?;

        let refresh_token = if device_client.allows_refresh_token() {
            token_pair.refresh_token().to_string()
        } else {
            String::new()
        };
        Ok(OidcTokenResponse::new(
            token_pair.access_token().to_string(),
            id_token,
            if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.to_string(),
            access_ttl_secs,
            refresh_token,
        ))
    }
}

impl DeviceFlowEngine for EmbeddedIdentityEngine {
    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DeviceAuthorizationRequest,
    ) -> Result<crate::identity::oidc::DeviceAuthorizationResponse, IdentityError> {
        use crate::identity::oidc::{DeviceCodeStatus, StoredDeviceCode};

        self.require_active_realm(realm_id)?;
        let client_key = keys::encode_oauth_client(&request.client_id);
        let client_bytes = self
            .storage
            .get(realm_id, &client_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidClient)?;
        let client: OAuthClient =
            serde_json::from_slice(&client_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Self::refuse_inactive_client(&client)?;

        if !client.allows_grant_type(crate::identity::oidc::GRANT_DEVICE_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }

        Self::validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: None,
                client: Some(&client),
                requested: &requested_scopes,
                resource: resource.as_ref(),
                org_id: None,
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: false,
            },
        )?;

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut device_code_bytes = [0u8; 32];
        rng.fill(&mut device_code_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "random generation failed".to_string(),
            })?;
        let device_code = URL_SAFE_NO_PAD.encode(device_code_bytes);

        let user_code = Self::generate_user_code(&rng)?;

        let now = self.clock.now();
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let device_page = format!(
            "{}/ui/realms/{}/device",
            self.config.oidc.issuer,
            realm.name()
        );
        let expires_in = realm.config().device_code_ttl_secs.unwrap_or(600_i64);
        let interval = 5_i64;
        let device_code_hash = Self::sha256_hex(device_code.as_bytes());

        let stored = StoredDeviceCode {
            device_code_hash: device_code_hash.clone(),
            user_code: user_code.clone(),
            client_id: request.client_id.clone(),
            realm_id: realm_id.clone(),
            scope: request.scope.clone(),
            status: DeviceCodeStatus::Pending,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + expires_in * 1_000_000,
            ),
            interval,
            last_polled_at: None,
            mfa_proof: MfaProof::None,
            access_generation: uuid::Uuid::nil(),
            approved_in: None,
            amr_values: Vec::new(),
            resource,
            signed_in_at: None,
            auth_time_source: crate::identity::AuthTime::default(),
            browser_address: None,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let dc_key = keys::encode_device_code(&device_code_hash);
        self.storage
            .put(realm_id, &dc_key, &stored_bytes)
            .map_err(Self::storage_err)?;

        let uc_key = keys::encode_user_code(&user_code);
        self.storage
            .put(realm_id, &uc_key, device_code_hash.as_bytes())
            .map_err(Self::storage_err)?;

        Ok(crate::identity::oidc::DeviceAuthorizationResponse {
            device_code,
            verification_uri_complete: format!("{device_page}?user_code={user_code}"),
            user_code,
            verification_uri: device_page,
            expires_in,
            interval,
        })
    }

    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<crate::identity::oidc::PendingDeviceAuthorization>, IdentityError> {
        Ok(self
            .load_pending_device_code(realm_id, user_code)?
            .map(
                |(_, stored)| crate::identity::oidc::PendingDeviceAuthorization {
                    client_id: stored.client_id,
                    scope: stored.scope,
                    resource: stored.resource,
                },
            ))
    }

    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        use crate::identity::oidc::DeviceCodeStatus;

        let (dc_hash, dc_key) = self
            .device_code_key_for_user_code(realm_id, user_code)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        let lock = self.code_exchange_lock(&dc_hash);
        // INVARIANT: sync window only — no `.await` between here and return.
        let _decision_guard = lock.hold();
        let (dc_key_loaded, stored) = self
            .load_pending_device_code(realm_id, user_code)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        if dc_key_loaded != dc_key {
            return Err(IdentityError::DeviceCodeExpired);
        }
        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_device_decision(&dc_hash),
            stored.expires_at,
        )? {
            return Err(IdentityError::InvalidAuthorizationCode);
        }
        self.decide_device_code(realm_id, &dc_key, |stored| {
            stored.status = DeviceCodeStatus::Denied;
        })?;
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::ConsentDenied,
            "device",
            &Self::audit_code_reference(&dc_hash),
        )?;
        Ok(())
    }

    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
        resource: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError> {
        use crate::identity::oidc::DeviceCodeStatus;

        let dc_hash = Self::sha256_hex(device_code.as_bytes());
        let dc_key = keys::encode_device_code(&dc_hash);
        let lock = self.code_exchange_lock(&dc_hash);
        let poll_guard = lock.hold();
        let dc_bytes = self
            .storage
            .get(realm_id, &dc_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        let mut stored: StoredDeviceCode =
            serde_json::from_slice(&dc_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.client_id != *client_id {
            return Err(IdentityError::InvalidClient);
        }
        let polling_client = match self.get_client(realm_id, client_id)? {
            Some(c) => {
                Self::refuse_inactive_client(&c)?;
                c
            }
            None => return Err(IdentityError::InvalidClient),
        };

        let now = self.clock.now();

        if now >= stored.expires_at {
            return Err(IdentityError::DeviceCodeExpired);
        }
        self.require_grant_resource(realm_id, resource, stored.resource.as_ref())?;

        if let Some(last_polled) = stored.last_polled_at {
            let elapsed_secs = (now.as_micros() - last_polled.as_micros()) / 1_000_000;
            if elapsed_secs < stored.interval {
                return Err(IdentityError::SlowDown);
            }
        }

        if !matches!(stored.status, DeviceCodeStatus::Approved { .. }) {
            if stored.status == DeviceCodeStatus::Pending
                && self
                    .storage
                    .get(realm_id, &keys::encode_consumed_device_decision(&dc_hash))
                    .map_err(Self::storage_err)?
                    .is_some()
            {
                return Err(IdentityError::AuthorizationPending);
            }
            stored.last_polled_at = Some(now);
            let updated_bytes =
                serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let row = Precondition {
                key: dc_key.clone(),
                expected: Some(dc_bytes.clone()),
            };
            if !self.write_if(realm_id, &[row], &[(dc_key.clone(), updated_bytes)], &[])? {
                return Err(IdentityError::AuthorizationPending);
            }
        }

        match &stored.status {
            DeviceCodeStatus::Pending => Err(IdentityError::AuthorizationPending),
            DeviceCodeStatus::Denied => Err(IdentityError::DeviceCodeDenied),
            DeviceCodeStatus::Expired => Err(IdentityError::DeviceCodeExpired),
            DeviceCodeStatus::Approved { user_id } => self.redeem_approved_device_code(
                realm_id,
                client_id,
                dpop_jkt,
                &polling_client,
                &stored,
                &dc_hash,
                Precondition {
                    key: dc_key,
                    expected: Some(dc_bytes),
                },
                user_id,
                poll_guard,
            ),
        }
    }

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let access_generation = self.access_generation(realm_id, user_id)?;
        self.approve_device_code(realm_id, user_code, user_id, access_generation, None, None)
    }

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        session_id: &SessionId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let session = self
            .get_session(realm_id, session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        let user_id = session.user_id();
        let access_generation = self.access_generation(realm_id, user_id)?;
        self.approve_device_code(
            realm_id,
            user_code,
            user_id,
            access_generation,
            Some(&session),
            client_ip,
        )
    }
}
