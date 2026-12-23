use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{ClientId, CustomClaims, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{OAuthClient, OidcTokenResponse, StoredDeviceCode};
use crate::identity::prelude::*;
use crate::identity::tokens::{issued_client_id, Audience, TokenClaims};
use crate::storage::Precondition;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn approve_device_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: crate::identity::MfaProof,
        access_generation: uuid::Uuid,
        approved_in: Option<&SessionId>,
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
        let _decision_guard = lock.lock().expect("code_exchange_lock poisoned");

        let dc_key = keys::encode_device_code(&dc_hash);
        let dc_bytes = self
            .storage
            .get(realm_id, &dc_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::DeviceCodeExpired)?;
        let mut stored: StoredDeviceCode =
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
        stored.status = DeviceCodeStatus::Approved {
            user_id: user_id.clone(),
        };
        stored.mfa_proof = mfa_proof;
        stored.access_generation = access_generation;
        stored.approved_in = approved_in.cloned();
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &dc_key, &updated_bytes)
            .map_err(Self::storage_err)?;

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
        now: crate::core::Timestamp,
    ) -> Result<OidcTokenResponse, IdentityError> {
        Self::require_dpop_for_bound_client(Some(polling_client), dpop_jkt)?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_device_code(dc_hash),
            stored.expires_at,
        )? {
            return Err(IdentityError::DeviceCodeExpired);
        }
        drop(poll_guard);

        self.device_token_response(
            realm_id, client_id, dpop_jkt, stored, code_row, user_id, now,
        )
    }

    fn spend_device_code(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        code_row: Precondition,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let spent = [code_row.key.clone(), keys::encode_user_code(user_code)];
        let written = self.write_if(realm_id, &[code_row], &[], &spent);
        if !matches!(written, Ok(true)) {
            tracing::info!(realm_id = %realm_id, "device code not spent; its session is ended");
            self.revoke_session(realm_id, session_id)?;
        }
        if written? {
            Ok(())
        } else {
            Err(IdentityError::DeviceCodeExpired)
        }
    }

    fn device_token_response(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
        stored: &StoredDeviceCode,
        code_row: Precondition,
        user_id: &UserId,
        now: crate::core::Timestamp,
    ) -> Result<OidcTokenResponse, IdentityError> {
        let device_client = self
            .get_client(realm_id, client_id)?
            .ok_or(IdentityError::InvalidClient)?;
        if !device_client.allows_grant_type(crate::identity::oidc::GRANT_DEVICE_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }
        let id_token_signer = self.id_token_signer(
            realm_id,
            Some(&device_client),
            self.get_or_load_realm_signing_key(realm_id)?,
        )?;

        let session = self.create_derived_session(
            realm_id,
            user_id,
            stored.mfa_proof,
            stored.access_generation,
            stored.approved_in.as_ref(),
        )?;
        let token_pair = self.issue_tokens_with_context(
            realm_id,
            user_id,
            session.id(),
            &super::TokenIssuanceContext {
                client_id: Some(client_id.clone()),
                granted_scopes: stored
                    .scope
                    .as_deref()
                    .map(|s| s.split_whitespace().map(str::to_string).collect())
                    .unwrap_or_default(),
                dpop_jkt: dpop_jkt.map(str::to_string),
                resource: stored.resource.clone(),
                ..Default::default()
            },
        )?;

        self.spend_device_code(realm_id, &stored.user_code, code_row, session.id())?;

        let iat = now.as_micros() / 1_000_000;
        let id_token_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::single(issued_client_id(client_id)),
            exp: iat + self.config.token.access_token_ttl_secs,
            iat,
            nbf: None,
            sid: session.id().to_string(),
            tid: realm_id.to_string(),
            oid: None,
            token_type: "id_token".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope: stored.scope.clone(),
            nonce: None,
            azp: Some(issued_client_id(client_id)),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr: Vec::new(),
            cnf: None,
            custom: CustomClaims::new(),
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
            self.config.token.access_token_ttl_secs,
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

        let rng = ring::rand::SystemRandom::new();
        let mut device_code_bytes = [0u8; 32];
        rng.fill(&mut device_code_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "random generation failed".to_string(),
            })?;
        let device_code = URL_SAFE_NO_PAD.encode(device_code_bytes);

        let user_code = Self::generate_user_code(&rng)?;

        let now = self.clock.now();
        let expires_in = self
            .get_realm(realm_id)?
            .and_then(|r| r.config().device_code_ttl_secs)
            .unwrap_or(600_i64);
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
            mfa_proof: crate::identity::MfaProof::None,
            access_generation: uuid::Uuid::nil(),
            approved_in: None,
            resource,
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
            user_code,
            verification_uri: format!("{}/ui/device", self.config.oidc.issuer),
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
        let _decision_guard = lock.lock().expect("code_exchange_lock poisoned");
        let (dc_key_loaded, mut stored) = self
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
        stored.status = DeviceCodeStatus::Denied;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &dc_key, &updated_bytes)
            .map_err(Self::storage_err)?;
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
        let poll_guard = lock.lock().expect("code_exchange_lock poisoned");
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
            self.storage
                .put(realm_id, &dc_key, &updated_bytes)
                .map_err(Self::storage_err)?;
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
                now,
            ),
        }
    }

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.approve_device_code(
            realm_id,
            user_code,
            user_id,
            crate::identity::MfaProof::None,
            self.access_generation(realm_id, user_id)?,
            None,
        )
    }

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let access_generation = self.access_generation(realm_id, user_id)?;
        let session = self
            .get_session(realm_id, session_id)?
            .filter(|s| s.user_id() == user_id)
            .ok_or(IdentityError::SessionNotFound)?;
        self.approve_device_code(
            realm_id,
            user_code,
            user_id,
            session.mfa_proof(),
            access_generation,
            Some(session_id),
        )
    }
}
