use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{ClientId, RealmId, SessionId, Uri, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::credentials;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{
    ApplicationStatus, AuthorizationRequest, AuthorizationResponse, BackchannelTarget,
    CodeChallengeMethod, FrontchannelTarget, OAuthClient, OidcDiscoveryDocument, OidcTokenResponse,
    RegisterClientRequest, ResponseMode, RpLogoutRequest, RpLogoutResult, StoredAuthorizationCode,
    StoredDeviceCode, StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::tokens::{
    self, issued_client_id, parse_issued_client_id, Audience, LogoutTokenClaims, TokenClaims,
};
use crate::identity::types::{
    BulkResult, CreateUserRequest, DelegationGrantEntry, PendingAuthorizationRequest,
    StoredDelegationGrant, UpdateUserRequest, User, UserStatus,
};
use crate::identity::validation;
use crate::identity::IdentityEngine;
use crate::rbac::error::RbacError;

use super::validate_claim_payload;
use super::AuditGap;
use super::EmbeddedIdentityEngine;
use super::CLIENT_TOKEN_CUTOFF_PREFIX;
use super::CLOCK_SKEW_SECS;
use super::{audience_cutoff_hash_hex, AUDIENCE_CUTOFF_HASH_HEX_LEN, AUDIENCE_TOKEN_CUTOFF_PREFIX};

fn token_client_for_introspection(claims: &TokenClaims) -> Option<String> {
    if let Some(raw) = claims.client_id() {
        return parse_issued_client_id(raw).map(|c| issued_client_id(&c));
    }
    if claims.sid == "none" {
        return claims
            .sub
            .strip_prefix("client_")
            .and_then(parse_issued_client_id)
            .map(|c| issued_client_id(&c));
    }
    None
}

impl EmbeddedIdentityEngine {
    pub(super) fn purge_legacy_oidc_rsa_keys(&self) {
        let sys = keys::system_realm_id();
        let prefix = keys::legacy_oidc_rsa_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = match self.storage.scan(&sys, &prefix, &end) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(error = %err, "could not scan for legacy OIDC RSA key rows");
                return;
            }
        };
        let mut removed = 0_usize;
        for entry in entries {
            match self.storage.delete(&sys, &entry.key) {
                Ok(()) => removed += 1,
                Err(err) => {
                    tracing::warn!(error = %err, "could not delete a legacy OIDC RSA key row");
                }
            }
        }
        if removed > 0 {
            tracing::info!(
                removed,
                "removed unencrypted legacy OIDC RSA key rows; the JWKS publishes Ed25519 only"
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
impl EmbeddedIdentityEngine {
    pub(crate) fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<crate::core::OrganizationId>,
    ) -> Option<crate::core::OrganizationId> {
        let org_id = org_id?;
        match self.get_organization(realm_id, &org_id) {
            Ok(Some(org)) if org.status() == crate::identity::OrganizationStatus::Active => {
                Some(org_id)
            }
            _ => None,
        }
    }

    pub(super) fn register_client_inner(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "register_client",
            });
        }
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_clients {
                    let prefix = keys::oauth_client_scan_prefix();
                    self.check_resource_quota(realm_id, "clients", &prefix, max)?;
                }
            }
        }
        let client_name = validation::validate_client_name(&request.client_name)?;
        refuse_password_grant(&request.grant_types)?;

        let has_client_credentials = request
            .grant_types
            .contains(&"client_credentials".to_string());
        let has_device_code = request
            .grant_types
            .contains(&"urn:ietf:params:oauth:grant-type:device_code".to_string());
        let has_jwt_bearer = request
            .grant_types
            .contains(&"urn:ietf:params:oauth:grant-type:jwt-bearer".to_string());
        if request.redirect_uris.is_empty()
            && !has_client_credentials
            && !has_device_code
            && !has_jwt_bearer
        {
            return Err(IdentityError::InvalidInput {
                reason: "at least one redirect URI is required".to_string(),
            });
        }
        for uri in &request.redirect_uris {
            if uri.trim().is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "redirect URIs must not be empty".to_string(),
                });
            }
            validation::validate_redirect_uri(uri)?;
        }

        let client_id = ClientId::generate();
        let now = self.clock.now();

        let grant_types = if request.grant_types.is_empty() {
            crate::identity::oidc::default_grant_types()
        } else {
            request.grant_types.clone()
        };

        let secret_hash = match (&request.client_secret, &request.generated_client_secret) {
            (Some(_), Some(_)) => {
                return Err(IdentityError::InvalidInput {
                    reason: "client_secret and generated_client_secret are mutually exclusive"
                        .to_string(),
                });
            }
            (Some(secret), None) => Some(credentials::hash_raw_secret(
                secret.as_bytes(),
                &self.config.credential,
            )?),
            (None, Some(generated)) => Some(credentials::hash_generated_client_secret(generated)),
            (None, None) => None,
        };
        let mut client = if let Some(secret_hash) = secret_hash {
            OAuthClient::new_confidential(
                client_id.clone(),
                client_name,
                request.redirect_uris.clone(),
                now,
                secret_hash,
                grant_types,
            )
        } else {
            let mut c = OAuthClient::new(
                client_id.clone(),
                client_name,
                request.redirect_uris.clone(),
                now,
            );
            c.set_grant_types(grant_types);
            c
        };

        client.set_require_consent(
            request.trust_level == crate::identity::ClientTrustLevel::ThirdParty,
        );
        client.set_client_logo_url(request.client_logo_url.clone());
        client.set_slug(
            request
                .slug
                .clone()
                .unwrap_or_else(|| client.client_name().to_lowercase().replace(' ', "-")),
        );
        client.set_trust_level(request.trust_level);
        client.set_declared_scopes(request.declared_scopes.clone());
        client.set_consent_spans_orgs(request.consent_spans_orgs);
        client.set_access_token_authorization(request.access_token_authorization);
        if let Some(jwks) = request.jwks.as_deref() {
            Self::check_client_jwks(jwks)?;
        }
        client.set_jwks(request.jwks.clone());
        client.set_jwks_uri(request.jwks_uri.clone());
        client.set_dpop_bound_access_tokens(request.dpop_bound_access_tokens);
        if request.mfa_required.is_some() {
            client.set_mfa_required(request.mfa_required.into());
        }
        if !request.cors_origins.is_empty() {
            client.set_cors_origins(request.cors_origins.clone());
        }
        client.set_require_pkce(request.require_pkce);
        Self::check_require_pkce(&client)?;

        client.set_id_token_signed_response_alg(self.resolve_client_id_token_alg(
            realm_id,
            request.id_token_signed_response_alg.as_deref(),
        )?);

        let client_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_oauth_client(&client_id);
        self.storage
            .put(realm_id, &key, &client_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientRegistered,
            "client",
            &client_id.as_uuid().to_string(),
        )?;

        Ok(client)
    }

    fn bearer_session_for(
        claims: &TokenClaims,
        request: &AuthorizationRequest,
    ) -> Result<SessionId, IdentityError> {
        if Self::parse_user_id_claim(claims)? != request.user_id {
            return Err(IdentityError::InvalidToken);
        }
        if let Some(raw) = claims.client_id() {
            if parse_issued_client_id(raw).as_ref() != Some(&request.client_id) {
                return Err(IdentityError::ClientMismatch);
            }
        }
        claims
            .sid
            .parse::<SessionId>()
            .map_err(|_| IdentityError::InvalidToken)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn authorize_inner(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: Option<&TokenClaims>,
        browser_proof: crate::identity::MfaProof,
        browser_session: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        use crate::identity::oidc::CodeChallengeMethod as CCM;

        let bearer_session = bearer
            .map(|claims| Self::bearer_session_for(claims, request))
            .transpose()?;

        let jar_override;
        let request = if let Some(ref jar_jwt) = request.request {
            let jar = self.verify_jar(realm_id, &request.client_id, jar_jwt)?;

            let ccm = jar.code_challenge_method.as_deref().and_then(|m| {
                if m == "S256" {
                    Some(CCM::S256)
                } else {
                    None
                }
            });

            jar_override = AuthorizationRequest {
                organization: jar.organization.or_else(|| request.organization.clone()),
                client_id: request.client_id.clone(),
                redirect_uri: jar
                    .redirect_uri
                    .unwrap_or_else(|| request.redirect_uri.clone()),
                scope: jar.scope.unwrap_or_else(|| request.scope.clone()),
                state: jar.state.unwrap_or_else(|| request.state.clone()),
                resource: jar.resource.or_else(|| request.resource.clone()),
                response_type: jar
                    .response_type
                    .unwrap_or_else(|| request.response_type.clone()),
                user_id: request.user_id.clone(),
                code_challenge: jar
                    .code_challenge
                    .or_else(|| request.code_challenge.clone()),
                code_challenge_method: ccm.or_else(|| request.code_challenge_method.clone()),
                nonce: jar.nonce.or_else(|| request.nonce.clone()),
                amr_values: request.amr_values.clone(),
                response_mode: match jar.response_mode.as_deref() {
                    None => request.response_mode.clone(),
                    Some(mode) => Some(mode.parse::<ResponseMode>().map_err(|()| {
                        IdentityError::InvalidInput {
                            reason: "unsupported_response_mode".to_string(),
                        }
                    })?),
                },
                request: None,
            };
            &jar_override
        } else {
            request
        };

        if request.response_type != "code" {
            return Err(IdentityError::InvalidInput {
                reason: "response_type must be 'code'".to_string(),
            });
        }

        if request.state.is_empty() {
            return Err(IdentityError::InvalidGrant {
                reason: "state parameter is required for CSRF protection".to_string(),
            });
        }

        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != crate::identity::types::RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }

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
        if client.status() != ApplicationStatus::Active {
            return Err(IdentityError::InvalidClient);
        }
        if !client.allows_grant_type(crate::identity::oidc::GRANT_AUTHORIZATION_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }
        if bearer.is_some_and(|claims| claims.client_id().is_none())
            && client.trust_level() != crate::identity::oidc::ClientTrustLevel::FirstParty
        {
            return Err(IdentityError::ClientMismatch);
        }

        if !client.redirect_uris().contains(&request.redirect_uri) {
            return Err(IdentityError::InvalidRedirectUri);
        }

        if let Some(ref nonce) = request.nonce {
            let now = self.clock.now();
            let expires_at_secs =
                now.as_micros() / 1_000_000 + self.config.oidc.authorization_code_ttl_secs;
            let key = keys::encode_oidc_nonce(&request.client_id, nonce);
            let fresh = self
                .storage
                .put_if_absent(realm_id, &key, &expires_at_secs.to_le_bytes())
                .map_err(Self::storage_err)?;
            if !fresh {
                let stored_expiry = self
                    .storage
                    .get(realm_id, &key)
                    .map_err(Self::storage_err)?
                    .and_then(|v| v.as_slice().try_into().ok().map(i64::from_le_bytes));
                let expired = stored_expiry
                    .is_some_and(|expires_at| now.as_micros() / 1_000_000 >= expires_at);
                if !expired {
                    return Err(IdentityError::InvalidGrant {
                        reason: "nonce has already been used".to_string(),
                    });
                }
                self.storage
                    .put(realm_id, &key, &expires_at_secs.to_le_bytes())
                    .map_err(Self::storage_err)?;
            }
        }

        let org_id = request
            .organization
            .as_deref()
            .map(|o| self.resolve_org_parameter(realm_id, &request.user_id, o))
            .transpose()?;

        self.validate_client_scope_request(&client, &request.scope)?;

        let code_proof = if let Some(session_id) = bearer_session.as_ref() {
            let proof = self
                .get_session(realm_id, session_id)?
                .filter(|s| s.user_id() == &request.user_id)
                .map_or(crate::identity::MfaProof::None, |s| s.mfa_proof());
            if !proof.satisfies_mfa_required()
                && self.effective_mfa_requirement(
                    realm_id,
                    &request.user_id,
                    Some(client.client_id()),
                )?
            {
                return Err(IdentityError::MfaRequired);
            }
            proof
        } else {
            browser_proof
        };

        let resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;

        let requested_scopes = super::scope_grant::scope_list(Some(&request.scope));
        let granted = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: Some(&request.user_id),
                client: Some(&client),
                requested: &requested_scopes,
                resource: resource.as_ref(),
                org_id: org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: false,
            },
        )?;
        let granted_scope = granted.granted_scopes.join(" ");

        if bearer_session.is_some()
            && self.consent_state(
                realm_id,
                &client,
                &crate::identity::types::ConsentKey {
                    user_id: request.user_id.clone(),
                    client_id: request.client_id.clone(),
                    org_id: org_id.clone(),
                    resource: resource.clone(),
                },
                &granted.granted_scopes,
            )? == crate::identity::types::ConsentState::Missing
        {
            return Err(IdentityError::ConsentRequired);
        }

        if request.code_challenge.is_none() && client.pkce_required() {
            return Err(IdentityError::InvalidInput {
                reason: "PKCE is required (code_challenge with S256 must be supplied)".to_string(),
            });
        }
        if request.code_challenge.is_some()
            && !matches!(
                request.code_challenge_method,
                Some(CodeChallengeMethod::S256)
            )
        {
            return Err(IdentityError::InvalidInput {
                reason: "code_challenge requires code_challenge_method=S256".to_string(),
            });
        }
        if request.code_challenge.is_none() && request.code_challenge_method.is_some() {
            return Err(IdentityError::InvalidInput {
                reason: "code_challenge_method requires code_challenge to be present".to_string(),
            });
        }

        let rng = ring::rand::SystemRandom::new();
        let mut code_bytes = [0u8; 32];
        rng.fill(&mut code_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate random bytes for authorization code".to_string(),
            })?;
        let raw_code = URL_SAFE_NO_PAD.encode(code_bytes);

        let code_hash = Self::sha256_hex(raw_code.as_bytes());

        let now = self.clock.now();
        let ttl_micros = self.config.oidc.authorization_code_ttl_secs * 1_000_000;
        let expires_at = now.add_micros(ttl_micros);

        let (authorizing_session_id, auth_time) = match (bearer_session, browser_session) {
            (Some(sid), _) => (Some(sid), None),
            (None, Some(sid)) => self
                .get_session(realm_id, sid)?
                .filter(|s| s.user_id() == &request.user_id)
                .map_or((None, None), |s| {
                    (Some(s.id().clone()), Some(s.created_at()))
                }),
            (None, None) => (None, None),
        };

        let stored_code = StoredAuthorizationCode {
            code_hash: code_hash.clone(),
            client_id: request.client_id.clone(),
            user_id: request.user_id.clone(),
            redirect_uri: request.redirect_uri.clone(),
            scope: granted_scope,
            code_challenge: request.code_challenge.clone(),
            code_challenge_method: request.code_challenge_method.clone(),
            created_at: now,
            expires_at,
            nonce: request.nonce.clone(),
            resource: resource.as_ref().map(|r| r.as_str().to_string()),
            amr_values: request.amr_values.clone(),
            mfa_proof: code_proof,
            scope_narrowed: granted.scope_narrowed,
            org_id,
            authorizing_session_id,
            issued_session_id: None,
            auth_time,
        };

        let code_key = keys::encode_oauth_code(&code_hash);
        let code_bytes =
            serde_json::to_vec(&stored_code).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &code_key, &code_bytes)
            .map_err(Self::storage_err)?;

        let issuer = self.realm_issuer_url(realm_id);
        let response_mode = ResponseMode::effective(request.response_mode.as_ref());

        Ok(AuthorizationResponse::new(
            raw_code,
            request.state.clone(),
            issuer,
            request.redirect_uri.clone(),
        )
        .with_response_mode(response_mode))
    }

    #[allow(clippy::too_many_lines)]
    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "authorization_code",
        )
    )]
    pub(super) fn exchange_authorization_code_inner(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError> {
        let code_hash = Self::sha256_hex(request.code.as_bytes());
        let code_key = keys::encode_oauth_code(&code_hash);

        let stored_code: StoredAuthorizationCode = {
            let lock = self.code_exchange_lock(&code_hash);
            let _guard = lock.lock().expect("code_exchange_lock poisoned");

            let code_bytes = self
                .storage
                .get(realm_id, &code_key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::InvalidAuthorizationCode)?;

            let code: StoredAuthorizationCode =
                serde_json::from_slice(&code_bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;

            if code.issued_session_id.is_some()
                || !self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_code(&code_hash),
                    code.expires_at,
                )?
            {
                self.end_reused_code_grant(realm_id, &code_hash, &code);
                return Err(IdentityError::InvalidAuthorizationCode);
            }

            code
        };

        let now = self.clock.now();
        if now >= stored_code.expires_at {
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        if stored_code.client_id != request.client_id {
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        if stored_code.redirect_uri != request.redirect_uri {
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        if let Some(assertion) = crate::identity::client_auth::presented_client_assertion(
            request.client_assertion_type.as_deref(),
            request.client_assertion.as_deref(),
        )? {
            self.verify_client_assertion(realm_id, &request.client_id, assertion)?;
        } else {
            let client_key = keys::encode_oauth_client(&request.client_id);
            if let Some(client_bytes) = self
                .storage
                .get(realm_id, &client_key)
                .map_err(Self::storage_err)?
            {
                if let Ok(client) = serde_json::from_slice::<OAuthClient>(&client_bytes) {
                    if client.requires_client_assertion() {
                        return Err(IdentityError::InvalidClientAssertion {
                            reason: "client_assertion is required for private_key_jwt clients"
                                .to_string(),
                        });
                    }
                }
            }
        }

        if stored_code.code_challenge.is_none() && request.code_verifier.is_some() {
            return Err(IdentityError::InvalidGrant {
                reason: "code_verifier was sent, but the code was issued without code_challenge"
                    .to_string(),
            });
        }
        if let Some(ref challenge) = stored_code.code_challenge {
            let verifier = request
                .code_verifier
                .as_ref()
                .ok_or(IdentityError::InvalidGrant {
                    reason: "code_verifier is required when code_challenge was used".to_string(),
                })?;

            if !Self::pkce_s256_verifier_matches(verifier, challenge) {
                return Err(IdentityError::InvalidGrant {
                    reason: "PKCE code_verifier does not match code_challenge".to_string(),
                });
            }
        }

        let user = self
            .get_user(realm_id, &stored_code.user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let client = self
            .get_client(realm_id, &request.client_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        Self::refuse_inactive_client(&client)?;
        if !client.allows_grant_type(crate::identity::oidc::GRANT_AUTHORIZATION_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;

        let resource_uri = stored_code
            .resource
            .as_ref()
            .map(|s| {
                Uri::try_from(s.clone()).map_err(|e| IdentityError::InvalidGrant {
                    reason: format!("authorization code has invalid resource URI: {e}"),
                })
            })
            .transpose()?;
        self.require_grant_resource(realm_id, request.resource.as_deref(), resource_uri.as_ref())?;

        if let Some(ref org_id) = stored_code.org_id {
            if !self.org_context_holds(realm_id, org_id, &stored_code.user_id)? {
                return Err(IdentityError::InvalidGrant {
                    reason: "the organization of the grant is no longer available".to_string(),
                });
            }
        }
        let oid = stored_code.org_id.as_ref().map(|o| o.as_uuid().to_string());

        let grant_scopes = super::scope_grant::scope_list(Some(&stored_code.scope));
        let resolved = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: Some(&stored_code.user_id),
                client: Some(&client),
                requested: &grant_scopes,
                resource: resource_uri.as_ref(),
                org_id: stored_code.org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: stored_code.scope_narrowed,
                issuing: true,
            },
        )?;
        let scope_value = resolved.granted_scopes.join(" ");
        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        use crate::identity::oidc::AccessTokenAuthorization;
        let authz_mode = client.access_token_authorization();
        let empty_resolved = crate::rbac::ResolvedPermissions::default();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &empty_resolved
        };

        let (access_roles, access_groups, access_permissions, access_custom) = self
            .apply_claim_profile(
                realm_id,
                &user,
                &client,
                access_resolved,
                &granted_scopes,
                oid.as_deref(),
                ClaimTarget::AccessToken,
            );
        validate_claim_payload(
            ClaimTarget::AccessToken,
            &access_roles,
            &access_groups,
            &access_permissions,
        )?;
        let (id_roles, id_groups, id_permissions, mut id_custom) = self.apply_claim_profile(
            realm_id,
            &user,
            &client,
            &resolved,
            &granted_scopes,
            oid.as_deref(),
            ClaimTarget::IdToken,
        );
        validate_claim_payload(ClaimTarget::IdToken, &id_roles, &id_groups, &id_permissions)?;
        if let Some(auth_time) = stored_code.auth_time {
            id_custom.insert(
                "auth_time".to_string(),
                serde_json::Value::from(auth_time.as_micros().div_euclid(1_000_000)),
            );
        }

        let webhook_extra = self.fire_pre_token_webhook(
            realm_id,
            &stored_code.user_id.to_string(),
            &issued_client_id(&request.client_id),
            "authorization_code",
            (!scope_value.is_empty()).then_some(scope_value.as_str()),
            None,
            &access_roles,
            &access_groups,
            &access_permissions,
            &access_custom,
        )?;
        let mut access_custom =
            crate::identity::pre_token_webhook::merge_extra_claims(access_custom, webhook_extra);
        TokenClaims::insert_client_id(&mut access_custom, &request.client_id);

        let signing_key = self.get_signing_key_or_default(realm_id);
        let id_token_signer =
            self.id_token_signer(realm_id, Some(&client), std::sync::Arc::clone(&signing_key))?;

        let session =
            self.create_derived_session(realm_id, &stored_code.user_id, stored_code.mfa_proof)?;
        if let Some(authorizing) = stored_code.authorizing_session_id.as_ref() {
            self.link_token_session(realm_id, session.id(), authorizing)?;
        }

        let family_id = uuid::Uuid::new_v4().to_string();

        let iat = now.as_micros() / 1_000_000;

        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);

        let aud = match &resource_uri {
            Some(r) => Audience::with_resource(self.config.token.audience.clone(), r),
            None => Audience::single(self.config.token.audience.clone()),
        };

        let org_groups: Vec<String> = match stored_code.org_id.as_ref() {
            Some(org_id) if !access_groups.is_empty() => self
                .get_organization(realm_id, org_id)?
                .map(|org| {
                    access_groups
                        .iter()
                        .map(|g| format!("/{}/{g}", org.slug()))
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };

        let sv_claim = {
            let enabled = self
                .get_realm(realm_id)
                .ok()
                .flatten()
                .map(|r| r.config().session_version.enabled)
                .unwrap_or(false);
            if enabled {
                Some(self.get_session_sv(realm_id, session.id()))
            } else {
                None
            }
        };
        let access_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: aud.clone(),
            exp: iat + access_ttl_secs,
            iat,
            nbf: None,
            sid: session.id().to_string(),
            tid: realm_id.to_string(),
            oid: oid.clone(),
            token_type: "access".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(family_id.clone()),
            scope: (!scope_value.is_empty()).then(|| scope_value.clone()),
            nonce: None,
            azp: None,
            roles: access_roles,
            groups: access_groups,
            org_groups: org_groups.clone(),
            permissions: access_permissions,
            act: None,
            amr: stored_code.amr_values.clone(),
            cnf: request
                .dpop_jkt
                .as_deref()
                .map(|jkt| crate::identity::tokens::CnfClaim {
                    jkt: jkt.to_string(),
                }),
            custom: access_custom,
            sv: sv_claim,
        };
        let refresh_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + refresh_ttl_secs,
            iat,
            nbf: None,
            sid: session.id().to_string(),
            tid: realm_id.to_string(),
            oid: oid.clone(),
            token_type: "refresh".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(family_id.clone()),
            scope: (!scope_value.is_empty()).then(|| scope_value.clone()),
            nonce: None,
            azp: None,
            roles: access_claims.roles.clone(),
            groups: access_claims.groups.clone(),
            org_groups: Vec::new(),
            permissions: access_claims.permissions.clone(),
            act: None,
            amr: Vec::new(),
            cnf: request
                .dpop_jkt
                .as_deref()
                .map(|jkt| crate::identity::tokens::CnfClaim {
                    jkt: jkt.to_string(),
                }),
            custom: access_claims.custom.clone(),
            sv: None,
        };

        let access_token =
            signing_key
                .issue_token(&access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;
        let refresh_token =
            signing_key
                .issue_token(&refresh_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue refresh token: {e}"),
                })?;

        let refresh_hash = Self::sha256_hex(refresh_token.as_bytes());
        let family = StoredGrantFamily {
            family_id: family_id.clone(),
            current_refresh_hash: refresh_hash,
            session_id: session.id().clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + refresh_ttl_secs * 1_000_000,
            ),
            client_id: Some(request.client_id.clone()),
            resources: resource_uri.iter().cloned().collect(),
            amr_values: stored_code.amr_values.clone(),
            bound_jkt: request.dpop_jkt.clone(),
            scope_narrowed: resolved.scope_narrowed,
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let family_key = keys::encode_grant_family(&family_id);
        self.storage
            .put(realm_id, &family_key, &family_bytes)
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(&family.session_id, &family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;

        let spent_code = StoredAuthorizationCode {
            issued_session_id: Some(session.id().clone()),
            ..stored_code.clone()
        };
        let spent_bytes =
            serde_json::to_vec(&spent_code).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &code_key, &spent_bytes)
            .map_err(Self::storage_err)?;
        if self
            .storage
            .get(realm_id, &keys::encode_consumed_code_reuse(&code_hash))
            .map_err(Self::storage_err)?
            .is_some()
        {
            self.revoke_code_grant(realm_id, &request.client_id, session.id());
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        let id_token_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::single(issued_client_id(&request.client_id)),
            exp: iat + access_ttl_secs,
            iat,
            nbf: None,
            sid: session.id().to_string(),
            tid: realm_id.to_string(),
            oid: oid.clone(),
            token_type: "id_token".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope: (!scope_value.is_empty()).then(|| scope_value.clone()),
            nonce: stored_code.nonce.clone(),
            azp: Some(issued_client_id(&request.client_id)),
            roles: id_roles,
            groups: id_groups,
            org_groups: Vec::new(),
            permissions: id_permissions,
            act: None,
            amr: stored_code.amr_values.clone(),
            cnf: None,
            custom: id_custom,
            sv: None,
        };
        let id_token =
            id_token_signer
                .sign(&id_token_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue ID token: {e}"),
                })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::AuthorizationCodeExchanged,
            "authz_code",
            &request.code,
        )?;

        let refresh_token = if client.allows_refresh_token() {
            refresh_token
        } else {
            String::new()
        };

        Ok(OidcTokenResponse::new(
            access_token,
            id_token,
            "Bearer".to_string(),
            access_ttl_secs,
            refresh_token,
        ))
    }

    fn end_reused_code_grant(
        &self,
        realm_id: &RealmId,
        code_hash: &str,
        code: &StoredAuthorizationCode,
    ) {
        let issued = match code.issued_session_id.clone() {
            Some(session_id) => Some(session_id),
            None => {
                if let Err(e) = self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_code_reuse(code_hash),
                    code.expires_at,
                ) {
                    tracing::warn!(error = %e, "authorization code reuse mark not written");
                }
                self.storage
                    .get(realm_id, &keys::encode_oauth_code(code_hash))
                    .ok()
                    .flatten()
                    .and_then(|bytes| {
                        serde_json::from_slice::<StoredAuthorizationCode>(&bytes).ok()
                    })
                    .and_then(|row| row.issued_session_id)
            }
        };
        if let Some(session_id) = issued {
            self.revoke_code_grant(realm_id, &code.client_id, &session_id);
        }
    }

    fn revoke_code_grant(&self, realm_id: &RealmId, client_id: &ClientId, session_id: &SessionId) {
        match self.get_session(realm_id, session_id) {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "authorization code reuse: session not read");
                return;
            }
        }
        tracing::warn!(
            realm_id = %realm_id,
            client_id = %client_id,
            "authorization code used more than once; the grant of its first exchange is revoked"
        );
        if let Err(e) = self.revoke_session(realm_id, session_id) {
            tracing::warn!(error = %e, "authorization code reuse: grant not revoked");
        }
    }

    pub(super) fn oidc_discovery_inner(&self) -> OidcDiscoveryDocument {
        self.build_discovery_document(&self.config.oidc.issuer.clone())
    }

    pub(super) fn realm_oidc_discovery_inner(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let issuer = format!("{}/realms/{}", self.config.oidc.issuer, realm.name());
        Ok(self.build_discovery_document(&issuer))
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "client_credentials",
        )
    )]
    pub(super) fn client_credentials_token_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::ClientCredentialsRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        let client_key = keys::encode_oauth_client(&request.client_id);
        let existing: Option<OAuthClient> = self
            .storage
            .get(realm_id, &client_key)
            .map_err(Self::storage_err)?
            .map(|bytes| {
                serde_json::from_slice::<OAuthClient>(&bytes).map_err(|e| {
                    IdentityError::Serialization {
                        reason: e.to_string(),
                    }
                })
            })
            .transpose()?;

        if let Some(assertion) = crate::identity::client_auth::presented_client_assertion(
            request.client_assertion_type.as_deref(),
            request.client_assertion.as_deref(),
        )? {
            self.verify_client_assertion(realm_id, &request.client_id, assertion)?;
        } else {
            let secret = request
                .client_secret
                .as_deref()
                .ok_or(IdentityError::InvalidClientSecret)?;
            let stored_hash = existing.as_ref().and_then(OAuthClient::client_secret_hash);
            if !Self::verify_presented_client_secret(stored_hash, secret)? {
                return Err(IdentityError::InvalidClientSecret);
            }
        }
        let Some(client) = existing else {
            return Err(IdentityError::InvalidClientSecret);
        };
        if Self::refuse_inactive_client(&client).is_err() {
            return Err(IdentityError::InvalidClientSecret);
        }

        if !client
            .grant_types()
            .contains(&"client_credentials".to_string())
        {
            return Err(IdentityError::UnsupportedGrantType);
        }

        self.validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let cc_resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        let granted = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: None,
                client: Some(&client),
                requested: &requested_scopes,
                resource: cc_resource.as_ref(),
                org_id: None,
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: true,
            },
        )?;

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;

        let now = self.clock.now();
        let iat = now.as_micros() / 1_000_000;
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;

        let scope = request
            .scope
            .as_ref()
            .map(|_| granted.granted_scopes.join(" "));
        let access_claims = TokenClaims {
            sub: crate::core::TokenSubject::Client(request.client_id.clone()).to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: cc_resource.as_ref().map_or_else(
                || Audience::single(self.config.token.audience.clone()),
                |r| Audience::with_resource(self.config.token.audience.clone(), r),
            ),
            exp: iat + self.config.token.access_token_ttl_secs,
            iat,
            nbf: None,
            sid: "none".to_string(),
            tid: realm_id.to_string(),
            oid: None,
            token_type: "access".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope: scope.clone(),
            nonce: None,
            azp: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr: Vec::new(),
            cnf: request
                .dpop_jkt
                .as_deref()
                .map(|jkt| crate::identity::tokens::CnfClaim {
                    jkt: jkt.to_string(),
                }),
            custom: std::collections::BTreeMap::new(),
            sv: None,
        };

        let access_token =
            signing_key
                .issue_token(&access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;

        Ok(crate::identity::oidc::ClientCredentialsResponse::new(
            access_token,
            "Bearer".to_string(),
            self.config.token.access_token_ttl_secs,
            scope,
        ))
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer",
        )
    )]
    pub(super) fn jwt_bearer_token_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::JwtBearerRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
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

        if !client
            .grant_types()
            .contains(&"urn:ietf:params:oauth:grant-type:jwt-bearer".to_string())
        {
            return Err(IdentityError::UnsupportedGrantType);
        }

        let pk_b64 = client.assertion_public_key().ok_or_else(|| {
            IdentityError::JwtBearerAssertionInvalid {
                reason: "no assertion public key registered for this client".to_string(),
            }
        })?;
        let pk_bytes = URL_SAFE_NO_PAD.decode(pk_b64).map_err(|_| {
            IdentityError::JwtBearerAssertionInvalid {
                reason: "client has an invalid assertion public key".to_string(),
            }
        })?;

        let assertion_claims = tokens::verify_assertion_signature(&request.assertion, &pk_bytes)
            .map_err(|_| IdentityError::JwtBearerAssertionInvalid {
                reason: "assertion signature verification failed".to_string(),
            })?;

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;

        if assertion_claims.iss != issued_client_id(&request.client_id) {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "iss claim must equal the client_id".to_string(),
            });
        }

        if assertion_claims.sub != issued_client_id(&request.client_id) {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "sub claim must equal the client_id".to_string(),
            });
        }

        if now_secs >= assertion_claims.exp {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "assertion has expired".to_string(),
            });
        }

        const MAX_ASSERTION_LIFETIME_SECS: i64 = 600;
        if assertion_claims.exp - now_secs > MAX_ASSERTION_LIFETIME_SECS {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "assertion lifetime exceeds maximum allowed duration".to_string(),
            });
        }

        let expected_aud = self.realm_issuer_url(realm_id);
        if !assertion_claims.aud.contains(&expected_aud) {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "aud claim does not match the token endpoint issuer".to_string(),
            });
        }

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;

        let jti = assertion_claims.jti.as_ref().ok_or_else(|| {
            IdentityError::JwtBearerAssertionInvalid {
                reason: "jti claim is required".to_string(),
            }
        })?;

        self.check_and_consume_jwt_bearer_jti(realm_id, jti, assertion_claims.exp)?;

        self.validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        let granted = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: None,
                client: Some(&client),
                requested: &requested_scopes,
                resource: None,
                org_id: None,
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: true,
            },
        )?;

        let iat = now_secs;
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let scope = request
            .scope
            .as_ref()
            .map(|_| granted.granted_scopes.join(" "));
        let access_claims = TokenClaims {
            sub: crate::core::TokenSubject::Client(request.client_id.clone()).to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::single(self.config.token.audience.clone()),
            exp: iat + self.config.token.access_token_ttl_secs,
            iat,
            nbf: None,
            sid: "none".to_string(),
            tid: realm_id.to_string(),
            oid: None,
            token_type: "access".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope: scope.clone(),
            nonce: None,
            azp: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr: vec!["jwtbearer".to_string()],
            cnf: request
                .dpop_jkt
                .as_deref()
                .map(|jkt| crate::identity::tokens::CnfClaim {
                    jkt: jkt.to_string(),
                }),
            custom: std::collections::BTreeMap::new(),
            sv: None,
        };

        let access_token =
            signing_key
                .issue_token(&access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;

        Ok(crate::identity::oidc::ClientCredentialsResponse::new(
            access_token,
            "Bearer".to_string(),
            self.config.token.access_token_ttl_secs,
            scope,
        ))
    }

    pub(super) fn verify_client_assertion_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError> {
        let client_key = keys::encode_oauth_client(client_id);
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

        let claims = Self::verify_client_assertion_signature(&client, assertion)?;

        if claims.iss != issued_client_id(client_id) {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "iss claim must equal the client_id".to_string(),
            });
        }

        if claims.sub != issued_client_id(client_id) {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "sub claim must equal the client_id".to_string(),
            });
        }

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "assertion has expired".to_string(),
            });
        }

        const MAX_ASSERTION_LIFETIME_SECS: i64 = 300;
        if claims.exp - now_secs > MAX_ASSERTION_LIFETIME_SECS {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "assertion lifetime exceeds 5 minutes".to_string(),
            });
        }

        let expected_aud = self.realm_issuer_url(realm_id);
        let aud_ok = match &claims.aud {
            crate::identity::tokens::Audience::Single(aud) => *aud == expected_aud,
            multi @ crate::identity::tokens::Audience::Multi(_) => multi.contains(&expected_aud),
        };
        if !aud_ok {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "aud claim does not match the token endpoint issuer".to_string(),
            });
        }

        let jti = claims
            .jti
            .as_ref()
            .ok_or_else(|| IdentityError::InvalidClientAssertion {
                reason: "jti claim is required for private_key_jwt assertions".to_string(),
            })?;

        let jti_key = keys::encode_client_assertion_jti(jti);
        let marker_expires_at = claims.exp.saturating_add(CLOCK_SKEW_SECS);
        let fresh = self
            .storage
            .put_if_absent(realm_id, &jti_key, &marker_expires_at.to_le_bytes())
            .map_err(Self::storage_err)?;
        if !fresh {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "assertion jti has already been used (replay)".to_string(),
            });
        }

        Ok(())
    }

    fn verify_client_assertion_signature(
        client: &OAuthClient,
        assertion: &str,
    ) -> Result<crate::identity::tokens::JwtAssertionClaims, IdentityError> {
        let refused = |reason: &str| IdentityError::InvalidClientAssertion {
            reason: reason.to_string(),
        };
        if client.assertion_public_key().is_none() && client.jwks().is_none() {
            return Err(refused(if client.jwks_uri().is_some() {
                "the client registered only a jwks_uri, which is not fetched; register its keys \
                 inline as jwks"
            } else {
                "no assertion public key or jwks registered for this client"
            }));
        }

        if let Some(pk_b64) = client.assertion_public_key() {
            let pk_bytes = URL_SAFE_NO_PAD
                .decode(pk_b64)
                .map_err(|_| refused("client has an invalid assertion public key"))?;
            if let Ok(claims) = tokens::verify_assertion_signature(assertion, &pk_bytes) {
                return Ok(claims);
            }
            if client.jwks().is_none() {
                return Err(refused("assertion signature verification failed"));
            }
        }

        let Some(jwks) = client.jwks() else {
            return Err(refused("assertion signature verification failed"));
        };
        #[derive(serde::Deserialize)]
        struct AssertionHeader {
            alg: String,
            #[serde(default)]
            kid: Option<String>,
        }
        let parts: Vec<&str> = assertion.split('.').collect();
        let [header_b64, payload_b64, signature_b64] = parts.as_slice() else {
            return Err(refused("malformed assertion"));
        };
        let header: AssertionHeader = URL_SAFE_NO_PAD
            .decode(header_b64)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| refused("invalid assertion header"))?;
        super::client_jwks::verify_with_client_jwks(
            [header_b64, payload_b64, signature_b64],
            &header.alg,
            header.kid.as_deref(),
            jwks,
            super::client_jwks::CLIENT_ASSERTION_ALGS,
        )
        .map_err(|_| refused("assertion signature verification failed"))?;
        URL_SAFE_NO_PAD
            .decode(payload_b64)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| refused("invalid assertion claims"))
    }

    pub(super) fn verify_jar_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request_jwt: &str,
    ) -> Result<crate::identity::oidc::JarClaims, IdentityError> {
        use crate::identity::oidc::JarClaims;

        #[derive(serde::Deserialize)]
        struct JarHeader {
            alg: String,
            #[serde(default)]
            kid: Option<String>,
        }

        let parts: Vec<&str> = request_jwt.split('.').collect();
        if parts.len() != 3 {
            return Err(IdentityError::InvalidJar {
                reason: "malformed JWT".to_string(),
            });
        }

        let header_bytes =
            URL_SAFE_NO_PAD
                .decode(parts[0])
                .map_err(|_| IdentityError::InvalidJar {
                    reason: "invalid JWT header encoding".to_string(),
                })?;
        let header: JarHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| IdentityError::InvalidJar {
                reason: "invalid JWT header".to_string(),
            })?;
        let alg = header.alg.as_str();
        if alg.eq_ignore_ascii_case("none") {
            return Err(IdentityError::InvalidJar {
                reason: "alg:none is not permitted in signed request objects".to_string(),
            });
        }
        if alg != "EdDSA" && alg != "RS256" && alg != "ES256" && alg != "PS256" {
            return Err(IdentityError::InvalidJar {
                reason: format!(
                    "unsupported algorithm '{alg}'; supported: RS256, PS256, ES256, EdDSA"
                ),
            });
        }

        let client_key = keys::encode_oauth_client(client_id);
        let client_bytes = self
            .storage
            .get(realm_id, &client_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidClient)?;
        let client: OAuthClient =
            serde_json::from_slice(&client_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let jwks_json = client.jwks().ok_or_else(|| IdentityError::InvalidJar {
            reason: "client has no registered jwks for JAR verification".to_string(),
        })?;

        super::client_jwks::verify_with_client_jwks(
            [parts[0], parts[1], parts[2]],
            alg,
            header.kid.as_deref(),
            jwks_json,
            super::client_jwks::JAR_ALGS,
        )
        .map_err(|reason| IdentityError::InvalidJar { reason })?;

        let claims_bytes =
            URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| IdentityError::InvalidJar {
                    reason: "invalid claims encoding".to_string(),
                })?;
        let claims: JarClaims =
            serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidJar {
                reason: "invalid claims payload".to_string(),
            })?;

        let issued = issued_client_id(client_id);
        if claims.iss != issued {
            return Err(IdentityError::InvalidJar {
                reason: "iss claim must equal the client_id".to_string(),
            });
        }
        if claims.client_id.as_deref().is_some_and(|cid| cid != issued) {
            return Err(IdentityError::InvalidJar {
                reason: "client_id in JAR claims does not match the request".to_string(),
            });
        }

        let expected_aud = self.realm_issuer_url(realm_id);
        let aud_ok = match &claims.aud {
            crate::identity::tokens::Audience::Single(s) => s == &expected_aud,
            crate::identity::tokens::Audience::Multi(v) => v.iter().any(|a| a == &expected_aud),
        };
        if !aud_ok {
            return Err(IdentityError::InvalidJar {
                reason: "aud claim does not include the authorization server issuer".to_string(),
            });
        }

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::InvalidJar {
                reason: "request object has expired".to_string(),
            });
        }

        if let Some(nbf) = claims.nbf {
            if now_secs < nbf {
                return Err(IdentityError::InvalidJar {
                    reason: "request object is not yet valid (nbf)".to_string(),
                });
            }
        }

        let jti = claims
            .jti
            .as_deref()
            .ok_or_else(|| IdentityError::InvalidJar {
                reason: "jti claim is required in signed request objects".to_string(),
            })?;
        let jti_key = keys::encode_jar_jti(jti);
        let jar_jti_expires_at = claims.exp.saturating_add(CLOCK_SKEW_SECS);
        let fresh = self
            .storage
            .put_if_absent(realm_id, &jti_key, &jar_jti_expires_at.to_le_bytes())
            .map_err(Self::storage_err)?;
        if !fresh {
            return Err(IdentityError::InvalidJar {
                reason: "jti has already been used (replay)".to_string(),
            });
        }

        Ok(claims)
    }

    pub(super) fn device_authorize_inner(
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

        self.validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: None,
                client: Some(&client),
                requested: &requested_scopes,
                resource: None,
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

    pub(super) fn approve_device_inner(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: crate::identity::MfaProof,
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
            user_code,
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

    pub(super) fn pending_device_authorization_inner(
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
                },
            ))
    }

    pub(super) fn deny_device_inner(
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
            user_code,
        )?;
        Ok(())
    }

    pub(super) fn poll_device_token_inner(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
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
            DeviceCodeStatus::Approved { user_id } => {
                Self::require_dpop_for_bound_client(Some(&polling_client), dpop_jkt)?;

                if !self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_device_code(&dc_hash),
                    stored.expires_at,
                )? {
                    return Err(IdentityError::DeviceCodeExpired);
                }
                self.storage
                    .delete(realm_id, &dc_key)
                    .map_err(Self::storage_err)?;
                let uc_key = keys::encode_user_code(&stored.user_code);
                if let Err(e) = self.storage.delete(realm_id, &uc_key) {
                    tracing::warn!(
                        error = %e,
                        "device code consumed but its user-code index entry was not removed"
                    );
                }
                drop(poll_guard);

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

                let session = self.create_derived_session(realm_id, user_id, stored.mfa_proof)?;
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
                        ..Default::default()
                    },
                )?;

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
                    custom: std::collections::BTreeMap::new(),
                    sv: None,
                };
                let id_token = id_token_signer.sign(&id_token_claims).map_err(|e| {
                    IdentityError::SigningError {
                        reason: format!("failed to issue ID token: {e}"),
                    }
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
    }

    pub(super) fn push_authorization_request_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<crate::identity::oidc::PushedAuthorizationResponse, IdentityError> {
        use crate::identity::keys;
        use crate::identity::oidc::{CodeChallengeMethod, StoredPushedAuthorizationRequest};

        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != crate::identity::types::RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }

        let (
            effective_redirect_uri,
            effective_scope,
            effective_state,
            effective_resource,
            effective_response_type,
            effective_code_challenge,
            effective_code_challenge_method,
            effective_nonce,
            effective_response_mode,
            effective_prompt,
            effective_organization,
        ) = if let Some(ref jar_jwt) = request.request {
            let jar = self.verify_jar(realm_id, &request.client_id, jar_jwt)?;
            let ccm = jar.code_challenge_method.as_deref().and_then(|m| {
                if m == "S256" {
                    Some(CodeChallengeMethod::S256)
                } else {
                    None
                }
            });
            (
                jar.redirect_uri
                    .unwrap_or_else(|| request.redirect_uri.clone()),
                jar.scope.unwrap_or_else(|| request.scope.clone()),
                jar.state.unwrap_or_else(|| request.state.clone()),
                jar.resource.or_else(|| request.resource.clone()),
                jar.response_type
                    .unwrap_or_else(|| request.response_type.clone()),
                jar.code_challenge
                    .or_else(|| request.code_challenge.clone()),
                ccm.or_else(|| request.code_challenge_method.clone()),
                jar.nonce.or_else(|| request.nonce.clone()),
                jar.response_mode.or_else(|| request.response_mode.clone()),
                jar.prompt.or_else(|| request.prompt.clone()),
                jar.organization.or_else(|| request.organization.clone()),
            )
        } else {
            (
                request.redirect_uri.clone(),
                request.scope.clone(),
                request.state.clone(),
                request.resource.clone(),
                request.response_type.clone(),
                request.code_challenge.clone(),
                request.code_challenge_method.clone(),
                request.nonce.clone(),
                request.response_mode.clone(),
                request.prompt.clone(),
                request.organization.clone(),
            )
        };

        if effective_response_type != "code" {
            return Err(IdentityError::InvalidInput {
                reason: "response_type must be 'code'".to_string(),
            });
        }
        if effective_state.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "state must not be empty".to_string(),
            });
        }

        let client = self
            .get_client(realm_id, &request.client_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        Self::refuse_inactive_client(&client)?;

        if !client.redirect_uris().contains(&effective_redirect_uri) {
            return Err(IdentityError::InvalidRedirectUri);
        }

        if effective_code_challenge.is_none() && client.pkce_required() {
            return Err(IdentityError::InvalidInput {
                reason: "PKCE is required (code_challenge with S256 must be supplied)".to_string(),
            });
        }
        if effective_code_challenge.is_some()
            && !matches!(
                effective_code_challenge_method,
                Some(CodeChallengeMethod::S256)
            )
        {
            return Err(IdentityError::InvalidInput {
                reason: "code_challenge requires code_challenge_method=S256".to_string(),
            });
        }

        let effective_resource = effective_resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?
            .map(|r| r.as_str().to_string());

        let now = self.clock.now();
        let ttl_secs: i64 = 90;
        let expires_at = now.add_micros(ttl_secs * 1_000_000);
        let request_uri_id = crate::core::random_secret_hex();

        let stored = StoredPushedAuthorizationRequest {
            request_uri_id: request_uri_id.clone(),
            client_id: request.client_id.clone(),
            redirect_uri: effective_redirect_uri,
            scope: effective_scope,
            state: effective_state,
            resource: effective_resource,
            response_type: effective_response_type,
            code_challenge: effective_code_challenge,
            code_challenge_method: effective_code_challenge_method,
            nonce: effective_nonce,
            response_mode: effective_response_mode,
            prompt: effective_prompt.filter(|p| !p.is_empty()),
            organization: effective_organization.filter(|o| !o.is_empty()),
            created_at: now,
            expires_at,
        };

        let key = keys::encode_par_request(&request_uri_id);
        let value = serde_json::to_vec(&stored).map_err(|e| IdentityError::Internal {
            reason: format!("failed to serialize PAR request: {e}"),
        })?;
        self.storage
            .put(realm_id, &key, &value)
            .map_err(Self::storage_err)?;

        Ok(crate::identity::oidc::PushedAuthorizationResponse {
            request_uri: format!("urn:ietf:params:oauth:request_uri:{request_uri_id}"),
            expires_in: ttl_secs,
        })
    }

    pub(super) fn consume_par_inner(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
    ) -> Result<crate::identity::oidc::StoredPushedAuthorizationRequest, IdentityError> {
        use crate::identity::keys;

        const URN_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
        let request_uri_id = request_uri
            .strip_prefix(URN_PREFIX)
            .ok_or(IdentityError::InvalidPushedAuthorizationRequest)?;

        let key = keys::encode_par_request(request_uri_id);
        let lock = self.code_exchange_lock(&format!("par:{request_uri_id}"));
        // INVARIANT: guard held only across the sync read-check-claim below; no .await in scope.
        let _consume_guard = lock.lock().expect("code_exchange_lock poisoned");
        let raw = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidPushedAuthorizationRequest)?;

        let stored: crate::identity::oidc::StoredPushedAuthorizationRequest =
            serde_json::from_slice(&raw).map_err(|e| IdentityError::Internal {
                reason: format!("failed to deserialize PAR request: {e}"),
            })?;

        let now = self.clock.now();
        if now >= stored.expires_at {
            return Err(IdentityError::InvalidPushedAuthorizationRequest);
        }
        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_par(request_uri_id),
            stored.expires_at,
        )? {
            return Err(IdentityError::InvalidPushedAuthorizationRequest);
        }

        Ok(stored)
    }

    fn audit_token_reference(claims: &TokenClaims, token: &str) -> String {
        if let Some(jti) = claims.jti.as_deref().filter(|j| !j.is_empty()) {
            return format!("jti:{jti}");
        }
        use sha2::{Digest, Sha256};
        let digest = hex::encode(Sha256::digest(token.as_bytes()));
        format!("sha256:{}", digest.get(..16).unwrap_or(digest.as_str()))
    }

    fn token_issued_to_client(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        client: &crate::core::ClientId,
    ) -> Result<bool, IdentityError> {
        if let Some(act) = claims.act.as_ref() {
            return Ok(parse_issued_client_id(&act.sub).as_ref() == Some(client));
        }
        if let Some(azp) = claims.azp.as_deref() {
            return Ok(parse_issued_client_id(azp).as_ref() == Some(client));
        }
        if let Some(ref fid) = claims.fid {
            let family_key = keys::encode_grant_family(fid);
            let Some(bytes) = self
                .storage
                .get(realm_id, &family_key)
                .map_err(Self::storage_err)?
            else {
                return Ok(false);
            };
            let family: StoredGrantFamily =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            return Ok(family.client_id.as_ref() == Some(client));
        }
        if claims.sid == "none" {
            return Ok(crate::core::TokenSubject::parse(&claims.sub)
                == Some(crate::core::TokenSubject::Client(client.clone())));
        }
        Ok(false)
    }

    pub(super) fn revoke_token_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenRevocationRequest,
    ) -> Result<(), IdentityError> {
        let Ok(claims) = self.verify_realm_issued_id_token(realm_id, &request.token) else {
            return Ok(());
        };

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Ok(());
        }

        if let Some(revoking) = request.revoking_client_id.as_ref() {
            if !self.token_issued_to_client(realm_id, &claims, revoking)? {
                tracing::debug!(
                    realm_id = %realm_id,
                    "revocation ignored: token was not issued to the revoking client"
                );
                return Ok(());
            }
        }

        match claims.token_type.as_str() {
            "access" | "id_token" => {
                if claims.sid != "none" && claims.act.is_none() {
                    let sid_str = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
                    if let Ok(uuid) = uuid::Uuid::parse_str(sid_str) {
                        let session_id = SessionId::new(uuid);
                        match self.revoke_session(realm_id, &session_id) {
                            Ok(()) | Err(IdentityError::SessionNotFound) => {}
                            Err(e) => return Err(e),
                        }
                    }
                } else if let Some(ref jti) = claims.jti {
                    let jti_key = keys::encode_revoked_jti(jti);
                    self.storage
                        .put(realm_id, &jti_key, &claims.exp.to_le_bytes())
                        .map_err(Self::storage_err)?;
                    self.insert_revoked_jti_cache(realm_id, jti, claims.exp);
                }
            }
            "refresh" => {
                if let Some(ref fid) = claims.fid {
                    let family_key = keys::encode_grant_family(fid);
                    let lock = self.grant_family_lock(realm_id, fid);
                    // INVARIANT: guard held only across the sync re-read + revoke-write; no .await in scope.
                    let _guard = lock.lock().map_err(|_| IdentityError::Internal {
                        reason: "grant family lock poisoned".to_string(),
                    })?;
                    if let Some(family_bytes) = self
                        .storage
                        .get(realm_id, &family_key)
                        .map_err(Self::storage_err)?
                    {
                        let mut family: StoredGrantFamily = serde_json::from_slice(&family_bytes)
                            .map_err(|e| {
                            IdentityError::Serialization {
                                reason: e.to_string(),
                            }
                        })?;
                        self.mark_grant_family_revoked(realm_id, &family)?;
                        family.revoked = true;
                        let updated = serde_json::to_vec(&family).map_err(|e| {
                            IdentityError::Serialization {
                                reason: e.to_string(),
                            }
                        })?;
                        self.storage
                            .put(realm_id, &family_key, &updated)
                            .map_err(Self::storage_err)?;
                    }
                }
                if claims.sid != "none" {
                    let sid_str = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
                    if let Ok(uuid) = uuid::Uuid::parse_str(sid_str) {
                        let session_id = SessionId::new(uuid);
                        match self.revoke_session(realm_id, &session_id) {
                            Ok(()) | Err(IdentityError::SessionNotFound) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            _ => {}
        }

        let token_ref = Self::audit_token_reference(&claims, &request.token);
        self.record_audit(
            realm_id,
            None,
            AuditAction::SessionRevoked,
            "token",
            &token_ref,
        )?;

        Ok(())
    }

    pub(super) fn introspect_token_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
    ) -> Result<crate::identity::oidc::IntrospectionResponse, IdentityError> {
        use crate::identity::oidc::IntrospectionResponse;

        let Ok(claims) = self.verify_token_signature_for_realm(realm_id, &request.token) else {
            return Ok(IntrospectionResponse::inactive());
        };

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Ok(IntrospectionResponse::inactive());
        }

        if claims.token_type != "access" {
            return Ok(IntrospectionResponse::inactive());
        }

        let caller_is_resource_server = match request.introspecting_client_id {
            Some(ref cid) => self.is_resource_server_for_audience(realm_id, cid, &claims)?,
            None => false,
        };

        if !claims.aud.contains(&self.config.token.audience) && !caller_is_resource_server {
            return Ok(IntrospectionResponse::inactive());
        }

        if let Some(cid) = request
            .introspecting_client_id
            .as_ref()
            .filter(|_| !caller_is_resource_server)
        {
            let issued = issued_client_id(cid);
            if let Some(token_azp) = claims.azp.as_deref() {
                if token_azp != issued && !claims.aud.contains(issued.as_str()) {
                    return Ok(IntrospectionResponse::inactive());
                }
            } else if claims.sid == "none" {
                let own = crate::core::TokenSubject::parse(&claims.sub)
                    == Some(crate::core::TokenSubject::Client(cid.clone()));
                if !own && !claims.aud.contains(issued.as_str()) {
                    return Ok(IntrospectionResponse::inactive());
                }
            } else if !claims.aud.contains(issued.as_str())
                && !self.may_introspect_unbound_user_token(realm_id, cid, &claims)?
            {
                return Ok(IntrospectionResponse::inactive());
            }
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Ok(IntrospectionResponse::inactive());
        }
        if claims.iat > now_secs + CLOCK_SKEW_SECS {
            return Ok(IntrospectionResponse::inactive());
        }
        if claims.iat > claims.exp {
            return Ok(IntrospectionResponse::inactive());
        }
        if let Some(nbf) = claims.nbf {
            if now_secs < nbf - CLOCK_SKEW_SECS {
                return Ok(IntrospectionResponse::inactive());
            }
        }

        if self.is_token_jti_revoked(realm_id, &claims) {
            return Ok(IntrospectionResponse::inactive());
        }
        if self.is_audience_cut_off(realm_id, &claims) {
            return Ok(IntrospectionResponse::inactive());
        }
        if claims.sid != "none" {
            let sid_str = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
            if let Ok(uuid) = uuid::Uuid::parse_str(sid_str) {
                let session_id = SessionId::new(uuid);
                if self.get_session(realm_id, &session_id)?.is_none() {
                    return Ok(IntrospectionResponse::inactive());
                }
            }
        }

        use crate::identity::oidc::AccessTokenAuthorization;
        let authz_mode = request
            .introspecting_client_id
            .as_ref()
            .and_then(|cid| self.get_client(realm_id, cid).ok().flatten())
            .map(|c| c.access_token_authorization())
            .unwrap_or(AccessTokenAuthorization::Embedded);

        let live = if authz_mode == AccessTokenAuthorization::Embedded {
            crate::identity::oidc::LiveTokenAuthority::default()
        } else {
            let org_id: Option<crate::core::OrganizationId> = self.active_org_context(
                realm_id,
                claims.oid.as_deref().and_then(|o| {
                    uuid::Uuid::parse_str(o.strip_prefix("org_").unwrap_or(o))
                        .ok()
                        .map(crate::core::OrganizationId::new)
                }),
            );
            self.live_token_authority_inner(realm_id, &claims, org_id.as_ref(), None)
                .unwrap_or_default()
        };

        let introspected_client = token_client_for_introspection(&claims);
        Ok(IntrospectionResponse {
            active: true,
            scope: claims.scope,
            client_id: introspected_client,
            sub: Some(claims.sub),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            nbf: claims.nbf,
            token_type: Some(claims.token_type),
            iss: Some(claims.iss),
            aud: Some(claims.aud.base().to_string()),
            mode: Some(authz_mode),
            permissions: live.permissions,
            roles: live.roles,
            groups: live.groups,
        })
    }

    fn is_resource_server_for_audience(
        &self,
        realm_id: &RealmId,
        caller: &ClientId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let named: &[String] = match &claims.aud {
            Audience::Single(a) => std::slice::from_ref(a),
            Audience::Multi(list) => list,
        };
        for aud in named {
            if *aud == self.config.token.audience {
                continue;
            }
            let Ok(canonical) = Uri::try_from(aud.clone()) else {
                continue;
            };
            let Some(id_bytes) = self
                .storage
                .get(
                    realm_id,
                    &keys::encode_resource_server_uri_index(canonical.as_str()),
                )
                .map_err(Self::storage_err)?
            else {
                continue;
            };
            let Ok(id) = uuid::Uuid::from_slice(&id_bytes) else {
                continue;
            };
            let Some(bytes) = self
                .storage
                .get(
                    realm_id,
                    &keys::encode_resource_server_id(&crate::core::ResourceServerId::new(id)),
                )
                .map_err(Self::storage_err)?
            else {
                continue;
            };
            let resource: crate::identity::ProtectedResource = serde_json::from_slice(&bytes)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if resource.introspection_client_id.as_ref() == Some(caller) {
                return Ok(self
                    .get_client(realm_id, caller)?
                    .is_some_and(|c| Self::refuse_inactive_client(&c).is_ok()));
            }
        }
        Ok(false)
    }

    fn may_introspect_unbound_user_token(
        &self,
        realm_id: &RealmId,
        caller: &ClientId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        use crate::identity::oidc::AccessTokenAuthorization;
        let Some(client) = self.get_client(realm_id, caller)? else {
            return Ok(false);
        };
        if Self::refuse_inactive_client(&client).is_err() {
            return Ok(false);
        }
        if client.access_token_authorization() != AccessTokenAuthorization::Embedded {
            return Ok(true);
        }
        if let Some(act) = claims.act.as_ref() {
            if parse_issued_client_id(&act.sub).as_ref() == Some(caller) {
                return Ok(true);
            }
        }
        let Some(fid) = claims.fid.as_deref() else {
            return Ok(false);
        };
        let Some(bytes) = self
            .storage
            .get(realm_id, &keys::encode_grant_family(fid))
            .map_err(Self::storage_err)?
        else {
            return Ok(false);
        };
        let family: StoredGrantFamily =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(family.client_id.as_ref() == Some(caller))
    }

    pub(super) fn decide_token_permission_inner(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DecidePermissionRequest,
    ) -> Result<crate::identity::oidc::DecidePermissionResponse, IdentityError> {
        use crate::identity::oidc::DecidePermissionResponse;
        const DENY: DecidePermissionResponse = DecidePermissionResponse { allowed: false };

        let Ok(claims) = self.validate_token(realm_id, &request.token) else {
            return Ok(DENY);
        };

        if let Some(resource) = request.resource.as_deref() {
            let Ok(resource) = Uri::try_from(resource.to_string()) else {
                return Ok(DENY);
            };
            if !claims.aud.contains(resource.as_str()) {
                return Ok(DENY);
            }
        }

        let Ok(permission) = crate::rbac::Permission::new(&request.permission) else {
            return Ok(DENY);
        };

        let parse_org = |o: &str| {
            uuid::Uuid::parse_str(o.strip_prefix("org_").unwrap_or(o))
                .ok()
                .map(crate::core::OrganizationId::new)
        };
        let token_org = claims.oid.as_deref().and_then(parse_org);
        if let Some(requested) = request.organization_id.as_deref() {
            let requested = parse_org(requested);
            if requested.is_none() || requested != token_org {
                return Ok(DENY);
            }
        }
        let org_id = self.active_org_context(realm_id, token_org);

        let Ok(authority) =
            self.live_token_authority_inner(realm_id, &claims, org_id.as_ref(), None)
        else {
            return Ok(DENY);
        };
        Ok(DecidePermissionResponse {
            allowed: authority
                .permissions
                .iter()
                .any(|p| p.as_str() == permission.as_str()),
        })
    }

    pub(super) fn live_token_authority_inner(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<crate::identity::oidc::LiveTokenAuthority, IdentityError> {
        use crate::identity::oidc::LiveTokenAuthority;

        let rbac_err = |e: RbacError| match e {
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
        };

        let Ok(user_id) = Self::parse_user_id_claim(claims) else {
            return Ok(LiveTokenAuthority::default());
        };
        let Some(user) = self.get_user(realm_id, &user_id)? else {
            return Ok(LiveTokenAuthority::default());
        };

        let issued_to = match claims.client_id() {
            None => None,
            Some(raw) => {
                let Some(client_id) = parse_issued_client_id(raw) else {
                    return Ok(LiveTokenAuthority::default());
                };
                match self.get_client(realm_id, &client_id)? {
                    Some(client) => Some(client),
                    None => return Ok(LiveTokenAuthority::default()),
                }
            }
        };
        let sentinel = OAuthClient::new(
            ClientId::generate(),
            "session".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let client = issued_to.as_ref().unwrap_or(&sentinel);

        let token_scopes = super::scope_grant::scope_list(claims.scope.as_deref());
        let token_resource = claims
            .aud
            .resource()
            .and_then(|r| Uri::try_from(r.to_string()).ok());
        let mut resolved = match self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: Some(&user_id),
                client: issued_to.as_ref(),
                requested: &token_scopes,
                resource: token_resource.as_ref(),
                org_id,
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: self.grant_family_narrowed(realm_id, claims.fid.as_deref()),
                issuing: true,
            },
        ) {
            Ok(resolved) => resolved,
            Err(IdentityError::InvalidGrant { .. }) => return Ok(LiveTokenAuthority::default()),
            Err(e) => return Err(e),
        };
        if let Some(narrow) = narrow_scope {
            let admitted: BTreeSet<crate::rbac::Permission> = self
                .rbac
                .resolve_permissions(&user_id, realm_id, org_id, Some(narrow))
                .map_err(rbac_err)?
                .permissions
                .into_iter()
                .collect();
            resolved.permissions.retain(|p| admitted.contains(p));
        }

        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();
        let (mut roles, mut groups, mut permissions, _custom) = self.apply_claim_profile(
            realm_id,
            &user,
            client,
            &resolved,
            &granted_scopes,
            claims.oid.as_deref(),
            ClaimTarget::AccessToken,
        );

        if claims.act.is_some() {
            permissions.retain(|p| claims.permissions.contains(p));
            roles.clear();
            groups.clear();
        }

        Ok(LiveTokenAuthority {
            roles,
            groups,
            permissions,
        })
    }

    pub(super) fn role_requires_mfa(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        config: &crate::identity::RealmConfig,
    ) -> Result<bool, IdentityError> {
        let required_roles = config.mfa_required_roles.as_deref().unwrap_or_default();
        if required_roles.is_empty() {
            return Ok(false);
        }
        let rbac_err = |e: RbacError| IdentityError::Internal {
            reason: format!("rbac lookup failed: {e}"),
        };
        for assignment in self
            .rbac
            .list_user_assignments(realm_id, user_id)
            .map_err(rbac_err)?
        {
            let role = self
                .rbac
                .get_role(realm_id, &assignment.role_id)
                .map_err(rbac_err)?;
            if role.is_some_and(|r| required_roles.iter().any(|req| req == &r.name)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn userinfo_client(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        let named: Option<ClientId> = if let Some(raw) = claims.client_id() {
            Some(parse_issued_client_id(raw).ok_or(IdentityError::InvalidToken)?)
        } else if let Some(fid) = claims.fid.as_deref() {
            self.storage
                .get(realm_id, &keys::encode_grant_family(fid))
                .map_err(Self::storage_err)?
                .and_then(|bytes| serde_json::from_slice::<StoredGrantFamily>(&bytes).ok())
                .and_then(|family| family.client_id)
        } else {
            None
        };
        let Some(client_id) = named else {
            return Ok(None);
        };
        if let Some(client) = self.get_client(realm_id, &client_id)? {
            return Ok(Some(client));
        }
        let mut orphan = OAuthClient::new(
            client_id,
            "unknown".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        orphan.set_trust_level(crate::identity::ClientTrustLevel::ThirdParty);
        Ok(Some(orphan))
    }

    pub(super) fn userinfo_inner(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<crate::identity::oidc::UserInfoResponse, IdentityError> {
        let claims = self.validate_token(realm_id, access_token)?;

        if claims.token_type != "access" {
            return Err(IdentityError::InvalidToken);
        }

        let user_id = Self::parse_user_id_claim(&claims)?;

        let user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let scope_set: BTreeSet<String> = claims
            .scope
            .as_deref()
            .unwrap_or("openid")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let client = self.userinfo_client(realm_id, &claims)?;
        let empty_client = OAuthClient::new(
            ClientId::generate(),
            "userinfo".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let resolved = self
            .rbac
            .resolve_permissions(&user_id, realm_id, None, None)
            .map_err(|e| match e {
                RbacError::TokenSizeExceeded {
                    limit,
                    limit_value,
                    actual,
                } => IdentityError::TokenTooLarge {
                    limit: format!("userinfo_{limit}"),
                    limit_value,
                    actual,
                },
                e => IdentityError::Internal {
                    reason: format!("rbac resolve failed: {e}"),
                },
            })?;
        let (_roles, _groups, _permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            client.as_ref().unwrap_or(&empty_client),
            &resolved,
            &scope_set,
            claims.oid.as_deref(),
            ClaimTarget::UserInfo,
        );

        let email = custom
            .get("email")
            .and_then(|value| value.as_str().map(str::to_string));
        let email_verified = email.as_ref().map(|_| user.email_verified());
        Ok(crate::identity::oidc::UserInfoResponse {
            sub: claims.sub.clone(),
            email,
            email_verified,
            name: custom
                .get("name")
                .and_then(|value| value.as_str().map(str::to_string)),
            custom: custom
                .into_iter()
                .filter(|(key, _)| key != "email" && key != "name")
                .collect(),
        })
    }

    pub(super) fn verify_presented_client_secret(
        stored_hash: Option<&str>,
        presented: &str,
    ) -> Result<bool, IdentityError> {
        match stored_hash {
            Some(hash) if credentials::is_fast_client_secret_hash(hash) => {
                credentials::verify_client_secret(presented.as_bytes(), hash)
            }
            Some(hash) => {
                match crate::identity::client_auth::scoped_argon2_verification(
                    hash,
                    presented.as_bytes(),
                ) {
                    crate::identity::client_auth::ScopedArgon2::Verified(matched) => {
                        return Ok(matched)
                    }
                    crate::identity::client_auth::ScopedArgon2::Redispatch => {
                        return Err(IdentityError::KdfOverloaded {
                            retry_after: std::time::Duration::from_secs(1),
                        })
                    }
                    crate::identity::client_auth::ScopedArgon2::NotScoped => {}
                }
                let secret = zeroize::Zeroizing::new(presented.as_bytes().to_vec());
                let hash = hash.to_string();
                match crate::identity::gate()
                    .try_run_inline(move || credentials::verify_raw_secret(&secret, &hash))
                {
                    Ok(verified) => verified,
                    Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
                        Err(IdentityError::KdfOverloaded { retry_after })
                    }
                    Err(e) => Err(IdentityError::Internal {
                        reason: format!("client secret verification failed: {e}"),
                    }),
                }
            }
            None => {
                credentials::verify_dummy_client_secret(presented.as_bytes());
                Ok(false)
            }
        }
    }

    pub(super) fn list_clients_inner(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<OAuthClient>, IdentityError> {
        let prefix = keys::oauth_client_scan_prefix();
        let (entries, total) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let client: OAuthClient =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(client);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    pub(super) fn get_client_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;

        match bytes {
            Some(data) => {
                let client: OAuthClient =
                    serde_json::from_slice(&data).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(client))
            }
            None => Ok(None),
        }
    }

    pub(super) fn refuse_inactive_client(client: &OAuthClient) -> Result<(), IdentityError> {
        if client.status() == ApplicationStatus::Active {
            Ok(())
        } else {
            Err(IdentityError::InvalidClient)
        }
    }

    pub(super) fn require_dpop_for_bound_client(
        client: Option<&OAuthClient>,
        dpop_jkt: Option<&str>,
    ) -> Result<(), IdentityError> {
        if dpop_jkt.is_none() && client.is_some_and(OAuthClient::dpop_bound_access_tokens) {
            return Err(IdentityError::InvalidDPopProof {
                reason: "this client requires DPoP-bound tokens \
                         (dpop_bound_access_tokens); send a DPoP proof"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn require_token_exchange_client(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
    ) -> Result<(), IdentityError> {
        const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
        let client = self
            .get_client(realm_id, client_id)?
            .ok_or(IdentityError::InvalidClient)?;
        Self::refuse_inactive_client(&client)?;
        if client.is_public() {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "token exchange requires a confidential client".to_string(),
                oauth_error: "unauthorized_client",
            });
        }
        if !client
            .grant_types()
            .iter()
            .any(|g| g == TOKEN_EXCHANGE_GRANT)
        {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "client is not registered for the token-exchange grant".to_string(),
                oauth_error: "unauthorized_client",
            });
        }
        Ok(())
    }

    pub(super) fn validate_protected_resource_request(
        request: &crate::identity::types::RegisterProtectedResourceRequest,
    ) -> Result<Uri, IdentityError> {
        if request.resource_uri.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "resource_uri must not be empty".to_string(),
            });
        }
        let canonical = Uri::try_from(request.resource_uri.clone())
            .ok()
            .filter(|_| request.resource_uri == request.resource_uri.trim())
            .ok_or_else(|| IdentityError::InvalidInput {
                reason: "resource_uri must be an absolute URI with a scheme and host, no \
                         userinfo, no fragment and no surrounding whitespace"
                    .to_string(),
            })?;
        crate::identity::mcp::validate_mcp_scope_vocabulary(&request.scopes)
            .map_err(|reason| IdentityError::InvalidInput { reason })?;
        Ok(canonical)
    }

    pub(super) fn require_grant_resource(
        &self,
        realm_id: &RealmId,
        requested: Option<&str>,
        granted: Option<&Uri>,
    ) -> Result<(), IdentityError> {
        let Some(requested) = requested else {
            return Ok(());
        };
        let canonical = self.resolve_authorization_resource(realm_id, requested)?;
        if granted.is_some_and(|g| g.as_str() == canonical.as_str()) {
            Ok(())
        } else {
            Err(IdentityError::InvalidTarget {
                reason: "the token request names a resource the grant does not hold".to_string(),
            })
        }
    }

    pub(super) fn resolve_authorization_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<Uri, IdentityError> {
        let canonical =
            Uri::try_from(resource.to_string()).map_err(|reason| IdentityError::InvalidTarget {
                reason: format!("not a resource indicator: {reason}"),
            })?;
        let registered = self
            .storage
            .get(
                realm_id,
                &keys::encode_resource_server_uri_index(canonical.as_str()),
            )
            .map_err(Self::storage_err)?
            .is_some();
        if registered {
            Ok(canonical)
        } else {
            Err(IdentityError::InvalidTarget {
                reason: "not a registered protected resource".to_string(),
            })
        }
    }

    pub(super) fn resolve_exchange_target(
        &self,
        realm_id: &RealmId,
        subject_aud: &Audience,
        target: &str,
    ) -> Result<String, IdentityError> {
        let rejected = || IdentityError::TokenExchangeRejected {
            reason: "audience/resource is not a registered protected resource".to_string(),
            oauth_error: "invalid_target",
        };
        if subject_aud.contains(target) {
            return Ok(target.to_string());
        }
        let canonical = Uri::try_from(target.to_string()).map_err(|_| rejected())?;
        if subject_aud.contains(canonical.as_str()) {
            return Ok(canonical.as_str().to_string());
        }
        let registered = self
            .storage
            .get(
                realm_id,
                &keys::encode_resource_server_uri_index(canonical.as_str()),
            )
            .map_err(Self::storage_err)?
            .is_some();
        if registered {
            Ok(canonical.as_str().to_string())
        } else {
            Err(rejected())
        }
    }

    pub(super) fn authenticate_client_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        let client = self.get_client(realm_id, client_id)?;

        let archived = client
            .as_ref()
            .is_some_and(|c| Self::refuse_inactive_client(c).is_err());

        let Some(secret) = client_secret else {
            return match client.as_ref() {
                Some(c) if c.is_public() && !archived => Ok(()),
                _ => Err(IdentityError::InvalidClientSecret),
            };
        };

        let stored_hash = client.as_ref().and_then(OAuthClient::client_secret_hash);
        let is_public = client.as_ref().is_some_and(OAuthClient::is_public);
        let matched = Self::verify_presented_client_secret(stored_hash, secret)?;
        if archived {
            return Err(IdentityError::InvalidClientSecret);
        }
        if is_public {
            return Ok(());
        }
        if !matched {
            return Err(IdentityError::InvalidClientSecret);
        }
        Ok(())
    }

    pub(super) fn authenticate_confidential_client_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        let client = self.get_client(realm_id, client_id)?;
        let Some(secret) = client_secret else {
            return Err(IdentityError::InvalidClientSecret);
        };
        let stored_hash = client.as_ref().and_then(OAuthClient::client_secret_hash);
        let matched = Self::verify_presented_client_secret(stored_hash, secret)?;
        let archived = client
            .as_ref()
            .is_some_and(|c| Self::refuse_inactive_client(c).is_err());
        if stored_hash.is_none() || !matched || archived {
            return Err(IdentityError::InvalidClientSecret);
        }
        Ok(())
    }

    pub(super) fn check_client_jwks(jwks: &str) -> Result<(), IdentityError> {
        super::client_jwks::validate_client_jwks(jwks).map_err(|reason| {
            IdentityError::InvalidInput {
                reason: format!("invalid jwks: {reason}"),
            }
        })
    }

    pub(super) fn check_require_pkce(client: &OAuthClient) -> Result<(), IdentityError> {
        if !client.require_pkce() && client.is_public() {
            return Err(IdentityError::InvalidInput {
                reason: "require_pkce: false is allowed only for a confidential client \
                         (a client secret or private_key_jwt)"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn check_assertion_public_key(key: &str) -> Result<(), IdentityError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|_| IdentityError::InvalidInput {
                reason: "assertion_public_key must be base64url-encoded".to_string(),
            })?;
        if decoded.len() != 32 {
            return Err(IdentityError::InvalidInput {
                reason: "assertion_public_key must be a 32-byte Ed25519 public key".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn update_client_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &crate::identity::oidc::UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ClientNotFound)?;

        let mut client: OAuthClient =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if let Some(name) = &request.client_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "client_name cannot be empty".to_string(),
                });
            }
            client.set_client_name(trimmed.to_string());
        }
        if let Some(uris) = &request.redirect_uris {
            if uris.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "redirect_uris cannot be empty".to_string(),
                });
            }
            for uri in uris {
                if uri.trim().is_empty() {
                    return Err(IdentityError::InvalidInput {
                        reason: "redirect URIs must not be empty".to_string(),
                    });
                }
                validation::validate_redirect_uri(uri)?;
            }
            client.set_redirect_uris(uris.clone());
        }
        if let Some(grant_types) = &request.grant_types {
            if grant_types.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "grant_types cannot be empty".to_string(),
                });
            }
            refuse_password_grant(grant_types)?;
            client.set_grant_types(grant_types.clone());
        }
        if let Some(require) = request.require_consent {
            client.set_require_consent(require);
        }
        if let Some(logo) = &request.client_logo_url {
            client.set_client_logo_url(logo.clone());
        }
        if let Some(slug) = &request.slug {
            client.set_slug(slug.clone());
        }
        if let Some(trust_level) = request.trust_level {
            client.set_trust_level(trust_level);
            client
                .set_require_consent(trust_level == crate::identity::ClientTrustLevel::ThirdParty);
        }
        if let Some(declared_scopes) = &request.declared_scopes {
            client.set_declared_scopes(declared_scopes.clone());
        }
        if let Some(consent_spans_orgs) = request.consent_spans_orgs {
            client.set_consent_spans_orgs(consent_spans_orgs);
        }
        if let Some(uri) = &request.backchannel_logout_uri {
            if let Some(value) = uri {
                validation::validate_logout_uri("backchannel_logout_uri", value, false)?;
            }
            client.set_backchannel_logout_uri(uri.clone());
        }
        if let Some(uri) = &request.frontchannel_logout_uri {
            if let Some(value) = uri {
                validation::validate_logout_uri("frontchannel_logout_uri", value, true)?;
            }
            client.set_frontchannel_logout_uri(uri.clone());
        }
        if let Some(uris) = &request.post_logout_redirect_uris {
            client.set_post_logout_redirect_uris(uris.clone());
        }
        let archiving = request
            .status
            .is_some_and(|s| s != ApplicationStatus::Active)
            && client.status() == ApplicationStatus::Active;
        if let Some(status) = request.status {
            client.set_status(status);
        }
        if let Some(pk) = &request.assertion_public_key {
            if let Some(key_str) = pk {
                Self::check_assertion_public_key(key_str)?;
            }
            client.set_assertion_public_key(pk.clone());
        }
        if let Some(mode) = request.access_token_authorization {
            client.set_access_token_authorization(mode);
        }
        if let Some(jwks) = &request.jwks {
            if let Some(jwks) = jwks.as_deref() {
                Self::check_client_jwks(jwks)?;
            }
            client.set_jwks(jwks.clone());
        }
        if let Some(required) = request.dpop_bound_access_tokens {
            client.set_dpop_bound_access_tokens(required);
        }
        if let Some(mfa_req) = request.mfa_required {
            client.set_mfa_required(mfa_req.into());
        }
        if let Some(cors) = &request.cors_origins {
            client.set_cors_origins(cors.clone());
        }
        if let Some(require_pkce) = request.require_pkce {
            client.set_require_pkce(require_pkce);
        }
        Self::check_require_pkce(&client)?;
        if let Some(alg) = request.id_token_signed_response_alg.as_deref() {
            client.set_id_token_signed_response_alg(
                self.resolve_client_id_token_alg(realm_id, Some(alg))?,
            );
        }

        let updated_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;
        if archiving {
            self.revoke_client_grants(realm_id, client_id)?;
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientUpdated,
            "client",
            &client_id.as_uuid().to_string(),
        )?;

        Ok(client)
    }

    pub(super) fn regenerate_client_secret_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ClientNotFound)?;

        let mut client: OAuthClient =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if !client.is_confidential() {
            return Err(IdentityError::InvalidInput {
                reason: "cannot regenerate secret for a public client".to_string(),
            });
        }
        let secret = crate::identity::oidc::GeneratedClientSecret::generate();
        client.set_client_secret_hash(credentials::hash_generated_client_secret(&secret));

        let updated_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientUpdated,
            "client",
            &client_id.as_uuid().to_string(),
        )?;

        Ok(secret.expose().to_string())
    }

    pub(super) fn delete_client_inner(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        self.storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ClientNotFound)?;

        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;

        let consent_prefix = keys::oauth_consent_scan_prefix();
        let consent_end = keys::prefix_end(&consent_prefix);
        let consent_entries = self
            .storage
            .scan(realm_id, &consent_prefix, &consent_end)
            .map_err(Self::storage_err)?;
        let client_uuid_str = client_id.as_uuid().to_string();
        for entry in &consent_entries {
            if let Ok(key_str) = std::str::from_utf8(&entry.key) {
                if key_str.split(':').nth(3) == Some(client_uuid_str.as_str()) {
                    self.storage
                        .delete(realm_id, &entry.key)
                        .map_err(Self::storage_err)?;
                }
            }
        }

        self.revoke_client_grants(realm_id, client_id)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientDeleted,
            "client",
            &client_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn client_token_cutoff_id(client_id: &crate::core::ClientId) -> String {
        format!("{CLIENT_TOKEN_CUTOFF_PREFIX}{}", client_id.as_uuid())
    }

    pub(super) fn revoke_client_grants(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let cutoff_exp = now_secs.saturating_add(self.config.token.access_token_ttl_secs);
        let cutoff_id = Self::client_token_cutoff_id(client_id);
        self.storage
            .put(
                realm_id,
                &keys::encode_revoked_jti(&cutoff_id),
                &cutoff_exp.to_le_bytes(),
            )
            .map_err(Self::storage_err)?;
        self.insert_revoked_jti_cache(realm_id, &cutoff_id, cutoff_exp);

        self.revoke_grant_families_where(realm_id, |family| {
            family.client_id.as_ref() == Some(client_id)
        })
    }

    pub(super) fn revoke_grant_families_where(
        &self,
        realm_id: &RealmId,
        matches: impl Fn(&StoredGrantFamily) -> bool,
    ) -> Result<(), IdentityError> {
        let family_prefix = keys::grant_family_scan_prefix();
        let family_end = keys::prefix_end(&family_prefix);
        let family_entries = self
            .storage
            .scan(realm_id, &family_prefix, &family_end)
            .map_err(Self::storage_err)?;
        for entry in &family_entries {
            let listed: StoredGrantFamily =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if !matches(&listed) {
                continue;
            }
            let lock = self.grant_family_lock(realm_id, &listed.family_id);
            // INVARIANT: guard held only across the sync re-read + revoke-write window; no .await in scope.
            let _guard = lock.lock().expect("grant family lock poisoned");
            let Some(bytes) = self
                .storage
                .get(realm_id, &entry.key)
                .map_err(Self::storage_err)?
            else {
                continue;
            };
            let mut family: StoredGrantFamily =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if self.grant_family_is_revoked(realm_id, &family)? {
                continue;
            }
            self.mark_grant_family_revoked(realm_id, &family)?;
            family.revoked = true;
            let updated =
                serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            self.storage
                .put(realm_id, &entry.key, &updated)
                .map_err(Self::storage_err)?;
        }
        Ok(())
    }

    pub(super) fn audience_token_cutoff_id(aud: &str) -> String {
        let mut hex = [0u8; AUDIENCE_CUTOFF_HASH_HEX_LEN];
        audience_cutoff_hash_hex(aud, &mut hex);
        let mut id = String::with_capacity(AUDIENCE_TOKEN_CUTOFF_PREFIX.len() + hex.len());
        id.push_str(AUDIENCE_TOKEN_CUTOFF_PREFIX);
        // INVARIANT: `audience_cutoff_hash_hex` writes only ASCII hex digits.
        id.push_str(std::str::from_utf8(&hex).unwrap_or_default());
        id
    }

    pub(super) fn revoke_resource_tokens(
        &self,
        realm_id: &RealmId,
        resource_uri: &Uri,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let (realm_access_ttl, _) = self.effective_token_ttl_secs(realm_id);
        let ttl = realm_access_ttl.max(self.config.token.access_token_ttl_secs);
        let cutoff_exp = now_secs.saturating_add(ttl);
        let cutoff_id = Self::audience_token_cutoff_id(resource_uri.as_str());
        self.storage
            .put(
                realm_id,
                &keys::encode_revoked_jti(&cutoff_id),
                &cutoff_exp.to_le_bytes(),
            )
            .map_err(Self::storage_err)?;
        self.insert_revoked_jti_cache(realm_id, &cutoff_id, cutoff_exp);
        self.revoke_grant_families_where(realm_id, |family| {
            family.resources.iter().any(|r| r == resource_uri)
        })
    }

    pub(super) fn put_pending_authorization_inner(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError> {
        let ticket = crate::core::random_secret_hex();
        let key = keys::encode_pending_auth_key(&ticket);
        let bytes = serde_json::to_vec(request).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;
        Ok(ticket)
    }

    pub(super) fn get_pending_authorization_inner(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError> {
        let key = keys::encode_pending_auth_key(ticket);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let pending: PendingAuthorizationRequest =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now().as_micros() >= pending.expires_at.as_micros() {
            return Err(IdentityError::ConsentTicketExpired);
        }
        Ok(Some(pending))
    }

    pub(super) fn take_pending_authorization_inner(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError> {
        let pending: PendingAuthorizationRequest = self.take_single_use_row(
            realm_id,
            &keys::encode_pending_auth_key(ticket),
            &keys::encode_consumed_pending_auth(&Self::sha256_hex(ticket.as_bytes())),
            || IdentityError::ConsentTicketNotFound,
            |p: &PendingAuthorizationRequest| p.expires_at,
        )?;
        if self.clock.now().as_micros() >= pending.expires_at.as_micros() {
            return Err(IdentityError::ConsentTicketExpired);
        }
        Ok(pending)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn issue_authorization_code_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &ClientId,
        redirect_uri: &str,
        scope: &str,
        state: &str,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
        nonce: Option<String>,
        amr_values: Vec<String>,
        response_mode: Option<crate::identity::oidc::ResponseMode>,
        jar_request: Option<String>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        let request = AuthorizationRequest {
            organization: None,
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.to_string(),
            scope: scope.to_string(),
            state: state.to_string(),
            resource: None,
            response_type: "code".to_string(),
            user_id: user_id.clone(),
            code_challenge,
            code_challenge_method,
            nonce,
            amr_values,
            response_mode,
            request: jar_request,
        };
        self.authorize(realm_id, &request)
    }

    pub(super) fn bulk_create_users_inner(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError> {
        let count = requests.len();
        let mut results = Vec::with_capacity(count);
        for (index, request) in requests.iter().enumerate() {
            let result = match self.create_user(realm_id, request) {
                Ok(user) => BulkResult {
                    index,
                    result: Ok(user),
                },
                Err(e) => BulkResult {
                    index,
                    result: Err(e.to_string()),
                },
            };
            results.push(result);
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::BulkUsersCreated,
            "user",
            &count.to_string(),
        )?;
        Ok(results)
    }

    pub(super) fn bulk_disable_users_inner(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError> {
        let count = user_ids.len();
        let mut results = Vec::with_capacity(count);
        for (index, user_id) in user_ids.iter().enumerate() {
            let result = match self.update_user(
                realm_id,
                user_id,
                &UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                },
            ) {
                Ok(_) => BulkResult {
                    index,
                    result: Ok(()),
                },
                Err(e) => BulkResult {
                    index,
                    result: Err(e.to_string()),
                },
            };
            results.push(result);
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::BulkUsersDisabled,
            "user",
            &count.to_string(),
        )?;
        Ok(results)
    }

    fn logout_hint_client(claims: &TokenClaims) -> Option<ClientId> {
        let raw = match (&claims.azp, &claims.aud) {
            (Some(azp), _) => azp.as_str(),
            (None, Audience::Single(aud)) => aud.as_str(),
            (None, Audience::Multi(list)) if list.len() == 1 => list[0].as_str(),
            (None, Audience::Multi(_)) => return None,
        };
        parse_issued_client_id(raw)
    }

    fn link_token_session(
        &self,
        realm_id: &RealmId,
        token_session: &SessionId,
        authorizing: &SessionId,
    ) -> Result<(), IdentityError> {
        let root = self
            .session_parent(realm_id, authorizing)?
            .unwrap_or_else(|| authorizing.clone());
        self.storage
            .put(
                realm_id,
                &keys::encode_session_parent(token_session),
                root.as_uuid().to_string().as_bytes(),
            )
            .map_err(Self::storage_err)
    }

    fn session_parent(
        &self,
        realm_id: &RealmId,
        token_session: &SessionId,
    ) -> Result<Option<SessionId>, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_session_parent(token_session))
            .map_err(Self::storage_err)?;
        Ok(bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .map(SessionId::new))
    }

    pub(super) fn initiate_logout_inner(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
    ) -> Result<RpLogoutResult, IdentityError> {
        let (session_id, user_id, hint_client) = if let Some(hint) = &request.id_token_hint {
            let claims = self.verify_realm_issued_id_token(realm_id, hint)?;
            if let Some(ref client_id) = request.client_id {
                if !claims.aud.contains(issued_client_id(client_id).as_str()) {
                    return Err(IdentityError::ClientMismatch);
                }
            }
            let sid = Self::parse_session_id_claim(&claims)?.ok_or(IdentityError::InvalidToken)?;
            let uid = Self::parse_user_id_claim(&claims)?;
            (sid, uid, Self::logout_hint_client(&claims))
        } else if let Some(sid) = &request.session_id {
            let session = self
                .get_session(realm_id, sid)?
                .ok_or(IdentityError::SessionNotFound)?;
            (sid.clone(), session.user_id().clone(), None)
        } else {
            return Err(IdentityError::InvalidToken);
        };

        match self.revoke_session(realm_id, &session_id) {
            Ok(()) | Err(IdentityError::SessionNotFound) => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = self.session_parent(realm_id, &session_id)? {
            match self.revoke_session(realm_id, &parent) {
                Ok(()) | Err(IdentityError::SessionNotFound) => {}
                Err(e) => return Err(e),
            }
            self.storage
                .delete(realm_id, &keys::encode_session_parent(&session_id))
                .map_err(Self::storage_err)?;
        }

        let sfam_prefix = keys::encode_session_grant_family_prefix(&session_id);
        let sfam_end = keys::prefix_end(&sfam_prefix);

        let mut backchannel_targets: Vec<BackchannelTarget> = Vec::new();
        let mut frontchannel_targets: Vec<FrontchannelTarget> = Vec::new();

        if let Ok(entries) = self.storage.scan(realm_id, &sfam_prefix, &sfam_end) {
            let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
            let issuer = self.realm_issuer_url(realm_id);
            let now = self.clock.now();
            let iat = now.as_micros() / 1_000_000;

            let mut seen_client_ids = std::collections::HashSet::new();

            for entry in &entries {
                let family_id = match std::str::from_utf8(&entry.key[sfam_prefix.len()..]) {
                    Ok(s) if !s.is_empty() => s,
                    _ => continue,
                };

                let family_key = keys::encode_grant_family(family_id);
                let fam = match self.storage.get(realm_id, &family_key) {
                    Ok(Some(bytes)) => match serde_json::from_slice::<StoredGrantFamily>(&bytes) {
                        Ok(f) => f,
                        Err(_) => continue,
                    },
                    _ => continue,
                };

                let client_id = match fam.client_id {
                    Some(id) => id,
                    None => continue,
                };

                if !seen_client_ids.insert(client_id.clone()) {
                    continue;
                }

                let client_key = keys::encode_oauth_client(&client_id);
                let client = match self.storage.get(realm_id, &client_key) {
                    Ok(Some(bytes)) => match serde_json::from_slice::<OAuthClient>(&bytes) {
                        Ok(c) => c,
                        Err(_) => continue,
                    },
                    _ => continue,
                };

                if let Some(bcl_uri) = client
                    .backchannel_logout_uri()
                    .filter(|u| validation::is_allowed_backchannel_logout_uri(u))
                {
                    let jti = uuid::Uuid::new_v4().to_string();
                    let logout_claims = LogoutTokenClaims::new(
                        issuer.clone(),
                        user_id.to_string(),
                        Audience::single(issued_client_id(&client_id)),
                        session_id.to_string(),
                        jti,
                        iat,
                    );
                    if let Ok(token) = signing_key.issue_logout_token(&logout_claims) {
                        backchannel_targets.push(BackchannelTarget {
                            uri: bcl_uri.to_string(),
                            logout_token: token,
                        });
                    }
                }

                if let Some(fcl_uri) = client
                    .frontchannel_logout_uri()
                    .filter(|u| validation::is_allowed_frontchannel_logout_uri(u))
                {
                    frontchannel_targets.push(FrontchannelTarget {
                        uri: fcl_uri.to_string(),
                        client_id: client_id.clone(),
                    });
                }
            }
        }

        let post_logout_redirect_uri = request.post_logout_redirect_uri.as_ref().and_then(|uri| {
            let Some(cid) = request.client_id.as_ref().or(hint_client.as_ref()) else {
                tracing::debug!("end_session: no client named; post-logout redirect dropped");
                return None;
            };
            let registered = matches!(
                self.storage.get(realm_id, &keys::encode_oauth_client(cid)),
                Ok(Some(bytes)) if serde_json::from_slice::<OAuthClient>(&bytes)
                    .is_ok_and(|c| c.post_logout_redirect_uris().contains(uri))
            );
            if !registered {
                tracing::debug!("end_session: post-logout redirect not registered; dropped");
            }
            registered.then(|| uri.clone())
        });

        Ok(RpLogoutResult {
            issuer: self.realm_issuer_url(realm_id),
            user_id,
            session_id,
            backchannel_targets,
            frontchannel_targets,
            post_logout_redirect_uri,
            state: request.state.clone(),
        })
    }

    pub(super) fn store_delegation_grant_inner(
        &self,
        realm_id: &RealmId,
        grant: &StoredDelegationGrant,
    ) -> Result<(), IdentityError> {
        let bytes = serde_json::to_vec(grant).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let mut entries = vec![
            (keys::encode_delegation_grant(&grant.delegation_id), bytes),
            (
                keys::encode_delegation_grant_user_index(&grant.user_sub, &grant.delegation_id),
                b"1".to_vec(),
            ),
        ];
        if let Some(parent_jti) = &grant.parent_token_jti {
            let exp_secs = grant.expires_at.as_micros() / 1_000_000;
            entries.push((
                keys::encode_delegation_grant_parent_index(parent_jti, &grant.delegation_id),
                exp_secs.to_le_bytes().to_vec(),
            ));
        }
        self.storage
            .put_batch(realm_id, &entries)
            .map_err(Self::storage_err)
    }

    pub(super) fn list_delegation_grants_inner(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<DelegationGrantEntry>, IdentityError> {
        let prefix = keys::delegation_grant_user_prefix(user_sub);
        let end = keys::prefix_end(&prefix);
        let index_entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let now_micros = self.clock.now().as_micros();
        let mut out = Vec::with_capacity(index_entries.len());
        for entry in &index_entries {
            let key_str = String::from_utf8_lossy(&entry.key);
            let delegation_id = match key_str.rsplit(':').next() {
                Some(id) => id.to_string(),
                None => continue,
            };
            let primary_key = keys::encode_delegation_grant(&delegation_id);
            let Some(bytes) = self
                .storage
                .get(realm_id, &primary_key)
                .map_err(Self::storage_err)?
            else {
                continue;
            };
            let grant: StoredDelegationGrant =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if grant.revoked || grant.expires_at.as_micros() <= now_micros {
                continue;
            }
            out.push(DelegationGrantEntry {
                delegation_id: grant.delegation_id,
                actor_sub: grant.actor_sub,
                granted_scopes: grant
                    .granted_scope
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                created_at: grant.created_at,
                expires_at: grant.expires_at,
            });
        }
        Ok(out)
    }

    pub(super) fn revoke_delegation_grant_inner(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError> {
        let Some(grant) = self.load_delegation_grant(realm_id, delegation_id)? else {
            return Err(IdentityError::DelegationGrantNotFound);
        };
        if grant.user_sub != user_sub {
            return Err(IdentityError::DelegationGrantNotFound);
        }
        if grant.revoked {
            return Ok(());
        }
        self.revoke_delegation_tree(realm_id, grant, "self")
    }

    pub(super) fn revoke_delegation_tree(
        &self,
        realm_id: &RealmId,
        root: StoredDelegationGrant,
        via: &str,
    ) -> Result<(), IdentityError> {
        let root_id = root.delegation_id.clone();
        let mut pending = vec![(root, None::<String>)];
        while let Some((mut grant, parent_delegation)) = pending.pop() {
            self.revoke_one_delegation_grant(
                realm_id,
                &mut grant,
                if parent_delegation.is_some() {
                    "cascade"
                } else {
                    via
                },
                parent_delegation.as_deref(),
            )?;
            let prefix = keys::delegation_grant_parent_prefix(&grant.token_jti);
            let end = keys::prefix_end(&prefix);
            let children = self
                .storage
                .scan(realm_id, &prefix, &end)
                .map_err(Self::storage_err)?;
            for entry in &children {
                let Some(child_id) = entry.key.get(prefix.len()..) else {
                    continue;
                };
                let child_id = String::from_utf8_lossy(child_id);
                if let Some(child) = self.load_delegation_grant(realm_id, &child_id)? {
                    if !child.revoked {
                        pending.push((child, Some(grant.delegation_id.clone())));
                    }
                }
            }
        }
        tracing::debug!(delegation_id = %root_id, "delegation tree revoked");
        Ok(())
    }

    fn load_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
    ) -> Result<Option<StoredDelegationGrant>, IdentityError> {
        let Some(bytes) = self
            .storage
            .get(realm_id, &keys::encode_delegation_grant(delegation_id))
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
    }

    fn revoke_one_delegation_grant(
        &self,
        realm_id: &RealmId,
        grant: &mut StoredDelegationGrant,
        via: &str,
        parent_delegation: Option<&str>,
    ) -> Result<(), IdentityError> {
        grant.revoked = true;
        let updated_bytes =
            serde_json::to_vec(&*grant).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(
                realm_id,
                &keys::encode_delegation_grant(&grant.delegation_id),
                &updated_bytes,
            )
            .map_err(Self::storage_err)?;
        let jti_key = keys::encode_revoked_jti(&grant.token_jti);
        let exp_secs = grant.expires_at.as_micros() / 1_000_000;
        self.storage
            .put(realm_id, &jti_key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)?;
        self.insert_revoked_jti_cache(realm_id, &grant.token_jti, exp_secs);
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::System,
                metadata: Some(serde_json::json!({
                    "delegation_id": grant.delegation_id,
                    "actor_sub": grant.actor_sub,
                    "via": via,
                    "parent_delegation_id": parent_delegation,
                })),
            }),
            AuditAction::AgentTokenRevoked,
            "delegation",
            &grant.delegation_id,
        )
        .unwrap_or_else(AuditGap::revocation_must_complete);
        Ok(())
    }

    pub(super) fn jti_revoked_in_storage(
        &self,
        realm_id: &RealmId,
        jti: &str,
    ) -> Result<bool, IdentityError> {
        Ok(self
            .storage
            .get(realm_id, &keys::encode_revoked_jti(jti))
            .map_err(Self::storage_err)?
            .is_some())
    }
}

fn refuse_password_grant(grant_types: &[String]) -> Result<(), IdentityError> {
    if grant_types.iter().any(|g| g == "password") {
        return Err(IdentityError::InvalidInput {
            reason: "the password grant (ROPC) is not supported".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod logout_hint_tests {
    use super::*;

    fn hint(aud: serde_json::Value, azp: Option<&str>) -> TokenClaims {
        let mut claims = serde_json::json!({
            "sub": "user", "iss": "https://hearth.test", "aud": aud, "exp": 0, "iat": 0,
            "sid": "session", "tid": "realm", "token_type": "id",
        });
        if let Some(azp) = azp {
            claims["azp"] = azp.into();
        }
        serde_json::from_value(claims).expect("token claims")
    }

    #[test]
    fn the_hint_names_its_client() {
        let client = ClientId::generate();
        let id = issued_client_id(&client);
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(id.clone().into(), Some(&id))),
            Some(client.clone()),
            "azp names the client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(id.clone().into(), None)),
            Some(client.clone()),
            "without azp, a single aud names the client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(serde_json::json!([id]), None)),
            Some(client),
            "a one-value aud array names the client too"
        );
    }

    #[test]
    fn an_ambiguous_hint_names_no_client() {
        let a = issued_client_id(&ClientId::generate());
        let b = issued_client_id(&ClientId::generate());
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(serde_json::json!([a, b]), None)),
            None,
            "several audiences and no azp name no client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint("hearth".into(), None)),
            None,
            "an aud that is not a client ID names no client"
        );
    }
}
