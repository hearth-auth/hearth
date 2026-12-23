use crate::identity::oidc::{has_csrf_protection, NO_CSRF_PROTECTION};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, OrganizationId, RealmId, SessionId, Uri, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{
    ApplicationStatus, AuthorizationRequest, AuthorizationResponse, CodeChallengeMethod, JarClaims,
    OAuthClient, ResponseMode, StoredAuthorizationCode,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{issued_client_id, parse_issued_client_id, TokenClaims};
use crate::identity::types::PendingAuthorizationRequest;

use super::CLOCK_SKEW_SECS;
use super::{
    audit_metadata, EmbeddedIdentityEngine, StoredPromptNoneTracker, PROMPT_NONE_MAX_PROBES,
    PROMPT_NONE_WINDOW_MICROS,
};

#[derive(serde::Deserialize)]
struct JarHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

impl EmbeddedIdentityEngine {
    fn bearer_session_for(
        claims: &TokenClaims,
        request: &AuthorizationRequest,
    ) -> Result<SessionId, IdentityError> {
        if Self::parse_user_id_claim(claims)? != request.user_id {
            return Err(IdentityError::InvalidToken);
        }
        if claims.act.is_some() {
            return Err(IdentityError::ClientMismatch);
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

    fn refuse_pending_required_actions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        if user.required_actions().is_empty() {
            return Ok(());
        }
        Err(IdentityError::RequiredActionsBlocking {
            actions: user.required_actions().to_vec(),
        })
    }

    fn requested_grant(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        client: &OAuthClient,
        resource: Option<&crate::core::Uri>,
        org_id: Option<&crate::core::OrganizationId>,
    ) -> Result<crate::rbac::ResolvedPermissions, IdentityError> {
        self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: Some(&request.user_id),
                client: Some(client),
                requested: &super::scope_grant::scope_list(Some(&request.scope)),
                resource,
                org_id,
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: false,
            },
        )
    }

    pub(super) fn run_authorization(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: Option<&TokenClaims>,
        browser_proof: crate::identity::MfaProof,
        browser_session: Option<&SessionId>,
        browser_address: Option<&str>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        let bearer_session = bearer
            .map(|claims| Self::bearer_session_for(claims, request))
            .transpose()?;
        if bearer_session.is_some() {
            self.refuse_pending_required_actions(realm_id, &request.user_id)?;
        }

        let jar_override = self.jar_authorization_request(realm_id, request)?;
        let request = jar_override.as_ref().unwrap_or(request);

        let client = self.authorization_client(realm_id, request, bearer)?;

        self.claim_authorization_nonce(realm_id, request)?;

        let org_id = self.grant_org_context(realm_id, request, bearer)?;

        Self::validate_client_scope_request(&client, &request.scope)?;

        let code_proof = if let Some(session_id) = bearer_session.as_ref() {
            self.bearer_code_proof(realm_id, request, &client, session_id)?
        } else {
            browser_proof
        };

        let resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;

        let granted = self.requested_grant(
            realm_id,
            request,
            &client,
            resource.as_ref(),
            org_id.as_ref(),
        )?;

        if let Some(claims) = bearer {
            self.check_grant_within_bearer(realm_id, claims, &granted, resource.as_ref())?;
        }

        if bearer_session.is_some()
            && self.consent_to_ask(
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

        Self::check_authorization_pkce(request, &client)?;
        Self::check_dpop_jkt(request.dpop_jkt.as_deref())?;

        let raw_code = Self::random_authorization_code()?;
        let code_hash = Self::sha256_hex(raw_code.as_bytes());

        let now = self.clock.now();
        let ttl_micros = self.config.oidc.authorization_code_ttl_secs * 1_000_000;
        let expires_at = now.add_micros(ttl_micros);

        let browser_address =
            self.approving_address(realm_id, bearer_session.as_ref(), browser_address)?;
        let (authorizing_session_id, auth_time) =
            self.authorizing_session(realm_id, request, bearer_session, browser_session)?;

        let stored_code = StoredAuthorizationCode {
            dpop_jkt: request.dpop_jkt.clone(),
            code_hash: code_hash.clone(),
            client_id: request.client_id.clone(),
            user_id: request.user_id.clone(),
            redirect_uri: request.redirect_uri.clone(),
            scope: granted.granted_scopes.join(" "),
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
            browser_address,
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

    fn grant_org_context(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: Option<&TokenClaims>,
    ) -> Result<Option<OrganizationId>, IdentityError> {
        let requested = request
            .organization
            .as_deref()
            .map(|o| self.resolve_org_parameter(realm_id, &request.user_id, o))
            .transpose()?;
        match bearer {
            Some(claims) => {
                self.bearer_org_context(realm_id, &request.user_id, claims, requested.as_ref())
            }
            None => Ok(requested),
        }
    }

    fn bearer_org_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        claims: &TokenClaims,
        requested: Option<&OrganizationId>,
    ) -> Result<Option<OrganizationId>, IdentityError> {
        let held = claims
            .oid
            .as_deref()
            .map(|oid| self.resolve_org_parameter(realm_id, user_id, oid))
            .transpose()?;
        if requested.is_some() && requested != held.as_ref() {
            return Err(IdentityError::OrganizationAccessDenied);
        }
        Ok(held)
    }

    fn check_grant_within_bearer(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        granted: &crate::rbac::ResolvedPermissions,
        resource: Option<&Uri>,
    ) -> Result<(), IdentityError> {
        let bound_to = claims.aud.resource(&self.config.token.audience);
        if bound_to.is_some() && bound_to != resource.map(Uri::as_str) {
            return Err(IdentityError::InvalidTarget {
                reason: "the bearer token is limited to another resource".to_string(),
            });
        }
        let held = super::scope_grant::scope_list(claims.scope.as_deref());
        let limited = claims.scope.is_some() || claims.client_id().is_some();
        if limited && !granted.granted_scopes.iter().all(|s| held.contains(s)) {
            return Err(IdentityError::InvalidScope {
                reason: "the scope is wider than the bearer token's scope".to_string(),
            });
        }
        if !granted.scope_narrowed && self.grant_family_narrowed(realm_id, claims.fid.as_deref()) {
            return Err(IdentityError::InvalidScope {
                reason: "the bearer token is limited to a permission scope; name that scope"
                    .to_string(),
            });
        }
        if !self.permissions_within_token(realm_id, claims, &granted.permissions)? {
            return Err(IdentityError::InvalidScope {
                reason: "the scope carries permissions that the bearer token does not".to_string(),
            });
        }
        Ok(())
    }

    fn jar_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<Option<AuthorizationRequest>, IdentityError> {
        let Some(ref jar_jwt) = request.request else {
            return Ok(None);
        };
        let signed = self
            .verify_jar(realm_id, &request.client_id, jar_jwt)?
            .into_request(request.client_id.clone())?
            .into_authorization_request(request.user_id.clone())?;
        Ok(Some(AuthorizationRequest {
            amr_values: request.amr_values.clone(),
            ..signed
        }))
    }

    fn authorization_client(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: Option<&TokenClaims>,
    ) -> Result<OAuthClient, IdentityError> {
        if request.response_type != "code" {
            return Err(IdentityError::InvalidInput {
                reason: "response_type must be 'code'".to_string(),
            });
        }

        if !has_csrf_protection(
            &request.state,
            request.code_challenge.as_deref(),
            request.nonce.as_deref(),
        ) {
            return Err(IdentityError::InvalidGrant {
                reason: NO_CSRF_PROTECTION.to_string(),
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
        self.refuse_unaccepted_metadata_client(realm_id, &client)?;
        if !client.allows_grant_type(crate::identity::oidc::GRANT_AUTHORIZATION_CODE) {
            return Err(IdentityError::UnsupportedGrantType);
        }
        if bearer.is_some_and(|claims| claims.client_id().is_none())
            && client.trust_level() != crate::identity::oidc::ClientTrustLevel::FirstParty
        {
            return Err(IdentityError::ClientMismatch);
        }

        if !client.accepts_redirect_uri(&request.redirect_uri) {
            return Err(IdentityError::InvalidRedirectUri);
        }
        Ok(client)
    }

    fn claim_authorization_nonce(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<(), IdentityError> {
        let Some(ref nonce) = request.nonce else {
            return Ok(());
        };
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
            let expired =
                stored_expiry.is_some_and(|expires_at| now.as_micros() / 1_000_000 >= expires_at);
            if !expired {
                return Err(IdentityError::InvalidGrant {
                    reason: "nonce has already been used".to_string(),
                });
            }
            self.storage
                .put(realm_id, &key, &expires_at_secs.to_le_bytes())
                .map_err(Self::storage_err)?;
        }
        Ok(())
    }

    fn bearer_code_proof(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        client: &OAuthClient,
        session_id: &SessionId,
    ) -> Result<crate::identity::MfaProof, IdentityError> {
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
        Ok(proof)
    }

    fn check_authorization_pkce(
        request: &AuthorizationRequest,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn random_authorization_code() -> Result<String, IdentityError> {
        let rng = ring::rand::SystemRandom::new();
        let mut code_bytes = [0u8; 32];
        rng.fill(&mut code_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate random bytes for authorization code".to_string(),
            })?;
        Ok(URL_SAFE_NO_PAD.encode(code_bytes))
    }

    fn approving_address(
        &self,
        realm_id: &RealmId,
        bearer_session: Option<&SessionId>,
        browser_address: Option<&str>,
    ) -> Result<Option<String>, IdentityError> {
        Ok(match bearer_session {
            Some(id) => self
                .get_session(realm_id, id)?
                .and_then(|session| session.ip_address().map(str::to_string)),
            None => browser_address.map(str::to_string),
        })
    }

    fn authorizing_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer_session: Option<SessionId>,
        browser_session: Option<&SessionId>,
    ) -> Result<(Option<SessionId>, Option<crate::core::Timestamp>), IdentityError> {
        Ok(match (bearer_session, browser_session) {
            (Some(sid), _) => {
                let signed_in_at = self.session_signed_in_at(realm_id, &sid)?;
                (Some(sid), signed_in_at)
            }
            (None, Some(sid)) => self
                .get_session(realm_id, sid)?
                .filter(|s| s.user_id() == &request.user_id)
                .map_or((None, None), |s| {
                    (Some(s.id().clone()), Some(s.created_at()))
                }),
            (None, None) => (None, None),
        })
    }

    fn decode_jar_header(encoded: &str) -> Result<JarHeader, IdentityError> {
        let header_bytes =
            URL_SAFE_NO_PAD
                .decode(encoded)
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
        Ok(header)
    }

    fn decode_jar_claims(encoded: &str) -> Result<JarClaims, IdentityError> {
        let claims_bytes =
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| IdentityError::InvalidJar {
                    reason: "invalid claims encoding".to_string(),
                })?;
        serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidJar {
            reason: "invalid claims payload".to_string(),
        })
    }

    fn check_jar_claims(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        claims: &JarClaims,
    ) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn claim_jar_jti(&self, realm_id: &RealmId, claims: &JarClaims) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn effective_par_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<crate::identity::oidc::PushedAuthorizationRequest, IdentityError> {
        let Some(ref jar_jwt) = request.request else {
            return Ok(crate::identity::oidc::PushedAuthorizationRequest {
                request: None,
                ..request.clone()
            });
        };
        let mut signed = self
            .verify_jar(realm_id, &request.client_id, jar_jwt)?
            .into_request(request.client_id.clone())?;
        if let Some(presented) = request.dpop_jkt.as_ref() {
            let signed_jkt = signed.dpop_jkt.get_or_insert_with(|| presented.clone());
            if signed_jkt != presented {
                return Err(IdentityError::InvalidDPopProof {
                    reason: "the request object names another key in dpop_jkt".to_string(),
                });
            }
        }
        Ok(signed)
    }

    fn check_dpop_jkt(dpop_jkt: Option<&str>) -> Result<(), IdentityError> {
        use base64::Engine as _;
        let is_thumbprint = |jkt: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jkt)
                .is_ok_and(|digest| digest.len() == 32)
        };
        if dpop_jkt.is_some_and(|jkt| !is_thumbprint(jkt)) {
            return Err(IdentityError::InvalidInput {
                reason: "dpop_jkt must be a base64url SHA-256 JWK thumbprint".to_string(),
            });
        }
        Ok(())
    }

    fn check_par_request(
        &self,
        realm_id: &RealmId,
        effective: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<(), IdentityError> {
        if effective.response_type != "code" {
            return Err(IdentityError::InvalidInput {
                reason: "response_type must be 'code'".to_string(),
            });
        }
        if !has_csrf_protection(
            &effective.state,
            effective.code_challenge.as_deref(),
            effective.nonce.as_deref(),
        ) {
            return Err(IdentityError::InvalidInput {
                reason: NO_CSRF_PROTECTION.to_string(),
            });
        }
        Self::check_dpop_jkt(effective.dpop_jkt.as_deref())?;
        if effective
            .prompt
            .as_deref()
            .is_some_and(crate::identity::oidc::prompt_contradicts_itself)
        {
            return Err(IdentityError::InvalidInput {
                reason: "prompt=none cannot be combined with another value".to_string(),
            });
        }

        let client = self
            .get_client(realm_id, &effective.client_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        Self::refuse_inactive_client(&client)?;
        self.refuse_unaccepted_metadata_client(realm_id, &client)?;

        if !client.accepts_redirect_uri(&effective.redirect_uri) {
            return Err(IdentityError::InvalidRedirectUri);
        }

        if effective.code_challenge.is_none() && client.pkce_required() {
            return Err(IdentityError::InvalidInput {
                reason: "PKCE is required (code_challenge with S256 must be supplied)".to_string(),
            });
        }
        if effective.code_challenge.is_some() != effective.code_challenge_method.is_some() {
            return Err(IdentityError::InvalidInput {
                reason: "code_challenge requires code_challenge_method=S256".to_string(),
            });
        }
        Ok(())
    }
}

impl AuthorizeEngine for EmbeddedIdentityEngine {
    fn active_org_context(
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

    fn session_signed_in_at(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<crate::core::Timestamp>, IdentityError> {
        let session = self.get_session(realm_id, session_id)?;
        Ok(session.and_then(|s| s.signed_in_at()))
    }

    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request_jwt: &str,
    ) -> Result<crate::identity::oidc::JarClaims, IdentityError> {
        let parts: Vec<&str> = request_jwt.split('.').collect();
        if parts.len() != 3 {
            return Err(IdentityError::InvalidJar {
                reason: "malformed JWT".to_string(),
            });
        }

        let header = Self::decode_jar_header(parts[0])?;
        let alg = header.alg.as_str();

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

        let claims = Self::decode_jar_claims(parts[1])?;
        self.check_jar_claims(realm_id, client_id, &claims)?;
        self.claim_jar_jti(realm_id, &claims)?;

        Ok(claims)
    }

    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<crate::identity::oidc::PushedAuthorizationResponse, IdentityError> {
        use crate::identity::keys;
        use crate::identity::oidc::StoredPushedAuthorizationRequest;

        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != crate::identity::types::RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }

        let effective = self.effective_par_request(realm_id, request)?;
        self.check_par_request(realm_id, &effective)?;

        let effective_resource = effective
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?
            .map(|r| r.as_str().to_string());

        let now = self.clock.now();
        let ttl_secs: i64 = 90;
        let expires_at = now.add_micros(ttl_secs * 1_000_000);
        let request_uri_id = crate::core::random_secret_hex();

        let stored = StoredPushedAuthorizationRequest {
            dpop_jkt: effective.dpop_jkt,
            request_uri_id: request_uri_id.clone(),
            client_id: request.client_id.clone(),
            redirect_uri: effective.redirect_uri,
            scope: effective.scope,
            state: effective.state,
            resource: effective_resource,
            response_type: effective.response_type,
            code_challenge: effective.code_challenge,
            code_challenge_method: effective.code_challenge_method,
            nonce: effective.nonce,
            response_mode: effective.response_mode,
            prompt: effective.prompt.filter(|p| !p.is_empty()),
            max_age: effective.max_age,
            id_token_hint: effective.id_token_hint.filter(|h| !h.is_empty()),
            organization: effective.organization.filter(|o| !o.is_empty()),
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

    fn consume_par(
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

    fn put_pending_authorization(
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

    fn get_pending_authorization(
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

    fn take_pending_authorization(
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

    fn issue_authorization_code(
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
            dpop_jkt: None,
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

    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.run_authorization(
            realm_id,
            request,
            None,
            crate::identity::MfaProof::None,
            None,
            None,
        )
    }

    fn authorization_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> Result<crate::identity::types::AuthorizationScopes, IdentityError> {
        self.resolve_authorization_scopes(
            realm_id,
            user_id,
            client_id,
            scope,
            resource,
            organization,
        )
    }

    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: crate::identity::MfaProof,
        session_id: Option<&SessionId>,
        client_ip: Option<&str>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.run_authorization(realm_id, request, None, mfa_proof, session_id, client_ip)
    }

    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.run_authorization(
            realm_id,
            request,
            Some(bearer),
            crate::identity::MfaProof::None,
            None,
            None,
        )
    }

    fn check_silent_auth_probe(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &str,
        outcome: &str,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();
        let key = keys::encode_prompt_none_tracker(user_id);

        let mut tracker = if let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            serde_json::from_slice::<StoredPromptNoneTracker>(&bytes).unwrap_or(
                StoredPromptNoneTracker {
                    count: 0,
                    window_start_micros: now,
                },
            )
        } else {
            StoredPromptNoneTracker {
                count: 0,
                window_start_micros: now,
            }
        };

        if now - tracker.window_start_micros >= PROMPT_NONE_WINDOW_MICROS {
            tracker.count = 0;
            tracker.window_start_micros = now;
        }

        tracker.count = tracker.count.saturating_add(1);

        if let Ok(bytes) = serde_json::to_vec(&tracker) {
            let _ = self.storage.put(realm_id, &key, &bytes);
        }

        let audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::SilentAuthProbe {
                user_id: user_id.as_uuid().to_string(),
                client_id,
                outcome,
                probe_count: tracker.count,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::OidcSilentAuthProbed,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        if tracker.count > PROMPT_NONE_MAX_PROBES {
            return Err(IdentityError::SilentAuthRateLimited);
        }

        Ok(())
    }
}
