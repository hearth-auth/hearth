use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::audit::AuditAction;
use crate::core::{ClaimValue, ClientId, CustomClaims, RealmId, SessionId, Uri};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{
    AccessTokenAuthorization, OAuthClient, OidcTokenResponse, StoredAuthorizationCode,
    StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{
    self, groups_of_org, issued_client_id, Audience, SigningKey, TokenClaims,
};
use crate::identity::types::User;
use crate::storage::Precondition;

use super::validate_claim_payload;
use super::EmbeddedIdentityEngine;

struct CodeGrantClaims {
    scope_value: String,
    scope_narrowed: bool,
    access_roles: Vec<String>,
    access_groups: Vec<String>,
    access_permissions: Vec<String>,
    access_custom: CustomClaims,
    id_roles: Vec<String>,
    id_groups: Vec<String>,
    id_permissions: Vec<String>,
    id_custom: CustomClaims,
}

pub(super) fn insert_auth_time(
    claims: &mut CustomClaims,
    auth_time: Option<crate::core::Timestamp>,
) {
    if let Some(at) = auth_time {
        claims.insert(
            "auth_time",
            ClaimValue::number(at.as_micros().div_euclid(1_000_000)),
        );
    }
}

impl EmbeddedIdentityEngine {
    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "authorization_code",
        )
    )]
    pub(super) fn exchange_code_for_tokens(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError> {
        let code_hash = Self::sha256_hex(request.code.as_bytes());
        let code_key = keys::encode_oauth_code(&code_hash);

        let (stored_code, code_row) =
            self.claim_authorization_code(realm_id, &code_hash, &code_key)?;

        let now = self.clock.now();
        self.check_code_exchange_request(realm_id, request, &stored_code, now)?;

        let (user, client) = self.code_exchange_parties(realm_id, request, &stored_code)?;
        self.check_grant_mfa_policy(
            realm_id,
            &stored_code.user_id,
            Some(client.client_id()),
            stored_code.mfa_proof,
        )?;

        let resource_uri = self.code_grant_resource(realm_id, request, &stored_code)?;
        let oid = stored_code.org_id.as_ref().map(|o| o.as_uuid().to_string());

        let grant = self.code_grant_claims(
            realm_id,
            &stored_code,
            &user,
            &client,
            resource_uri.as_ref(),
            oid.as_deref(),
        )?;

        let signing_key = self.issuing_key(realm_id)?;
        let id_token_signer =
            self.id_token_signer(realm_id, Some(&client), std::sync::Arc::clone(&signing_key))?;

        let session = self.create_derived_session(
            realm_id,
            &stored_code.user_id,
            stored_code.mfa_proof,
            (stored_code.auth_time, stored_code.auth_time_source),
            stored_code.access_generation,
            stored_code.authorizing_session_id.as_ref(),
            stored_code.browser_address.clone(),
        )?;

        let family_id = uuid::Uuid::new_v4().to_string();
        let iat = now.as_micros() / 1_000_000;
        let (access_ttl_secs, refresh_ttl_secs) = self.token_ttl_within(realm_id, &session, now)?;

        let scope_narrowed = grant.scope_narrowed;
        let (access_claims, refresh_claims, id_token_claims) = self.code_grant_token_claims(
            realm_id,
            request,
            &stored_code,
            session.id(),
            &family_id,
            iat,
            (access_ttl_secs, refresh_ttl_secs),
            resource_uri.as_ref(),
            oid,
            grant,
        )?;

        let (access_token, refresh_token) =
            Self::sign_code_grant_tokens(&signing_key, &access_claims, &refresh_claims)?;

        self.store_code_grant_family(
            realm_id,
            request,
            &stored_code,
            session.id(),
            &family_id,
            &refresh_token,
            now,
            refresh_ttl_secs,
            resource_uri.as_ref(),
            scope_narrowed,
        )?;

        self.record_spent_code(
            realm_id,
            request,
            &code_hash,
            code_row,
            &stored_code,
            session.id(),
        )?;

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
            &Self::audit_code_reference(&code_hash),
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

    fn code_exchange_parties(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        stored_code: &StoredAuthorizationCode,
    ) -> Result<(User, OAuthClient), IdentityError> {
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
        if !client.accepts_redirect_uri(&stored_code.redirect_uri)
            || self.is_client_uuid_cut_off(
                realm_id,
                *stored_code.client_id.as_uuid(),
                stored_code.created_at.as_micros() / 1_000_000,
            )
        {
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;
        if stored_code.dpop_jkt.is_some() && stored_code.dpop_jkt != request.dpop_jkt {
            return Err(IdentityError::InvalidGrant {
                reason: "the authorization code is bound to another DPoP key".to_string(),
            });
        }
        Ok((user, client))
    }

    fn sign_code_grant_tokens(
        signing_key: &SigningKey,
        access_claims: &TokenClaims,
        refresh_claims: &TokenClaims,
    ) -> Result<(String, String), IdentityError> {
        let access_token =
            signing_key
                .issue_token(access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;
        let refresh_token =
            signing_key
                .issue_token(refresh_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue refresh token: {e}"),
                })?;
        Ok((access_token, refresh_token))
    }

    fn code_grant_org_groups(
        &self,
        realm_id: &RealmId,
        stored_code: &StoredAuthorizationCode,
        access_groups: &[String],
    ) -> Result<Vec<String>, IdentityError> {
        let Some(org_id) = stored_code.org_id.as_ref() else {
            return Ok(Vec::new());
        };
        Ok(self
            .get_organization(realm_id, org_id)?
            .map(|org| groups_of_org(org.slug(), access_groups))
            .unwrap_or_default())
    }

    fn claim_authorization_code(
        &self,
        realm_id: &RealmId,
        code_hash: &str,
        code_key: &[u8],
    ) -> Result<(StoredAuthorizationCode, Precondition), IdentityError> {
        let lock = self.code_exchange_lock(code_hash);
        let _guard = lock.hold();

        let code_bytes = self
            .storage
            .get(realm_id, code_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidAuthorizationCode)?;

        let code: StoredAuthorizationCode =
            serde_json::from_slice(&code_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if code.issued_session_id.is_some()
            || !self.claim_single_use(
                realm_id,
                &keys::encode_consumed_code(code_hash),
                code.expires_at,
            )?
        {
            self.end_reused_code_grant(realm_id, code_hash, &code);
            return Err(IdentityError::InvalidAuthorizationCode);
        }

        let row = Precondition {
            key: code_key.to_vec(),
            expected: Some(code_bytes),
        };
        Ok((code, row))
    }

    fn check_code_exchange_request(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        stored_code: &StoredAuthorizationCode,
        now: crate::core::Timestamp,
    ) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn code_grant_resource(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        stored_code: &StoredAuthorizationCode,
    ) -> Result<Option<Uri>, IdentityError> {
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
        Ok(resource_uri)
    }

    fn code_grant_claims(
        &self,
        realm_id: &RealmId,
        stored_code: &StoredAuthorizationCode,
        user: &User,
        client: &OAuthClient,
        resource_uri: Option<&Uri>,
        oid: Option<&str>,
    ) -> Result<CodeGrantClaims, IdentityError> {
        let grant_scopes = super::scope_grant::scope_list(Some(&stored_code.scope));
        let resolved = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: Some(&stored_code.user_id),
                client: Some(client),
                requested: &grant_scopes,
                resource: resource_uri,
                org_id: stored_code.org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: stored_code.scope_narrowed,
                issuing: true,
            },
        )?;
        let scope_value = resolved.granted_scopes.join(" ");
        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        let authz_mode = client.access_token_authorization();
        let empty_resolved = crate::rbac::ResolvedPermissions::default();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &empty_resolved
        };

        let (access_roles, access_groups, access_permissions, mut access_custom) = self
            .apply_claim_profile(
                realm_id,
                user,
                client,
                access_resolved,
                &granted_scopes,
                oid,
                ClaimTarget::AccessToken,
            )?;
        validate_claim_payload(
            ClaimTarget::AccessToken,
            &access_roles,
            &access_groups,
            &access_permissions,
        )?;
        let (id_roles, id_groups, id_permissions, mut id_custom) = self.apply_claim_profile(
            realm_id,
            user,
            client,
            &resolved,
            &granted_scopes,
            oid,
            ClaimTarget::IdToken,
        )?;
        validate_claim_payload(ClaimTarget::IdToken, &id_roles, &id_groups, &id_permissions)?;
        insert_auth_time(
            &mut id_custom,
            stored_code.auth_time_source.known(stored_code.auth_time),
        );

        TokenClaims::insert_client_id(&mut access_custom, client.issued_client_id());

        Ok(CodeGrantClaims {
            scope_value,
            scope_narrowed: resolved.scope_narrowed,
            access_roles,
            access_groups,
            access_permissions,
            access_custom,
            id_roles,
            id_groups,
            id_permissions,
            id_custom,
        })
    }

    fn code_grant_token_claims(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        stored_code: &StoredAuthorizationCode,
        session_id: &SessionId,
        family_id: &str,
        iat: i64,
        (access_ttl_secs, refresh_ttl_secs): (i64, i64),
        resource_uri: Option<&Uri>,
        oid: Option<String>,
        grant: CodeGrantClaims,
    ) -> Result<(TokenClaims, TokenClaims, TokenClaims), IdentityError> {
        let aud = match resource_uri {
            Some(r) => Audience::with_resource(self.config.token.audience.clone(), r),
            None => Audience::single(self.config.token.audience.clone()),
        };

        let org_groups = self.code_grant_org_groups(realm_id, stored_code, &grant.access_groups)?;

        let scope = (!grant.scope_value.is_empty()).then(|| grant.scope_value.clone());
        let cnf = request
            .dpop_jkt
            .as_deref()
            .map(|jkt| crate::identity::tokens::CnfClaim {
                jkt: jkt.to_string(),
            });
        let access_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::for_access(&self.config.token.audience, resource_uri),
            exp: iat + access_ttl_secs,
            iat,
            nbf: None,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: oid.clone(),
            token_type: "access".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(family_id.to_string()),
            scope: scope.clone(),
            nonce: None,
            azp: None,
            roles: grant.access_roles,
            groups: grant.access_groups,
            org_groups,
            permissions: grant.access_permissions,
            act: None,
            amr: stored_code.amr_values.clone(),
            cnf: cnf.clone(),
            custom: grant.access_custom,
        };
        let refresh_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + refresh_ttl_secs,
            iat,
            nbf: None,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: oid.clone(),
            token_type: "refresh".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(family_id.to_string()),
            scope: scope.clone(),
            nonce: None,
            azp: None,
            roles: access_claims.roles.clone(),
            groups: access_claims.groups.clone(),
            org_groups: Vec::new(),
            permissions: access_claims.permissions.clone(),
            act: None,
            amr: Vec::new(),
            cnf,
            custom: access_claims.custom.clone(),
        };
        let issued = access_claims
            .client_id()
            .map_or_else(|| issued_client_id(&request.client_id), str::to_string);
        let id_token_claims = TokenClaims {
            sub: stored_code.user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::single(issued.clone()),
            exp: iat + access_ttl_secs,
            iat,
            nbf: None,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid,
            token_type: "id_token".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope,
            nonce: stored_code.nonce.clone(),
            azp: Some(issued),
            roles: grant.id_roles,
            groups: grant.id_groups,
            org_groups: Vec::new(),
            permissions: grant.id_permissions,
            act: None,
            amr: stored_code.amr_values.clone(),
            cnf: None,
            custom: grant.id_custom,
        };
        Ok((access_claims, refresh_claims, id_token_claims))
    }

    fn store_code_grant_family(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        stored_code: &StoredAuthorizationCode,
        session_id: &SessionId,
        family_id: &str,
        refresh_token: &str,
        now: crate::core::Timestamp,
        refresh_ttl_secs: i64,
        resource_uri: Option<&Uri>,
        scope_narrowed: bool,
    ) -> Result<(), IdentityError> {
        let refresh_hash = Self::sha256_hex(refresh_token.as_bytes());
        let family = StoredGrantFamily {
            family_id: family_id.to_string(),
            current_refresh_hash: refresh_hash,
            session_id: session_id.clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + refresh_ttl_secs * 1_000_000,
            ),
            client_id: Some(request.client_id.clone()),
            resources: resource_uri.into_iter().cloned().collect(),
            amr_values: stored_code.amr_values.clone(),
            bound_jkt: request.dpop_jkt.clone(),
            scope_narrowed,
            granted_scope: Some(stored_code.scope.clone()),
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let family_key = keys::encode_grant_family(family_id);
        self.storage
            .put(realm_id, &family_key, &family_bytes)
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(&family.session_id, family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;
        Ok(())
    }

    fn record_spent_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
        code_hash: &str,
        code_row: Precondition,
        stored_code: &StoredAuthorizationCode,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let spent_code = StoredAuthorizationCode {
            issued_session_id: Some(session_id.clone()),
            ..stored_code.clone()
        };
        let spent_bytes =
            serde_json::to_vec(&spent_code).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let spent = [(code_row.key.clone(), spent_bytes)];
        let written = self.write_if(realm_id, &[code_row], &spent, &[]);
        if !matches!(written, Ok(true)) {
            tracing::info!(
                realm_id = %realm_id,
                client_id = %request.client_id,
                "authorization code not spent; its session is ended"
            );
            self.end_refused_session(realm_id, session_id);
        }
        if !written? {
            return Err(IdentityError::InvalidAuthorizationCode);
        }
        if self
            .storage
            .get(realm_id, &keys::encode_consumed_code_reuse(code_hash))
            .map_err(Self::storage_err)?
            .is_some()
        {
            self.revoke_code_grant(realm_id, &request.client_id, session_id);
            return Err(IdentityError::InvalidAuthorizationCode);
        }
        Ok(())
    }

    pub(super) fn end_refused_session(&self, realm_id: &RealmId, session_id: &SessionId) {
        if let Err(e) = self.revoke_session(realm_id, session_id) {
            tracing::warn!(
                error = %e,
                session_id = %session_id.as_uuid(),
                "the request was refused, but its session was not ended or the event of that is late"
            );
        }
    }

    fn end_reused_code_grant(
        &self,
        realm_id: &RealmId,
        code_hash: &str,
        code: &StoredAuthorizationCode,
    ) {
        let _ending = crate::storage::ending_access();
        let issued = if let Some(session_id) = code.issued_session_id.clone() {
            Some(session_id)
        } else {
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
                .and_then(|bytes| serde_json::from_slice::<StoredAuthorizationCode>(&bytes).ok())
                .and_then(|row| row.issued_session_id)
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

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "client_credentials",
        )
    )]
    pub(super) fn issue_client_credentials_token(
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

        self.admit_agent_login(realm_id, &client)?;

        if !client
            .grant_types()
            .contains(&"client_credentials".to_string())
        {
            return Err(IdentityError::UnsupportedGrantType);
        }

        Self::validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let cc_resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        let granted_scopes = if client.is_agent() && requested_scopes.is_empty() {
            Vec::new()
        } else {
            self.grant_scopes(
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
            )?
            .granted_scopes
        };

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;

        let now = self.clock.now();
        let iat = now.as_micros() / 1_000_000;
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;

        let scope = request.scope.as_ref().map(|_| granted_scopes.join(" "));
        let (ttl_secs, _) = self.effective_token_ttl_secs(realm_id)?;
        let access_claims = self.client_access_claims(
            realm_id,
            &request.client_id,
            ttl_secs,
            Audience::for_access(&self.config.token.audience, cc_resource.as_ref()),
            iat,
            scope.clone(),
            Vec::new(),
            request.dpop_jkt.as_deref(),
        );

        let access_token =
            signing_key
                .issue_token(&access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;

        Ok(crate::identity::oidc::ClientCredentialsResponse::new(
            access_token,
            "Bearer".to_string(),
            ttl_secs,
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
    pub(super) fn issue_jwt_bearer_token(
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

        let (assertion_claims, now_secs) =
            self.verify_jwt_bearer_assertion(realm_id, request, &client)?;

        Self::require_dpop_for_bound_client(Some(&client), request.dpop_jkt.as_deref())?;

        let jti = assertion_claims.jti.as_ref().ok_or_else(|| {
            IdentityError::JwtBearerAssertionInvalid {
                reason: "jti claim is required".to_string(),
            }
        })?;

        let resource = request
            .resource
            .as_deref()
            .map(|r| self.resolve_authorization_resource(realm_id, r))
            .transpose()?;
        self.check_and_consume_jwt_bearer_jti(realm_id, jti, assertion_claims.exp)?;

        Self::validate_client_scope_request(&client, request.scope.as_deref().unwrap_or(""))?;
        let requested_scopes = super::scope_grant::scope_list(request.scope.as_deref());
        let granted = self.grant_scopes(
            realm_id,
            &super::scope_grant::ScopeGrant {
                user_id: None,
                client: Some(&client),
                requested: &requested_scopes,
                resource: resource.as_ref(),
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
        let (ttl_secs, _) = self.effective_token_ttl_secs(realm_id)?;
        let access_claims = self.client_access_claims(
            realm_id,
            &request.client_id,
            ttl_secs,
            Audience::for_access(&self.config.token.audience, resource.as_ref()),
            iat,
            scope.clone(),
            vec!["jwtbearer".to_string()],
            request.dpop_jkt.as_deref(),
        );

        let access_token =
            signing_key
                .issue_token(&access_claims)
                .map_err(|e| IdentityError::SigningError {
                    reason: format!("failed to issue access token: {e}"),
                })?;

        Ok(crate::identity::oidc::ClientCredentialsResponse::new(
            access_token,
            "Bearer".to_string(),
            ttl_secs,
            scope,
        ))
    }

    fn verify_jwt_bearer_assertion(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::JwtBearerRequest,
        client: &OAuthClient,
    ) -> Result<(crate::identity::tokens::JwtAssertionClaims, i64), IdentityError> {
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

        let now_secs = self.clock.now().as_micros() / 1_000_000;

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
        if assertion_claims.starts_after(now_secs) {
            return Err(IdentityError::JwtBearerAssertionInvalid {
                reason: "assertion is not valid yet (nbf)".to_string(),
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
        Ok((assertion_claims, now_secs))
    }

    pub(super) fn client_access_claims(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        ttl_secs: i64,
        aud: Audience,
        iat: i64,
        scope: Option<String>,
        amr: Vec<String>,
        dpop_jkt: Option<&str>,
    ) -> TokenClaims {
        let mut custom = CustomClaims::new();
        TokenClaims::insert_client_id(&mut custom, issued_client_id(client_id));
        TokenClaims {
            sub: crate::core::TokenSubject::Client(client_id.clone()).to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + ttl_secs,
            iat,
            nbf: None,
            sid: "none".to_string(),
            tid: realm_id.to_string(),
            oid: None,
            token_type: "access".to_string(),
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: None,
            scope,
            nonce: None,
            azp: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr,
            cnf: dpop_jkt.map(|jkt| crate::identity::tokens::CnfClaim {
                jkt: jkt.to_string(),
            }),
            custom,
        }
    }
}
