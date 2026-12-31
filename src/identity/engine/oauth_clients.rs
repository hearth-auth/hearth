use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, RealmId};
use crate::identity::credentials;
use crate::identity::error::IdentityError;
use crate::identity::kdf_gate::with_a_permit;
use crate::identity::keys;
use crate::identity::mfa_policy::{check_client_requirement, MfaSetting};
use crate::identity::oidc::{
    ApplicationStatus, DeclaredClient, OAuthClient, RegisterClientRequest, UpdateClientRequest,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{self, issued_client_id};
use crate::identity::validation;
use crate::storage::takes_away;

use super::access_cut::Made;
use super::{audit_metadata, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn store_new_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.store_client_as(realm_id, &ClientId::generate(), request, None)
    }

    pub(super) fn store_client_as(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        request: &RegisterClientRequest,
        metadata_document: Option<crate::identity::oidc::MetadataDocument>,
    ) -> Result<OAuthClient, IdentityError> {
        self.check_client_registration_allowed(realm_id)?;
        let client_name = validation::validate_client_name(&request.client_name)?;
        refuse_password_grant(&request.grant_types)?;

        check_registration_redirect_uris(&request.grant_types, &request.redirect_uris)?;

        let now = self.clock.now();

        let grant_types = if request.grant_types.is_empty() {
            crate::identity::oidc::default_grant_types()
        } else {
            request.grant_types.clone()
        };

        let secret_hash = self.registered_client_secret_hash(request)?;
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

        self.apply_registered_client_settings(realm_id, &mut client, request)?;
        if let Some(document) = metadata_document {
            client.set_metadata_document(document);
        }

        let client_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_oauth_client(client_id);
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

    pub(super) fn check_client_registration_allowed(
        &self,
        realm_id: &RealmId,
    ) -> Result<(), IdentityError> {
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
        Ok(())
    }

    fn registered_client_secret_hash(
        &self,
        request: &RegisterClientRequest,
    ) -> Result<Option<String>, IdentityError> {
        let secret_hash = match (&request.client_secret, &request.generated_client_secret) {
            (Some(_), Some(_)) => {
                return Err(IdentityError::InvalidInput {
                    reason: "client_secret and generated_client_secret are mutually exclusive"
                        .to_string(),
                });
            }
            (Some(secret), None) => Some(self.hash_client_secret(secret)?),
            (None, Some(generated)) => Some(credentials::hash_generated_client_secret(generated)),
            (None, None) => None,
        };
        Ok(secret_hash)
    }

    fn apply_registered_client_settings(
        &self,
        realm_id: &RealmId,
        client: &mut OAuthClient,
        request: &RegisterClientRequest,
    ) -> Result<(), IdentityError> {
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
            self.check_client_mfa(realm_id, MfaSetting::default(), client.mfa_required())?;
        }
        if !request.cors_origins.is_empty() {
            for origin in &request.cors_origins {
                validation::validate_cors_origin(origin)?;
            }
            client.set_cors_origins(request.cors_origins.clone());
        }
        client.set_require_pkce(request.require_pkce);
        Self::check_require_pkce(client)?;
        Self::apply_client_logout_update(
            client,
            &UpdateClientRequest {
                post_logout_redirect_uris: Some(request.post_logout_redirect_uris.clone()),
                backchannel_logout_uri: request.backchannel_logout_uri.clone().map(Some),
                frontchannel_logout_uri: request.frontchannel_logout_uri.clone().map(Some),
                ..UpdateClientRequest::default()
            },
        )?;

        client.set_id_token_signed_response_alg(self.resolve_client_id_token_alg(
            realm_id,
            request.id_token_signed_response_alg.as_deref(),
        )?);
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

    pub(super) fn hash_client_secret(&self, secret: &str) -> Result<String, IdentityError> {
        with_a_permit(crate::identity::gate(), || {
            credentials::hash_raw_secret(secret.as_bytes(), &self.config.credential)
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
                crate::identity::gate()
                    .try_run(move || credentials::verify_raw_secret(&secret, &hash))?
            }
            None => {
                credentials::verify_dummy_client_secret(presented.as_bytes());
                Ok(false)
            }
        }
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

    fn check_client_mfa(
        &self,
        realm_id: &RealmId,
        before: MfaSetting,
        after: MfaSetting,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        check_client_requirement(realm.config(), before, after)
    }

    pub(super) fn apply_client_update(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
        declared: Option<&DeclaredClient>,
    ) -> Result<OAuthClient, IdentityError> {
        self.rewrite_client(realm_id, client_id, request, declared, None)
    }

    pub(super) fn rewrite_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
        declared: Option<&DeclaredClient>,
        metadata_document: Option<&crate::identity::oidc::MetadataDocument>,
    ) -> Result<OAuthClient, IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        let ending = std::cell::Cell::new(None);
        let (stored, client) = self
            .modify_row(realm_id, &key, |client: &mut OAuthClient| {
                let stored = client.clone();
                let ends_access = request.status == Some(ApplicationStatus::Archived)
                    || takes_away(request.declared_scopes.as_ref(), stored.declared_scopes())
                    || takes_away(
                        request.token_exchange_clients.as_ref(),
                        stored.token_exchange_clients(),
                    );
                ending.set(ends_access.then(crate::storage::ending_access));
                self.apply_client_request(realm_id, client, request, declared)?;
                if let Some(document) = metadata_document {
                    client.set_metadata_document(document.clone());
                }
                if *client == stored || declared.is_some() {
                    return Ok(());
                }
                if stored.is_yaml_managed() {
                    return Err(IdentityError::YamlManagedResource {
                        kind: "application",
                    });
                }
                self.check_client_mfa(realm_id, stored.mfa_required(), client.mfa_required())
            })?
            .ok_or(IdentityError::ClientNotFound)?;
        if client == stored {
            return Ok(client);
        }
        let archiving = request
            .status
            .is_some_and(|s| s != ApplicationStatus::Active)
            && stored.status() == ApplicationStatus::Active;
        let mut updated = Made::new(client);
        if archiving {
            updated = updated.and(self.revoke_client_grants(realm_id, client_id));
        }

        updated
            .and(self.record_audit(
                realm_id,
                None,
                AuditAction::ClientUpdated,
                "client",
                &client_id.as_uuid().to_string(),
            ))
            .finish()
    }

    fn apply_client_request(
        &self,
        realm_id: &RealmId,
        client: &mut OAuthClient,
        request: &UpdateClientRequest,
        declared: Option<&DeclaredClient>,
    ) -> Result<(), IdentityError> {
        Self::apply_client_identity_update(client, request)?;
        Self::apply_client_logout_update(client, request)?;
        if let Some(status) = request.status {
            client.set_status(status);
        }
        if let Some(declared) = declared {
            self.apply_declaration(client, declared)?;
        }
        Self::apply_client_credential_update(client, request)?;
        if let Some(alg) = request.id_token_signed_response_alg.as_deref() {
            client.set_id_token_signed_response_alg(
                self.resolve_client_id_token_alg(realm_id, Some(alg))?,
            );
        }
        Ok(())
    }

    fn apply_declaration(
        &self,
        client: &mut OAuthClient,
        declared: &DeclaredClient,
    ) -> Result<(), IdentityError> {
        let active = client.status() == ApplicationStatus::Active;
        client.set_yaml_managed(active);
        if !active {
            return Ok(());
        }
        if declared.settings.grant_types.is_none() {
            client.set_default_grant_types();
        }
        let Some(secret) = declared.client_secret.as_deref() else {
            client.remove_client_secret();
            return Ok(());
        };
        let unchanged = match client.client_secret_hash() {
            None => false,
            Some(hash) => {
                let verified = with_a_permit(crate::identity::gate(), || {
                    credentials::verify_client_secret(secret.as_bytes(), hash)
                });
                match verified {
                    Err(e @ IdentityError::KdfOverloaded { .. }) => return Err(e),
                    verified => verified.unwrap_or(false),
                }
            }
        };
        if !unchanged {
            client.set_client_secret_hash(self.hash_client_secret(secret)?);
        }
        Ok(())
    }

    fn apply_client_identity_update(
        client: &mut OAuthClient,
        request: &UpdateClientRequest,
    ) -> Result<(), IdentityError> {
        if let Some(name) = &request.client_name {
            client.set_client_name(validation::validate_client_name(name)?);
        }
        if let Some(uris) = &request.redirect_uris {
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
        if request.redirect_uris.is_some() || request.grant_types.is_some() {
            check_registration_redirect_uris(client.grant_types(), client.redirect_uris())?;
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
        if request.require_consent == Some(false)
            && client.trust_level() == crate::identity::ClientTrustLevel::ThirdParty
        {
            return Err(IdentityError::InvalidInput {
                reason: "require_consent cannot be false for a third_party application".to_string(),
            });
        }
        if let Some(declared_scopes) = &request.declared_scopes {
            client.set_declared_scopes(declared_scopes.clone());
        }
        if let Some(exchangers) = &request.token_exchange_clients {
            client.set_token_exchange_clients(exchangers.clone());
        }
        if let Some(consent_spans_orgs) = request.consent_spans_orgs {
            client.set_consent_spans_orgs(consent_spans_orgs);
        }
        Ok(())
    }

    fn apply_client_logout_update(
        client: &mut OAuthClient,
        request: &UpdateClientRequest,
    ) -> Result<(), IdentityError> {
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
            for uri in uris {
                validation::validate_redirect_uri(uri)?;
            }
            client.set_post_logout_redirect_uris(uris.clone());
        }
        Ok(())
    }

    fn apply_client_credential_update(
        client: &mut OAuthClient,
        request: &UpdateClientRequest,
    ) -> Result<(), IdentityError> {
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
            for origin in cors.iter().filter(|o| !client.cors_origins().contains(o)) {
                validation::validate_cors_origin(origin)?;
            }
            client.set_cors_origins(cors.clone());
        }
        if let Some(require_pkce) = request.require_pkce {
            client.set_require_pkce(require_pkce);
        }
        Self::check_require_pkce(client)?;
        Ok(())
    }

    pub(super) fn check_declared_settings(
        client: &mut OAuthClient,
        settings: &UpdateClientRequest,
    ) -> Result<(), IdentityError> {
        Self::apply_client_identity_update(client, settings)?;
        Self::apply_client_logout_update(client, settings)?;
        Self::apply_client_credential_update(client, settings)
    }

    pub(super) fn remove_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Made<()>, IdentityError> {
        let key = keys::encode_oauth_client(client_id);
        self.storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ClientNotFound)?;

        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;

        crate::identity::client_auth::forget_client_secret(realm_id, client_id);
        Ok(Made::new(())
            .and(self.delete_consents_to(realm_id, client_id))
            .and(self.revoke_client_grants(realm_id, client_id))
            .and(self.record_audit(
                realm_id,
                None,
                AuditAction::ClientDeleted,
                "client",
                &client_id.as_uuid().to_string(),
            )))
    }

    fn delete_consents_to(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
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

        Ok(())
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

impl ClientEngine for EmbeddedIdentityEngine {
    fn verify_client_assertion(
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
        if claims.starts_after(now_secs) {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "assertion is not valid yet (nbf)".to_string(),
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

        if !self.claim_assertion_jti(realm_id, jti, claims.exp)? {
            return Err(IdentityError::InvalidClientAssertion {
                reason: "assertion jti has already been used (replay)".to_string(),
            });
        }

        self.refuse_unserved_agent_login(realm_id, &client)
    }

    fn list_clients(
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

    fn get_client(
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

    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        if client_secret.is_some() {
            return self.authenticate_confidential_client(realm_id, client_id, client_secret);
        }
        match self.get_client(realm_id, client_id)? {
            Some(c) if c.is_public() && Self::refuse_inactive_client(&c).is_ok() => Ok(()),
            _ => Err(IdentityError::InvalidClientSecret),
        }
    }

    fn authenticate_confidential_client(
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
        client.map_or(Ok(()), |c| self.refuse_unserved_agent_login(realm_id, &c))
    }

    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.refuse_agent_login(realm_id, client_id)?;
        let secret = crate::identity::oidc::GeneratedClientSecret::generate();
        let key = keys::encode_oauth_client(client_id);
        self.modify_row(realm_id, &key, |client: &mut OAuthClient| {
            if client.is_yaml_managed() {
                return Err(IdentityError::YamlManagedResource {
                    kind: "application",
                });
            }
            if !client.is_confidential() {
                return Err(IdentityError::InvalidInput {
                    reason: "cannot regenerate secret for a public client".to_string(),
                });
            }
            client.set_client_secret_hash(credentials::hash_generated_client_secret(&secret));
            Ok(())
        })?
        .ok_or(IdentityError::ClientNotFound)?;

        let renewed = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::ClientChange {
                change: "client_secret_regenerated",
            })),
        };
        self.record_audit(
            realm_id,
            Some(&renewed),
            AuditAction::ClientUpdated,
            "client",
            &client_id.as_uuid().to_string(),
        )?;

        Ok(secret.expose().to_string())
    }

    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.store_new_client(realm_id, request)
    }

    fn client_of_metadata_document(
        &self,
        realm_id: &RealmId,
        user_id: &crate::core::UserId,
        url: &str,
        http: &std::sync::Arc<dyn crate::identity::federation::FederationHttpTransport>,
    ) -> Result<OAuthClient, IdentityError> {
        self.read_metadata_client(realm_id, user_id, url, http.as_ref())
    }

    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.refuse_agent_login(realm_id, client_id)?;
        self.apply_client_update(realm_id, client_id, request, None)
    }

    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        declared: &DeclaredClient,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_realm_to_configure(realm_id)?;
        self.refuse_agent_login(realm_id, client_id)?;
        self.apply_client_update(realm_id, client_id, &declared.settings, Some(declared))
    }

    fn mark_client_declared(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        self.require_realm_to_configure(realm_id)?;
        let key = keys::encode_oauth_client(client_id);
        let (before, _) = self
            .modify_row(realm_id, &key, |client: &mut OAuthClient| {
                client.set_yaml_managed(true);
                Ok(())
            })?
            .ok_or(IdentityError::ClientNotFound)?;
        if before.is_yaml_managed() {
            return Ok(());
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientUpdated,
            "client",
            &client_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        self.refuse_agent_login(realm_id, client_id)?;
        self.remove_client_for_import(realm_id, client_id)
    }

    fn remove_client_for_import(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_or_restoring_realm(realm_id)?;

        if let Some(client) = self.get_client(realm_id, client_id)? {
            if client.is_yaml_managed() {
                return Err(IdentityError::YamlManagedResource {
                    kind: "application",
                });
            }
        }

        self.remove_client(realm_id, client_id)?.finish()
    }
}

pub(super) fn check_registration_redirect_uris(
    grant_types: &[String],
    redirect_uris: &[String],
) -> Result<(), IdentityError> {
    let has_client_credentials = grant_types.contains(&"client_credentials".to_string());
    let has_device_code =
        grant_types.contains(&"urn:ietf:params:oauth:grant-type:device_code".to_string());
    let has_jwt_bearer =
        grant_types.contains(&"urn:ietf:params:oauth:grant-type:jwt-bearer".to_string());
    if redirect_uris.is_empty() && !has_client_credentials && !has_device_code && !has_jwt_bearer {
        return Err(IdentityError::InvalidInput {
            reason: "at least one redirect URI is required".to_string(),
        });
    }
    for uri in redirect_uris {
        if uri.trim().is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "redirect URIs must not be empty".to_string(),
            });
        }
        validation::validate_redirect_uri(uri)?;
    }
    Ok(())
}
