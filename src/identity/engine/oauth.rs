use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, ClientTrustLevel, OrganizationId, RealmId, Uri, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::mfa_policy::any_user_organization;
use crate::identity::oidc::{
    ApplicationStatus, DeviceCodeStatus, OAuthClient, StoredAuthorizationCode, StoredDeviceCode,
    StoredGrantFamily,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{parse_issued_client_id, Audience, TokenClaims};
use crate::identity::types::{
    BulkResult, CreateUserRequest, DelegationGrantEntry, Session, StoredDelegationGrant,
    UpdateUserRequest, User, UserStatus,
};
use crate::rbac::{ScopeMode, ScopeRequest};

use super::AuditGap;
use super::EmbeddedIdentityEngine;
use super::{audience_cutoff_hash_hex, AUDIENCE_CUTOFF_HASH_HEX_LEN, AUDIENCE_TOKEN_CUTOFF_PREFIX};
use super::{CLIENT_CUTOFF_KEPT_SECS, CLIENT_TOKEN_CUTOFF_PREFIX};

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

impl EmbeddedIdentityEngine {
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
        let holds_one = |org_id: Option<&OrganizationId>| {
            let effective = self
                .rbac
                .resolve_with_scopes(
                    realm_id,
                    &ScopeRequest {
                        user_id: Some(user_id),
                        org_id,
                        requested: &[],
                        trust_level: ClientTrustLevel::FirstParty,
                        declared: &[],
                        resource: None,
                        mode: ScopeMode::Reissue,
                        narrowed: false,
                        tool_groups: &config.tool_groups,
                    },
                )
                .map_err(|e| IdentityError::Internal {
                    reason: format!("rbac lookup failed: {e}"),
                })?;
            Ok(effective.roles.iter().any(|r| required_roles.contains(r)))
        };
        if holds_one(None)? {
            return Ok(true);
        }
        any_user_organization(self, realm_id, user_id, |org_id| holds_one(Some(org_id)))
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
        dpop_jkt: Option<&str>,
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
        Self::require_dpop_for_bound_client(Some(&client), dpop_jkt)?;
        self.admit_agent_login(realm_id, &client)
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
        if self.is_registered_resource(realm_id, &canonical)? {
            Ok(canonical)
        } else {
            Err(IdentityError::InvalidTarget {
                reason: "not a registered protected resource".to_string(),
            })
        }
    }

    fn is_registered_resource(&self, realm_id: &RealmId, uri: &Uri) -> Result<bool, IdentityError> {
        Ok(self
            .storage
            .get(
                realm_id,
                &keys::encode_resource_server_uri_index(uri.as_str()),
            )
            .map_err(Self::storage_err)?
            .is_some())
    }

    pub(super) fn is_for_hearth_or_a_resource(
        &self,
        realm_id: &RealmId,
        aud: &Audience,
    ) -> Result<bool, IdentityError> {
        if aud.contains(&self.config.token.audience) {
            return Ok(true);
        }
        for member in aud.members() {
            let Ok(uri) = Uri::try_from(member.clone()) else {
                continue;
            };
            if self.is_registered_resource(realm_id, &uri)? {
                return Ok(true);
            }
        }
        Ok(false)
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
        if self.is_registered_resource(realm_id, &canonical)? {
            Ok(canonical.as_str().to_string())
        } else {
            Err(rejected())
        }
    }

    pub(super) fn client_token_cutoff_id(client_id: &crate::core::ClientId) -> String {
        format!("{CLIENT_TOKEN_CUTOFF_PREFIX}{}", client_id.as_uuid())
    }

    pub(super) fn revoke_client_grants(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let kept_until = now_secs.saturating_add(CLIENT_CUTOFF_KEPT_SECS);
        let cutoff_id = Self::client_token_cutoff_id(client_id);
        self.storage
            .put(
                realm_id,
                &keys::encode_revoked_jti(&cutoff_id),
                &kept_until.to_le_bytes(),
            )
            .map_err(Self::storage_err)?;
        self.insert_revoked_jti_cache(realm_id, &cutoff_id, kept_until);

        self.end_client_grants(realm_id, None, Some(client_id))?;
        Ok(())
    }

    pub(super) fn revoke_grant_families_where(
        &self,
        realm_id: &RealmId,
        matches: impl Fn(&StoredGrantFamily) -> bool,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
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
            self.revoke_family_row(realm_id, &entry.key, &listed.family_id)?;
        }
        Ok(())
    }

    pub(super) fn end_client_grants(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        client_id: Option<&crate::core::ClientId>,
    ) -> Result<usize, IdentityError> {
        self.drop_unused_codes(realm_id, user_id, client_id)?;

        let prefix = keys::grant_family_scan_prefix();
        let mut ended = 0usize;
        for entry in self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?
        {
            let family: StoredGrantFamily = stored_row(&entry.value)?;
            let Some(family_client) = family.client_id.as_ref() else {
                continue;
            };
            if client_id.is_some_and(|wanted| family_client != wanted) {
                continue;
            }
            let session = self.load_session_raw(realm_id, &family.session_id)?;
            if let Some(user_id) = user_id {
                if session.as_ref().map(Session::user_id) != Some(user_id) {
                    continue;
                }
            }
            if self.revoke_family_row(realm_id, &entry.key, &family.family_id)? {
                ended += 1;
            }
            if session.is_some_and(|s| !s.is_revoked()) {
                self.revoke_session(realm_id, &family.session_id)?;
            }
        }
        Ok(ended)
    }

    fn drop_unused_codes(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        client_id: Option<&crate::core::ClientId>,
    ) -> Result<(), IdentityError> {
        let of_client = |client: &crate::core::ClientId| client_id.is_none_or(|c| c == client);
        let mut doomed = Vec::new();

        let prefix = keys::oauth_code_scan_prefix();
        for entry in self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?
        {
            let code: StoredAuthorizationCode = stored_row(&entry.value)?;
            if code.issued_session_id.is_none()
                && of_client(&code.client_id)
                && user_id.is_none_or(|u| *u == code.user_id)
            {
                doomed.push(entry.key);
            }
        }

        let prefix = keys::device_code_scan_prefix();
        for entry in self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?
        {
            let code: StoredDeviceCode = stored_row(&entry.value)?;
            let approved_by = match &code.status {
                DeviceCodeStatus::Approved { user_id } => Some(user_id),
                _ => None,
            };
            if of_client(&code.client_id) && (user_id.is_none() || approved_by == user_id) {
                doomed.push(entry.key);
            }
        }
        self.storage
            .write_batch(realm_id, &[], &doomed)
            .map_err(Self::storage_err)
    }

    fn revoke_family_row(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        family_id: &str,
    ) -> Result<bool, IdentityError> {
        let lock = self.grant_family_lock(realm_id, family_id);
        // INVARIANT: guard held only across the sync re-read + revoke-write window; no .await in scope.
        let _guard = lock.hold();
        let Some(bytes) = self.storage.get(realm_id, key).map_err(Self::storage_err)? else {
            return Ok(false);
        };
        let mut family: StoredGrantFamily = stored_row(&bytes)?;
        if self.grant_family_is_revoked(realm_id, &family)? {
            return Ok(false);
        }
        self.mark_grant_family_revoked(realm_id, &family)?;
        family.revoked = true;
        let updated = serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, key, &updated)
            .map_err(Self::storage_err)?;
        Ok(true)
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
        let _ending = crate::storage::ending_access();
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

    pub(super) fn create_user_batch(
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

    pub(super) fn disable_user_batch(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError> {
        let _ending = crate::storage::ending_access();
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

    pub(super) fn load_live_delegation_grants(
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

    pub(super) fn revoke_user_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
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

    pub(super) fn delegation_was_revoked(
        &self,
        realm_id: &RealmId,
        actor: &ClientId,
        subject: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let Some(jti) = &subject.jti else {
            return Ok(false);
        };
        Ok(self
            .delegations_from_token(realm_id, jti)?
            .iter()
            .any(|g| g.revoked && parse_issued_client_id(&g.actor_sub).as_ref() == Some(actor)))
    }

    fn delegations_from_token(
        &self,
        realm_id: &RealmId,
        parent_jti: &str,
    ) -> Result<Vec<StoredDelegationGrant>, IdentityError> {
        let prefix = keys::delegation_grant_parent_prefix(parent_jti);
        let rows = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        let mut grants = Vec::with_capacity(rows.len());
        for row in &rows {
            let Some(id) = row.key.get(prefix.len()..) else {
                continue;
            };
            let id = String::from_utf8_lossy(id);
            grants.extend(self.load_delegation_grant(realm_id, &id)?);
        }
        Ok(grants)
    }

    pub(super) fn revoke_delegation_tree(
        &self,
        realm_id: &RealmId,
        root: StoredDelegationGrant,
        via: &str,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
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
            for child in self.delegations_from_token(realm_id, &grant.token_jti)? {
                if !child.revoked {
                    pending.push((child, Some(grant.delegation_id.clone())));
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
                metadata: Some(AuditMetadata::of(
                    &super::audit_metadata::DelegationRevoked {
                        delegation_id: &grant.delegation_id,
                        actor_sub: &grant.actor_sub,
                        via,
                        parent_delegation_id: parent_delegation,
                    },
                )),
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

fn stored_row<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, IdentityError> {
    serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })
}
