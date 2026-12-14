use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{Actor, AuditAction, AuditContext, AuditEngine, AuditMetadata};
use crate::core::{
    AgentCredentialId, AgentId, ClientId, ImportOutcome, InvitationId, OrganizationId, RealmId,
    SessionId, Timestamp, UserId, WebhookId,
};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::credentials::{self, CleartextPassword};
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::identity::keys;
use crate::identity::magic_link::{
    self, MagicLinkResponse, PasswordLinkPurpose, StoredMagicLink, StoredPasswordReset,
};
use crate::identity::oidc::{
    AuthorizationRequest, AuthorizationResponse, CodeChallengeMethod, OAuthClient,
    OidcDiscoveryDocument, OidcTokenResponse, RefreshBindContext, RegisterClientRequest,
    RpLogoutRequest, RpLogoutResult, StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::tokens::{
    self, IssueTokenRequest, JwksDocument, SigningKey, TokenClaims, TokenConfig, TokenPair,
};
use crate::identity::totp::{self, RecoveryCodes, StoredMfaState, TotpEnrollment, TotpSecret};
use crate::identity::types::{
    Agent, AgentCredential, AgentCredentialKind, AgentExport, AgentOwner, AgentStatus, BulkResult,
    ConsentExport, ConsentGrant, ConsentKey, ConsentListEntry, ConsentRecord,
    CreateAgentApiKeyRequest, CreateAgentApiKeyResponse, CreateAgentRequest,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    DemoSeedOutcome, DemoSeedSpec, FederationLinkExport, ImportClientRequest, ImportUserRequest,
    InvitationStatus, ListAgentsQuery, Organization, OrganizationInvitation,
    OrganizationMembership, OrganizationRole, OrganizationStatus, Page,
    PendingAuthorizationRequest, PlaintextApiKey, ProtectedResource,
    ProtectedResourceReconcileReport, Realm, RealmStatus, RegisterProtectedResourceRequest,
    RegisterUserRequest, RegisterUserResponse, RegistrationPolicy, RetiringSigningKeyExport,
    RevocationExport, Rfc8693Request, Rfc8693Response, ScimMappingExport, ScimMappingKind, Session,
    SessionContext, UpdateAgentRequest, UpdateOrganizationRequest, UpdateProtectedResourceRequest,
    UpdateRealmRequest, UpdateUserRequest, User, UserStatus, Webhook,
};
use crate::identity::validation;
use crate::identity::webauthn::{
    self, AuthenticationOptions, CeremonyType, CompleteAuthenticationParams,
    PendingWebAuthnChallenge, RegistrationOptions, StoredWebAuthnCredential, WebAuthnAuthResult,
    WebAuthnCredentialInfo,
};
use crate::identity::IdentityEngine;
use crate::storage::StorageEngine;

use super::retired_keys::KeyFamily;
use super::{
    audit_metadata, control, failure_count_is_forgotten, forget_failure_counts, hex_encode,
    parse_blob, prune_rate_tracker, remaining_lockout, scope_grant, user_search,
    validate_agent_capabilities, validate_claim_payload, AttemptTracker, ClientDataChallenge,
    EmbeddedIdentityEngine, RateTrackerLastFailure, SamlStoredKey, StoredEmailChangeToken,
    StoredEmailReservation, StoredEmailVerification, StoredPromptNoneTracker,
    StoredSlugReservation, TokenIssuanceContext, CLOCK_SKEW_SECS, EMAIL_CHANGE_TOKEN_EXPIRY_MICROS,
    EMAIL_RESERVED_MICROS, EMAIL_VERIFY_EXPIRY_MICROS, IMPORT_PIPELINE_DEPTH,
    PROMPT_NONE_MAX_PROBES, PROMPT_NONE_WINDOW_MICROS, RESTORE_PIPELINE_DEPTH,
    SESSION_PAGE_WALK_MAX,
};

impl IdentityEngine for EmbeddedIdentityEngine {
    fn check_ip_login_rate_limit(&self, realm_id: &RealmId, ip: &str) -> Result<(), IdentityError> {
        self.check_ip_login_rate_limit(realm_id, ip)
    }

    fn record_ip_login_attempt(&self, realm_id: &RealmId, ip: &str) {
        self.record_ip_login_attempt(realm_id, ip);
    }

    fn ip_login_retry_after_secs(&self, realm_id: &RealmId, ip: &str) -> u64 {
        let micros = self.ip_login_retry_after_micros(realm_id, ip);
        if micros <= 0 {
            return 0;
        }
        (micros as u64).div_ceil(1_000_000)
    }

    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_realm",
            });
        }
        super::validation::validate_realm_name(&request.name)?;

        let name_lower = request.name.to_ascii_lowercase();
        if self.config.reserved_slugs.iter().any(|r| r == &name_lower) {
            return Err(IdentityError::ReservedSlug {
                slug: request.name.clone(),
            });
        }

        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let sys_realm = keys::system_realm_id();
        let cooldown_key = keys::encode_realm_slug_reservation(&request.name);
        if let Some(bytes) = self
            .storage
            .get(&sys_realm, &cooldown_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(reservation) = serde_json::from_slice::<StoredSlugReservation>(&bytes) {
                let now_micros = self.clock.now().as_micros();
                if now_micros < reservation.expires_at_micros {
                    return Err(IdentityError::SlugInCooldown {
                        slug: request.name.clone(),
                    });
                }
                let _ = self.storage.delete(&sys_realm, &cooldown_key);
            }
        }

        let now = self.clock.now();
        let realm_id = RealmId::generate();
        let config = request.config.clone().unwrap_or_default();

        if let Some(ref wh) = config.pre_token_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        if let Some(ref wh) = config.approval_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        self.check_realm_argon2_floor(&config)?;

        let realm_signing_key = SigningKey::generate()?;

        let realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            RealmStatus::Active,
            config,
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let realm_key = keys::encode_realm_id(&realm_id);
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        self.realm_signing_keys
            .insert(realm_id.clone(), Arc::new(realm_signing_key));

        {
            let id = realm_id.clone();
            self.publish_control(Some(control::ControlOp::SetRealmStatus(
                id,
                RealmStatus::Active,
            )));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);
        let bytes = self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(b) => Ok(Some(Self::deserialize_realm(&b)?)),
            None => Ok(None),
        }
    }

    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError> {
        if name == keys::SYSTEM_REALM_NAME {
            return Ok(None);
        }
        let sys_realm = keys::system_realm_id();
        let name_key = keys::encode_realm_name(name);
        let id_bytes = self
            .storage
            .get(&sys_realm, &name_key)
            .map_err(Self::storage_err)?;
        match id_bytes {
            Some(b) => {
                if b.len() != 16 {
                    return Err(IdentityError::Serialization {
                        reason: "realm name index value has invalid length".to_string(),
                    });
                }
                let uuid =
                    uuid::Uuid::from_slice(&b).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid UUID in realm name index: {e}"),
                    })?;
                self.get_realm(&RealmId::new(uuid))
            }
            None => Ok(None),
        }
    }

    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError> {
        self.update_realm_impl(realm_id, request, "update_realm", None, |_| Ok(()))
            .map(|(_, realm)| realm)
    }

    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError> {
        crate::identity::mfa_policy::effective_mfa_requirement(
            self,
            realm_id,
            user_id,
            client_id,
            |config| self.role_requires_mfa(realm_id, user_id, config),
        )
    }

    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let sys_realm = keys::system_realm_id();
        let mut realm = self
            .get_realm(&sys_realm)?
            .ok_or(IdentityError::RealmNotFound)?;
        let setting = crate::identity::MfaSetting::from(Some(required));
        if realm.config().mfa_required == setting {
            return Ok(false);
        }
        let previous = crate::identity::realm_requires_mfa(realm.config());
        let mut config = realm.config().clone();
        config.mfa_required = setting;
        realm.set_config(config);
        realm.set_updated_at(self.clock.now());
        let realm_bytes = Self::serialize_realm(&realm)?;
        self.storage
            .put(&sys_realm, &keys::encode_realm_id(&sys_realm), &realm_bytes)
            .map_err(Self::storage_err)?;
        if previous != required {
            self.record_mfa_requirement_changed(&sys_realm, None, previous, required)?;
        }
        Ok(true)
    }

    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError> {
        let (status, operation) = if suspended {
            (RealmStatus::Suspended, "suspend_realm")
        } else {
            (RealmStatus::Active, "unsuspend_realm")
        };
        let request = UpdateRealmRequest {
            status: Some(status),
            ..UpdateRealmRequest::default()
        };
        self.update_realm_impl(
            realm_id,
            &request,
            operation,
            Some(audit_ctx),
            |realm| match realm.status() {
                RealmStatus::Active | RealmStatus::Suspended => Ok(()),
                _ => Err(IdentityError::RealmArchived),
            },
        )
    }

    #[allow(clippy::too_many_lines)]
    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "delete_realm",
            });
        }

        let ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let existing_realm = self.get_realm(realm_id)?;
        let realm_exists = existing_realm.is_some();

        if let Some(ref realm) = existing_realm {
            if !matches!(
                realm.status(),
                RealmStatus::Archived | RealmStatus::DeletingInProgress
            ) {
                return Err(IdentityError::RealmNotArchived);
            }
        }

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);

        if realm_exists {
            if let Some(ref t) = existing_realm {
                let mut in_progress = t.clone();
                in_progress.set_status(RealmStatus::DeletingInProgress);
                let in_progress_bytes =
                    serde_json::to_vec(&in_progress).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                self.storage
                    .put(&sys_realm, &realm_key, &in_progress_bytes)
                    .map_err(Self::storage_err)?;
                let id = realm_id.clone();
                self.publish_control(Some(control::ControlOp::SetRealmStatus(
                    id,
                    RealmStatus::DeletingInProgress,
                )));
            }
        }

        drop(ops_guard);

        self.flush_token_claims_cache();

        self.purge_realm_caches(realm_id);

        let cascade_count = self.estimate_cascade_count(realm_id);
        let chunk_size = self.config.cascade_chunk_size;
        let background_threshold = self.config.cascade_background_threshold;
        let now_micros = self.clock.now().as_micros();
        let slug_cooldown_secs = self.config.slug_cooldown_secs;

        if cascade_count > background_threshold {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                self.spawn_realm_cascade(
                    &handle,
                    realm_id,
                    existing_realm.as_ref(),
                    cascade_count,
                    now_micros,
                );

                return Ok(());
            }
        }

        let cascade_work_done = Self::run_realm_cascade(
            &self.storage,
            realm_id,
            existing_realm.as_ref(),
            chunk_size,
            now_micros,
            slug_cooldown_secs,
        )?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys.remove(&id);
            self.realm_retiring_keys.remove(&id);
            self.realm_id_token_rsa_keys.remove(&id);
            self.realm_id_token_rsa_retiring_keys.remove(&id);
            self.publish_control(Some(control::ControlOp::ForgetRealmStatus(id)));
        }
        self.purge_realm_caches(realm_id);
        self.audit.forget_realm(realm_id);

        if !realm_exists && !cascade_work_done {
            return Err(IdentityError::RealmNotFound);
        }

        self.record_audit(
            &sys_realm,
            None,
            AuditAction::RealmDeleted,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError> {
        self.sync_realm_key_epoch(realm_id);
        let active_key = self.get_or_load_realm_signing_key(realm_id)?;
        let mut jwks = active_key.to_jwks();

        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        for entry in self.get_or_load_realm_retiring_keys(realm_id).iter() {
            if entry.deadline_secs <= now_secs {
                continue;
            }
            jwks.keys.extend(entry.key.to_jwks().keys);
        }

        jwks.keys.extend(self.realm_id_token_rsa_jwks(realm_id));

        Ok(jwks)
    }

    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        oidc_params: crate::identity::ra_token::OidcParams,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            oidc_params,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            &key,
            now,
        )
    }

    fn generate_browser_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        return_to: Option<String>,
        mfa_proof: crate::identity::MfaProof,
        inbox_first_factor: bool,
        sign_in: crate::identity::SignInMethod,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate_browser(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            return_to,
            mfa_proof,
            inbox_first_factor,
            sign_in,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            &key,
            now,
        )
    }

    fn validate_ra_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        now: Timestamp,
    ) -> Result<crate::identity::ra_token::RaClaims, crate::identity::ra_token::RaTokenError> {
        use crate::identity::ra_token::RaTokenError;
        let key = self
            .get_or_load_realm_signing_key(realm_id)
            .map_err(|_| RaTokenError::InvalidSignature)?;
        let claims = crate::identity::ra_token::validate(token, key.public_key_bytes(), now)?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map(UserId::new)
            .map_err(|_| RaTokenError::MalformedClaims)?;
        match self.ra_generation(realm_id, &user_id) {
            Ok(current) if current == claims.generation => Ok(claims),
            _ => Err(RaTokenError::Revoked),
        }
    }

    fn consume_required_action_flow(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::ra_token::RaClaims,
    ) -> Result<(), IdentityError> {
        if claims.flow.is_empty() {
            return Err(IdentityError::InvalidToken);
        }
        let marker = keys::encode_consumed_ra_flow(&Self::sha256_hex(claims.flow.as_bytes()));
        let expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
        if self.claim_single_use(realm_id, &marker, expires_at)? {
            Ok(())
        } else {
            Err(IdentityError::InvalidToken)
        }
    }

    fn rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let sys_realm = keys::system_realm_id();
        let old_key = self.get_or_load_realm_signing_key(realm_id)?;
        let old_key_id = old_key.key_id().to_string();
        let old_pkcs8 = Zeroizing::new(old_key.pkcs8_bytes().to_vec());

        let (old_rsa, rsa_present) = match self.load_realm_id_token_rsa_key(realm_id) {
            Ok(Some(key)) => (Some(key), true),
            Ok(None) => (None, false),
            Err(e) => {
                tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 ID-token key could not be loaded; rotation replaces it with no \
                     grace window"
                );
                (None, true)
            }
        };
        let new_rsa = if rsa_present {
            Some(tokens::RsaIdTokenSigningKey::generate()?)
        } else {
            None
        };

        let new_key = SigningKey::generate()?;
        let new_pkcs8 = Zeroizing::new(new_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let new_stored = crate::identity::key_encryption::wrap_key(&new_pkcs8, kek)?;

        let mut puts: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(keys::encode_realm_signing_key(realm_id), new_stored)];
        let mut deletes: Vec<Vec<u8>> = Vec::new();

        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let revoking = grace_period_secs == 0;
        let cutoff = if revoking { None } else { Some(now_secs) };
        let purge = self.retiring_rows_to_purge(realm_id, KeyFamily::Ed25519, cutoff)?;
        let purged = purge.rows.len();
        deletes.extend(purge.rows);
        let mut retired = purge.kids;
        retired.push(old_key_id.clone());
        puts.extend(Self::retired_record_puts(
            realm_id,
            KeyFamily::Ed25519,
            &retired,
            now_secs,
        ));

        let deadline_secs = now_secs.saturating_add(grace_period_secs);
        if !revoking {
            let old_stored = crate::identity::key_encryption::wrap_key(&old_pkcs8, kek)?;
            puts.push((
                keys::encode_realm_retiring_key(realm_id, deadline_secs, &old_key_id),
                old_stored,
            ));
        }

        let rsa_rotation = self.plan_realm_id_token_rsa_rotation(
            realm_id,
            old_rsa.as_deref(),
            new_rsa.as_ref(),
            now_secs,
            deadline_secs,
            revoking,
            &mut puts,
            &mut deletes,
        )?;

        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(realm_id);
        puts.push(epoch_entry);
        self.storage
            .write_batch(&sys_realm, &puts, &deletes)
            .map_err(Self::storage_err)?;
        self.evict_realm_key_caches_locked(realm_id, epoch);

        let (rsa_old_kid, rsa_new_kid) = match &rsa_rotation {
            Some((old, new)) => (old.clone().unwrap_or_default(), new.clone()),
            None => (String::new(), String::new()),
        };
        tracing::info!(
            realm = %realm_id.as_uuid(),
            old_kid = %old_key_id,
            new_kid = %new_key.key_id(),
            rs256_old_kid = %rsa_old_kid,
            rs256_new_kid = %rsa_new_kid,
            grace_period_secs,
            deadline_secs,
            purged_retiring_keys = purged,
            outcome = if revoking {
                "every retired key for this realm is revoked"
            } else {
                "old key enters its grace period"
            },
            "signing key rotated"
        );

        Ok(())
    }

    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_user")?;
        self.create_user_with_status(realm_id, request, self.config.default_status, None)
    }

    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        email_verified: bool,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "provision_federated_user")?;
        let status = if email_verified {
            self.config.default_status
        } else {
            UserStatus::PendingVerification
        };
        self.create_user_record(realm_id, request, status, email_verified, None)
    }

    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError> {
        let realm_id = keys::system_realm_id();
        self.create_user_with_status(&realm_id, request, self.config.default_status, None)
    }

    fn get_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<User>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.user_lookup",
                "enduser.id" = %user_id,
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        let key = keys::encode_user_id(user_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;

        match bytes {
            Some(data) => Ok(Some(Self::deserialize_user(&data)?)),
            None => Ok(None),
        }
    }

    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError> {
        let normalized = validation::validate_email(email)?;
        let email_key = keys::encode_user_email(&normalized);

        let id_bytes = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;

        let Some(id_bytes) = id_bytes else {
            return Ok(None);
        };

        let user_id =
            keys::decode_user_id_value(&id_bytes).ok_or_else(|| IdentityError::Serialization {
                reason: "email index holds a malformed user id".to_string(),
            })?;

        self.get_user(realm_id, &user_id)
    }

    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_user_impl(realm_id, user_id, request, None)
    }

    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_user_impl(realm_id, user_id, None)
    }

    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_user_attributed",
            });
        }
        self.require_active_realm(realm_id)?;
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_users {
                    let prefix = keys::user_id_scan_prefix();
                    self.check_resource_quota(realm_id, "users", &prefix, max)?;
                }
            }
        }
        self.create_user_with_status(
            realm_id,
            request,
            self.config.default_status,
            Some(audit_ctx),
        )
    }

    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_user_impl(realm_id, user_id, request, Some(audit_ctx))
    }

    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_user_impl(realm_id, user_id, Some(audit_ctx))
    }

    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        let history_depth = self.vet_new_password(realm_id, user_id, password)?;
        self.store_vetted_password(realm_id, user_id, password, history_depth)
    }

    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        self.dummy_verify_for_realm(realm_id, password);
    }

    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration> {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let trackers = self.attempt_trackers.lock().expect("tracker lock");
        let tracker = trackers.get(&Self::tracker_key(realm_id, user_id))?;
        remaining_lockout(
            tracker,
            max_attempts,
            lockout_micros,
            self.clock.now().as_micros(),
        )
    }

    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration {
        let now = self.clock.now().as_micros();
        let tracker = {
            let trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
            trackers
                .get(&Self::mfa_tracker_key(realm_id, user_id))
                .and_then(|t| {
                    remaining_lockout(t, Self::MFA_MAX_ATTEMPTS, Self::MFA_LOCKOUT_MICROS, now)
                })
        };
        let (_, window_ends) = self.mfa_guess_window(user_id);
        let window = std::time::Duration::from_micros(
            u64::try_from(window_ends.as_micros().saturating_sub(now)).unwrap_or(0),
        );
        tracker.map_or(window, |t| t.max(window))
    }

    fn dummy_verify_password(&self, password: &CleartextPassword) {
        let _ = credentials::verify_hash(password, &self.dummy_hash);
    }

    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError> {
        self.check_allowed_auth_method(realm_id, "password")?;

        if let Err(locked) = self.check_rate_limit(realm_id, user_id) {
            self.dummy_verify_for_realm(realm_id, password);
            return Err(locked);
        }

        let user = self.get_user(realm_id, user_id)?;
        if user.is_none() {
            self.dummy_verify_for_realm(realm_id, password);
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
            return Err(IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            });
        }

        let cred_key = keys::encode_credential_key(user_id);
        let cred_bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        let Some(cred_bytes) = cred_bytes else {
            self.dummy_verify_for_realm(realm_id, password);
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
            return Err(IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            });
        };

        let cred = Self::deserialize_credential(&cred_bytes)?;
        let credential_cfg = self.credential_config_for_realm(realm_id)?;
        let (matches, needs_pepper_rehash) =
            credentials::verify_password_with_pepper(password, &cred, &credential_cfg)?;

        if matches {
            self.clear_attempts(realm_id, user_id);

            let max_age_days = self
                .password_policy_for_realm(realm_id)?
                .and_then(|p| p.max_age_days);
            if let Some(days) = max_age_days {
                let max_age_micros = i64::from(days) * 24 * 60 * 60 * 1_000_000;
                let now = self.clock.now().as_micros();
                if now - cred.created_at > max_age_micros {
                    return Err(IdentityError::PasswordExpired);
                }
            }

            let needs_algo_upgrade = cred.algorithm != credentials::PasswordAlgorithm::Argon2id;
            let needs_param_rehash = !needs_algo_upgrade
                && credentials::argon2_params_need_rehash(&cred.hash, &credential_cfg);

            if needs_algo_upgrade || needs_param_rehash || needs_pepper_rehash {
                let now = self.clock.now().as_micros();
                let mut upgraded = credentials::hash_password(password, &credential_cfg, now)?;
                upgraded.created_at = cred.created_at;
                let upgraded_bytes = Self::serialize_credential(&upgraded)?;
                self.storage
                    .put(realm_id, &cred_key, &upgraded_bytes)
                    .map_err(Self::storage_err)?;
            }
        } else {
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
        }

        Ok(matches)
    }

    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        if self
            .check_allowed_auth_method(realm_id, "password")
            .is_err()
        {
            return Ok(false);
        }
        let cred_key = keys::encode_credential_key(user_id);
        Ok(self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .is_some())
    }

    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        let matches = self.verify_password(realm_id, user_id, old_password)?;
        if !matches {
            return Err(IdentityError::InvalidCredential {
                reason: "old password does not match".to_string(),
            });
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;
        self.set_password(realm_id, user_id, new_password)?;
        let retention = self.sv_retention_secs(realm_id);
        if let Err(e) = self.bump_user_sv_inner(realm_id, user_id, retention) {
            tracing::warn!(realm=%realm_id, user=%user_id.as_uuid(), error=%e, "sv bump on password change failed");
        }
        Ok(())
    }

    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        use sha2::Digest as _;
        let token_hash = hex::encode(sha2::Sha256::digest(ra_session_token.as_bytes()));
        let marker = keys::encode_consumed_ra_password(&token_hash);
        let lock = self.token_redemption_lock(&format!("ra-password:{token_hash}"));
        let _guard = lock.lock().expect("token_redemption_lock poisoned");
        if !self.claim_single_use(realm_id, &marker, ra_expires_at)? {
            return Err(IdentityError::InvalidToken);
        }
        let result = match self.change_password(realm_id, user_id, current_password, new_password) {
            Err(IdentityError::CredentialNotFound) => {
                self.set_password(realm_id, user_id, new_password)
            }
            other => other,
        };
        if result.is_err() {
            if let Err(e) = self.storage.delete(realm_id, &marker) {
                tracing::warn!(error = %e, "failed to release a refused UPDATE_PASSWORD claim");
            }
        }
        result
    }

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
        self.require_active_realm(realm_id)?;
        let session = {
            let row_lock = self.session_row_lock(realm_id, session_id);
            // INVARIANT: guard held only across the sync load + revoke + persist; no .await in scope.
            let _row = row_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut session = self
                .load_session_raw(realm_id, session_id)?
                .ok_or(IdentityError::SessionNotFound)?;
            session.revoke();
            self.persist_session(realm_id, &session)?;
            session
        };
        self.bump_ra_generation(realm_id, session.user_id())?;

        let sfam_prefix = keys::encode_session_grant_family_prefix(session_id);
        let sfam_end = keys::prefix_end(&sfam_prefix);
        if let Ok(entries) = self.storage.scan(realm_id, &sfam_prefix, &sfam_end) {
            for entry in &entries {
                let family_id =
                    std::str::from_utf8(&entry.key[sfam_prefix.len()..]).unwrap_or_default();
                if family_id.is_empty() {
                    continue;
                }
                let family_key = keys::encode_grant_family(family_id);
                let lock = self.grant_family_lock(realm_id, family_id);
                // INVARIANT: guard held only across the sync re-read + revoke-write; no .await in scope.
                let Ok(_guard) = lock.lock() else {
                    continue;
                };
                if let Ok(Some(fbytes)) = self.storage.get(realm_id, &family_key) {
                    if let Ok(mut fam) = serde_json::from_slice::<StoredGrantFamily>(&fbytes) {
                        if !fam.revoked {
                            if let Err(e) = self.mark_grant_family_revoked(realm_id, &fam) {
                                tracing::warn!(
                                    error = %e,
                                    "session revoke: grant family tombstone not written"
                                );
                            }
                            fam.revoked = true;
                            if let Ok(updated) = serde_json::to_vec(&fam) {
                                let _ = self.storage.put(realm_id, &family_key, &updated);
                            }
                        }
                    }
                }
            }
        }

        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if realm.config().session_version.enabled {
                let retention = realm.config().session_version.delta_retention_seconds;
                if let Err(e) = self.sv_store.bump(realm_id, session_id, retention) {
                    tracing::warn!(
                        session = %session_id.as_uuid(),
                        error = %e,
                        "sv bump failed on session revoke"
                    );
                }
            }
        }

        let audit_ctx = AuditContext {
            actor: Actor::User(session.user_id().clone()),
            metadata: None,
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::SessionRevoked,
            "session",
            &session_id.as_uuid().to_string(),
        )?;

        self.bump_control_epoch();

        Ok(())
    }

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check + persist; no .await in scope.
        let row = row_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut session = self.refreshable_session_locked(realm_id, session_id)?;

        session.refresh(self.clock.now(), self.config.session.ttl_micros);
        self.persist_session(realm_id, &session)?;
        drop(row);

        Ok(session)
    }

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let prefix = keys::encode_user_sessions_prefix(user_id);
        let end = keys::prefix_end(&prefix);

        let index_entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Session> = Vec::new();
        for entry in &index_entries {
            let key_str = String::from_utf8_lossy(&entry.key);
            let Some(session_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(session_uuid) = session_uuid_str.parse::<uuid::Uuid>() else {
                continue;
            };
            let session_id = SessionId::new(session_uuid);
            let session_key = keys::encode_session_id(&session_id);
            if let Some(data) = self
                .storage
                .get(realm_id, &session_key)
                .map_err(Self::storage_err)?
            {
                let session: Session = Self::deserialize_session(&data)?;
                all.push(session);
            }
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let prefix = keys::live_session_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            if let Some(session) = self.live_session_record(realm_id, &entry.key)? {
                items.push(session);
            }
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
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
        self.require_active_realm(realm_id)?;
        self.bump_ra_generation(realm_id, user_id)?;
        let mut offset = 0u64;
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut revoked: u32 = 0;
        let now = self.clock.now();

        loop {
            let result = self.list_sessions_by_user(
                realm_id,
                user_id,
                &crate::core::PageRequest::new(offset, batch),
            )?;
            let n = result.items.len() as u64;

            for session in &result.items {
                if let Some(keep_id) = keep {
                    if session.id() == keep_id {
                        continue;
                    }
                }
                if session.is_valid(now) {
                    match self.revoke_session(realm_id, session.id()) {
                        Ok(()) => revoked += 1,
                        Err(IdentityError::SessionNotFound) => {}
                        Err(e) => return Err(e),
                    }
                }
            }

            if n == 0 || offset + n >= result.total {
                break;
            }
            offset += n;
        }

        if revoked > 0 {
            let ctx = AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: Some(AuditMetadata::of(&audit_metadata::SessionsRevoked {
                    user_id: user_id.as_uuid().to_string(),
                    count: revoked,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::SessionsRevoked,
                "user",
                &user_id.as_uuid().to_string(),
            )?;
        }

        Ok(revoked)
    }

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

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &crate::identity::OperatorTokenIssuer,
    ) -> Result<crate::identity::OperatorToken, IdentityError> {
        self.issue_operator_token_impl(user_id, ttl, issuer)
    }

    #[allow(clippy::too_many_lines)]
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
        let granted_set: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        let sentinel_client =
            OAuthClient::new(ClientId::generate(), "session".to_string(), Vec::new(), now);
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);

        let oid_ref = ctx.oid.as_deref();

        let org_slug_owned: Option<String> = if let Some(oid_str) = oid_ref {
            match oid_str.parse::<crate::core::OrganizationId>() {
                Ok(org_id) => match self.get_organization(realm_id, &org_id) {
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
                },
                Err(_) => {
                    tracing::warn!(
                        oid = oid_str,
                        "oid is not a valid OrganizationId; org_groups omitted"
                    );
                    None
                }
            }
        } else {
            None
        };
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
                Some(scope_str.as_str())
            },
            Some(&session_id.as_uuid().to_string()),
            &roles,
            &groups,
            &permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = ctx.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }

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
        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);
        let effective_token_cfg = TokenConfig {
            access_token_ttl_secs: access_ttl_secs,
            refresh_token_ttl_secs: refresh_ttl_secs,
            ..self.config.token.clone()
        };
        let realm_issuer = self.realm_issuer_url(realm_id);
        let effective_perms = if authz_mode == AccessTokenAuthorization::Embedded {
            &permissions
        } else {
            &empty_perm_strs
        };
        let sv_claim = self.get_realm(realm_id).ok().flatten().and_then(|realm| {
            if realm.config().session_version.enabled {
                Some(self.get_session_sv(realm_id, session_id))
            } else {
                None
            }
        });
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
            roles: if authz_mode == AccessTokenAuthorization::Embedded {
                &roles
            } else {
                &[]
            },
            groups: if authz_mode == AccessTokenAuthorization::Embedded {
                &groups
            } else {
                &[]
            },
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

        let family = crate::identity::oidc::StoredGrantFamily {
            family_id: family_id.clone(),
            current_refresh_hash: Self::sha256_hex(pair.refresh_token().as_bytes()),
            session_id: session_id.clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + effective_token_cfg.refresh_token_ttl_secs * 1_000_000,
            ),
            client_id: ctx.client_id.clone(),
            resources: ctx.resource.iter().cloned().collect(),
            amr_values: Vec::new(),
            bound_jkt: ctx.dpop_jkt.clone(),
            scope_narrowed: resolved.scope_narrowed,
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(
                realm_id,
                &keys::encode_grant_family(&family_id),
                &family_bytes,
            )
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(session_id, &family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;

        Ok(pair)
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

    fn jwks(&self) -> JwksDocument {
        let mut keys = vec![self.signing_key.to_jwk()];
        let sys_realm = keys::system_realm_id();
        match self.realm_jwks(&sys_realm) {
            Ok(realm_doc) => {
                let seen: std::collections::HashSet<String> =
                    keys.iter().map(|k| k.kid.clone()).collect();
                for k in realm_doc.keys {
                    if !seen.contains(&k.kid) {
                        keys.push(k);
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to include system-realm key in global JWKS");
            }
        }
        JwksDocument { keys }
    }

    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.register_client_inner(realm_id, request)
    }

    #[allow(clippy::too_many_lines)]
    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(
            realm_id,
            request,
            None,
            crate::identity::MfaProof::None,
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
        self.authorization_scopes_inner(realm_id, user_id, client_id, scope, resource, organization)
    }

    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: crate::identity::MfaProof,
        session_id: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(realm_id, request, None, mfa_proof, session_id)
    }

    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(
            realm_id,
            request,
            Some(bearer),
            crate::identity::MfaProof::None,
            None,
        )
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
    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError> {
        self.exchange_authorization_code_inner(realm_id, request)
    }

    fn oidc_discovery(&self) -> OidcDiscoveryDocument {
        self.oidc_discovery_inner()
    }

    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError> {
        self.realm_oidc_discovery_inner(realm_id)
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
    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::ClientCredentialsRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.client_credentials_token_inner(realm_id, request)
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
    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::JwtBearerRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.jwt_bearer_token_inner(realm_id, request)
    }

    fn verify_client_assertion(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError> {
        self.verify_client_assertion_inner(realm_id, client_id, assertion)
    }

    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request_jwt: &str,
    ) -> Result<crate::identity::oidc::JarClaims, IdentityError> {
        self.verify_jar_inner(realm_id, client_id, request_jwt)
    }

    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DeviceAuthorizationRequest,
    ) -> Result<crate::identity::oidc::DeviceAuthorizationResponse, IdentityError> {
        self.device_authorize_inner(realm_id, request)
    }

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.approve_device_inner(
            realm_id,
            user_code,
            user_id,
            crate::identity::MfaProof::None,
        )
    }

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: crate::identity::MfaProof,
    ) -> Result<(), IdentityError> {
        self.approve_device_inner(realm_id, user_code, user_id, mfa_proof)
    }

    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<crate::identity::oidc::PendingDeviceAuthorization>, IdentityError> {
        self.pending_device_authorization_inner(realm_id, user_code)
    }

    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.deny_device_inner(realm_id, user_code, user_id)
    }

    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError> {
        self.poll_device_token_inner(realm_id, device_code, client_id, dpop_jkt)
    }

    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<crate::identity::oidc::PushedAuthorizationResponse, IdentityError> {
        self.push_authorization_request_inner(realm_id, request)
    }

    fn consume_par(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
    ) -> Result<crate::identity::oidc::StoredPushedAuthorizationRequest, IdentityError> {
        self.consume_par_inner(realm_id, request_uri)
    }

    fn revoke_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenRevocationRequest,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_token_inner(realm_id, request)
    }

    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
    ) -> Result<crate::identity::oidc::IntrospectionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::IntrospectionResponse::inactive());
        }
        self.introspect_token_inner(realm_id, request)
    }

    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DecidePermissionRequest,
    ) -> Result<crate::identity::oidc::DecidePermissionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::DecidePermissionResponse { allowed: false });
        }
        self.decide_token_permission_inner(realm_id, request)
    }

    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<crate::identity::oidc::LiveTokenAuthority, IdentityError> {
        self.live_token_authority_inner(realm_id, claims, org_id, narrow_scope)
    }

    #[cfg(feature = "dev-endpoints")]
    fn dev_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        Ok(self
            .load_mfa_state(realm_id, user_id)?
            .filter(|state| state.enabled)
            .map(|state| state.secret_base32.clone()))
    }

    fn enroll_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<TotpEnrollment, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        if let Some(existing) = self.load_mfa_state(realm_id, user_id)? {
            if existing.enabled {
                return Err(IdentityError::MfaAlreadyEnabled);
            }
        }

        let secret = TotpSecret::generate()?;
        let secret_base32 = secret.to_base32();
        let provisioning_uri =
            totp::generate_provisioning_uri(&secret_base32, user.email(), "Hearth");
        let recovery_codes = totp::generate_recovery_codes()?;

        let state = StoredMfaState {
            secret_base32: secret_base32.clone(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: Some(recovery_codes.clone()),
        };
        self.save_mfa_state(realm_id, user_id, &state)?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(TotpEnrollment {
            secret_base32,
            provisioning_uri,
            recovery_codes: RecoveryCodes::new(recovery_codes),
        })
    }

    #[allow(clippy::cast_sign_loss)]
    fn verify_totp_enrollment(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if state.enabled {
            return Err(IdentityError::MfaAlreadyEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&state.secret_base32)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let matched_step = totp::validate_totp(secret.as_bytes(), code, now_secs, None)
            .map(|step| {
                self.claim_totp_step(realm_id, user_id, step)
                    .map(|won| won.then_some(step))
            })
            .transpose()?
            .flatten();

        if let Some(step) = matched_step {
            let recovery_hashes = if let Some(ref codes) = state.pending_recovery_codes {
                totp::hash_recovery_codes(codes, &self.config.credential)?
            } else {
                state.recovery_code_hashes.clone()
            };

            state.enabled = true;
            state.last_used_step = Some(step);
            state.enabled_at = Some(self.clock.now().as_micros());
            state.recovery_code_hashes = recovery_hashes;
            state.pending_recovery_codes = None;
            self.save_mfa_state(realm_id, user_id, &state)?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::MfaEnabled,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp_enrollment");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    #[allow(clippy::cast_sign_loss)]
    fn verify_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&state.secret_base32)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let matched_step =
            totp::validate_totp(secret.as_bytes(), code, now_secs, state.last_used_step)
                .map(|step| {
                    self.claim_totp_step(realm_id, user_id, step)
                        .map(|won| won.then_some(step))
                })
                .transpose()?
                .flatten();

        if let Some(step) = matched_step {
            state.last_used_step = Some(step);
            self.save_mfa_state(realm_id, user_id, &state)?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::CredentialVerified,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    fn verify_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let idx = match totp::verify_recovery_code(code, &state.recovery_code_hashes)? {
            Some(i) => match state.recovery_code_hashes[i].as_deref() {
                Some(stored_hash)
                    if self.claim_recovery_code(realm_id, user_id, stored_hash)? =>
                {
                    Some(i)
                }
                _ => None,
            },
            None => None,
        };
        match idx {
            Some(i) => {
                state.recovery_code_hashes[i] = None;
                self.save_mfa_state(realm_id, user_id, &state)?;
                self.clear_mfa_attempts(realm_id, user_id);
                self.release_mfa_guesses(realm_id, user_id);
                self.record_audit(
                    realm_id,
                    Some(&AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: None,
                    }),
                    AuditAction::CredentialVerified,
                    "credential",
                    &user_id.as_uuid().to_string(),
                )?;
                Ok(())
            }
            None => {
                self.record_mfa_failed_attempt(realm_id, user_id);
                self.emit_mfa_failed_audit(realm_id, user_id, "recovery_code");
                Err(IdentityError::InvalidMfaCode)
            }
        }
    }

    fn disable_mfa(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        let state = self.load_mfa_state(realm_id, user_id)?;
        match state {
            Some(s) if s.enabled => {
                let key = keys::encode_mfa_totp_key(user_id);
                self.storage
                    .delete(realm_id, &key)
                    .map_err(Self::storage_err)?;
                self.clear_mfa_attempts(realm_id, user_id);
                self.record_audit(
                    realm_id,
                    Some(&AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: None,
                    }),
                    AuditAction::MfaDisabled,
                    "credential",
                    &user_id.as_uuid().to_string(),
                )?;
                if let Err(e) = self.revoke_all_user_sessions(realm_id, user_id, None) {
                    tracing::warn!(
                        user_id = %user_id.as_uuid(),
                        error = %e,
                        "revoke_all_user_sessions failed on disable_mfa"
                    );
                }
                Ok(())
            }
            _ => Err(IdentityError::MfaNotEnabled),
        }
    }

    fn mfa_enabled(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) => Ok(state.enabled),
            None => Ok(false),
        }
    }

    fn has_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        Ok(self.held_second_factors(realm_id, user_id)?.any())
    }

    fn has_passkey_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        Ok(self.held_second_factors(realm_id, user_id)?.webauthn)
    }

    fn check_second_factor_budget(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.check_mfa_rate_limit(realm_id, user_id)
    }

    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId) {
        self.record_mfa_failed_attempt(realm_id, user_id);
    }

    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId) {
        self.clear_mfa_attempts(realm_id, user_id);
    }

    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let Some(ip) = client_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) else {
            return Ok(());
        };
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        match realm.config().cidr_policy.as_ref() {
            Some(policy) if crate::abuse::runtime::cidr_policy_denies(policy, ip) => {
                Err(IdentityError::Unauthorized)
            }
            _ => Ok(()),
        }
    }

    fn burn_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn is_mfa_nonce_burned(&self, realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        let result = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(result.is_some())
    }

    fn redeem_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<bool, IdentityError> {
        let lock = self.token_redemption_lock(nonce);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn load_pending_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<Vec<String>>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if !state.enabled => Ok(state.pending_recovery_codes),
            _ => Ok(None),
        }
    }

    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if !state.enabled => Ok(Some(state.secret_base32)),
            _ => Ok(None),
        }
    }

    fn regenerate_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<String>, IdentityError> {
        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        let codes = totp::generate_recovery_codes()?;
        let hashes = totp::hash_recovery_codes(&codes, &self.config.credential)?;
        state.recovery_code_hashes = hashes;
        state.pending_recovery_codes = None;
        self.save_mfa_state(realm_id, user_id, &state)?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(codes)
    }

    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        self.require_mfa_method(realm_id, "webauthn")?;
        self.get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let now = self.clock.now().as_micros();
        self.webauthn_challenges.cleanup_expired(now);

        let challenge = webauthn::generate_challenge()?;
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: Some(user_id.clone()),
            ceremony_type: CeremonyType::Registration,
            created_at: now,
        };
        self.webauthn_challenges.insert(pending);

        Ok(challenge)
    }

    fn complete_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        let require_uv = self.realm_requires_user_verification(realm_id);
        self.complete_webauthn_registration_inner(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            require_uv,
        )
    }

    fn complete_webauthn_registration_user_verified(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        self.complete_webauthn_registration_inner(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            true,
        )
    }

    fn start_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        if let Some(uid) = user_id {
            self.get_user(realm_id, uid)?
                .ok_or(IdentityError::UserNotFound)?;
        }

        let now = self.clock.now().as_micros();
        self.webauthn_challenges.cleanup_expired(now);

        let challenge = webauthn::generate_challenge()?;
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: user_id.cloned(),
            ceremony_type: CeremonyType::Authentication,
            created_at: now,
        };
        self.webauthn_challenges.insert(pending);

        Ok(challenge)
    }

    fn complete_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        let credential_id = params.credential_id;
        let client_data_json = params.client_data_json;
        let authenticator_data = params.authenticator_data;
        let signature = params.signature;
        let user_handle = params.user_handle;
        let origin = params.origin;

        let client_data: ClientDataChallenge =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnAuthenticationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data.challenge.as_deref().ok_or_else(|| {
            IdentityError::WebAuthnAuthenticationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
            }
        })?;

        let pending = self
            .webauthn_challenges
            .redeem(challenge_b64, realm_id, CeremonyType::Authentication)
            .map_err(|e| IdentityError::WebAuthnAuthenticationFailed {
                reason: e.reason().to_string(),
            })?;

        let now = self.clock.now().as_micros();
        if now - pending.created_at > 5 * 60 * 1_000_000 {
            return Err(IdentityError::WebAuthnAuthenticationFailed {
                reason: "challenge expired".to_string(),
            });
        }

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        let owner_user_id = if let Some(uid) = pending.user_id.as_ref() {
            uid.clone()
        } else {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            let user_uuid_bytes = self
                .storage
                .get(realm_id, &disc_key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
            let uuid_str = std::str::from_utf8(&user_uuid_bytes).map_err(|_| {
                IdentityError::Serialization {
                    reason: "invalid user UUID in discoverable index".to_string(),
                }
            })?;
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|_| IdentityError::Serialization {
                    reason: "invalid user UUID format in discoverable index".to_string(),
                })?;
            UserId::new(uuid)
        };

        let cred_key = keys::encode_webauthn_credential(&owner_user_id, &cred_id_b64);
        let stored_bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
        let stored: StoredWebAuthnCredential =
            serde_json::from_slice(&stored_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let result = webauthn::complete_authentication(
            &pending,
            &stored,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
            origin,
        )?;

        if self.realm_requires_user_verification(realm_id) && !result.user_verified() {
            return Err(IdentityError::InvalidAssertion {
                reason: "realm policy requires user verification; the authenticator proved user \
                         presence only"
                    .to_string(),
            });
        }

        if pending.user_id.is_none() && result.user_id() != &owner_user_id {
            return Err(IdentityError::InvalidAssertion {
                reason: "userHandle does not match credential owner".into(),
            });
        }

        let mut updated = stored;
        updated.sign_count = result.sign_count();
        let updated_bytes =
            serde_json::to_vec(&updated).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &cred_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        Ok(result)
    }

    fn list_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError> {
        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut results = Vec::with_capacity(entries.len());
        for entry in &entries {
            let stored: StoredWebAuthnCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let cred_id = URL_SAFE_NO_PAD
                .decode(&stored.credential_id_b64)
                .map_err(|e| IdentityError::Serialization {
                    reason: format!("invalid credential ID: {e}"),
                })?;
            results.push(WebAuthnCredentialInfo {
                credential_id: cred_id,
                algorithm: stored.algorithm,
                discoverable: stored.discoverable,
                name: stored.name.clone(),
            });
        }

        Ok(results)
    }

    fn revoke_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        let cred_key = keys::encode_webauthn_credential(user_id, &cred_id_b64);
        let existing = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        if existing.is_none() {
            return Err(IdentityError::WebAuthnCredentialNotFound);
        }

        let stored: StoredWebAuthnCredential =
            serde_json::from_slice(&existing.expect("checked above")).map_err(|e| {
                IdentityError::Serialization {
                    reason: e.to_string(),
                }
            })?;

        self.storage
            .delete(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        if stored.discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            self.storage
                .delete(realm_id, &disc_key)
                .map_err(Self::storage_err)?;
        }

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError> {
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);
        let cred_key = keys::encode_webauthn_credential(user_id, &cred_id_b64);

        let existing = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::WebAuthnCredentialNotFound)?;

        let mut stored: StoredWebAuthnCredential =
            serde_json::from_slice(&existing).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let trimmed = name.trim();
        stored.name = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };

        let bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &cred_key, &bytes)
            .map_err(Self::storage_err)?;

        Ok(())
    }

    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.check_allowed_auth_method(realm_id, "magic_link")?;

        let normalized = validation::validate_email(email)?;

        self.check_magic_link_rate_limit(realm_id, &normalized)?;

        let user_id = self
            .get_user_by_email(realm_id, &normalized)?
            .map(|u| u.id().as_uuid().to_string());

        let ml_prefix = keys::magic_link_token_scan_prefix();
        let ml_end = crate::storage::prefix_scan_end(&ml_prefix);
        let now_micros = self.clock.now().as_micros();
        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        if let Ok(entries) = self.storage.scan(realm_id, &ml_prefix, &ml_end) {
            for entry in entries {
                if let Ok(mut prior) = serde_json::from_slice::<StoredMagicLink>(&entry.value) {
                    let age = now_micros - prior.created_at_micros;
                    if !prior.used && prior.email == normalized && age < expiry_micros {
                        prior.used = true;
                        if let Ok(val) = serde_json::to_vec(&prior) {
                            let _ = self.storage.put(realm_id, &entry.key, &val);
                        }
                    }
                }
            }
        }

        let token = magic_link::generate_magic_link_token()?;

        let token_hash = Self::sha256_hex(token.as_str().as_bytes());

        let now = self.clock.now().as_micros();
        let stored = StoredMagicLink {
            email: normalized.clone(),
            user_id,
            created_at_micros: now,
            used: false,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_magic_link_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_magic_link_request(realm_id, &normalized);

        Ok(MagicLinkResponse::new(token.as_str().to_string()))
    }

    fn validate_magic_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<UserId, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_magic_link_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::MagicLinkTokenInvalid)?;

        let mut stored: StoredMagicLink =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_magic_link(&token_hash),
            Timestamp::from_micros(stored.created_at_micros.saturating_add(expiry_micros)),
        )? {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        if let Some(user_id_str) = &stored.user_id {
            let uuid =
                uuid::Uuid::parse_str(user_id_str).map_err(|e| IdentityError::Serialization {
                    reason: format!("invalid stored user_id: {e}"),
                })?;
            Ok(UserId::new(uuid))
        } else {
            self.require_jit_registration_allowed(realm_id, &stored.email)?;
            let request = crate::identity::types::CreateUserRequest {
                email: stored.email.clone(),
                display_name: stored.email.clone(),
                ..Default::default()
            };
            let user = self.create_user(realm_id, &request)?;
            Ok(user.id().clone())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "register_user",
            });
        }
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();

        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name = if request.display_name.trim().is_empty() {
            let synthesized = format!("{first_name} {last_name}").trim().to_string();
            if synthesized.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "Display name or first/last name is required".to_string(),
                });
            }
            validation::validate_display_name(&synthesized)?
        } else {
            validation::validate_display_name(&request.display_name)?
        };
        validation::validate_password_length(request.password.as_bytes())?;
        validation::validate_password_floor(request.password.as_bytes())?;
        if let Some(pw_policy) = realm.config().password_policy.as_ref() {
            validation::validate_password_against_policy(
                request.password.as_bytes(),
                pw_policy,
                Some(&display_name),
                Some(&email),
            )?;
        }

        match &policy {
            RegistrationPolicy::Disabled => {
                return Err(IdentityError::RegistrationDisabled);
            }
            RegistrationPolicy::Open => {}
            RegistrationPolicy::DomainRestricted(allowed) => {
                let at = email.find('@').ok_or_else(|| IdentityError::InvalidInput {
                    reason: "email must contain '@'".to_string(),
                })?;
                let domain = &email[at + 1..];
                let ok = allowed.iter().any(|d| d.eq_ignore_ascii_case(domain));
                if !ok {
                    return Err(IdentityError::RegistrationDomainNotAllowed {
                        domain: domain.to_string(),
                    });
                }
            }
            RegistrationPolicy::InviteOnly => {
                let Some(token) = request.invitation_token.as_deref() else {
                    return Err(IdentityError::RegistrationRequiresInvitation);
                };
                let token_hash = Self::sha256_hex(token.as_bytes());
                let key = keys::encode_invitation_token(&token_hash);
                let bytes = self
                    .storage
                    .get(realm_id, &key)
                    .map_err(Self::storage_err)?
                    .ok_or(IdentityError::RegistrationRequiresInvitation)?;
                let invitation: OrganizationInvitation =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                if !invitation.email().eq_ignore_ascii_case(&email)
                    || invitation.status() != InvitationStatus::Pending
                {
                    return Err(IdentityError::RegistrationRequiresInvitation);
                }
            }
        }

        self.check_registration_rate_limit(realm_id, &email, request.client_ip.as_deref())?;

        self.record_registration_attempt(realm_id, &email, request.client_ip.as_deref());

        self.refuse_breached_password(realm_id, &request.password, "registration")?;

        let email_key = keys::encode_user_email(&email);
        let existing = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;
        if existing.is_some() {
            let discarded = credentials::hash_password(
                &request.password,
                &self.config.credential,
                self.clock.now().as_micros(),
            );
            drop(discarded);
            let fake = magic_link::generate_magic_link_token()?;
            return Ok(RegisterUserResponse {
                user_id: UserId::generate(),
                verification_token: fake.as_str().to_string(),
            });
        }

        let user = self.create_user_with_status(
            realm_id,
            &CreateUserRequest {
                email: email.clone(),
                display_name,
                first_name,
                last_name,
                ..Default::default()
            },
            UserStatus::PendingVerification,
            None,
        )?;

        if let Err(e) = self.set_password(realm_id, user.id(), &request.password) {
            if let Err(cleanup) = self.delete_user(realm_id, user.id()) {
                tracing::warn!(
                    error = %cleanup,
                    "register_user: could not remove the account after a refused password"
                );
            }
            return Err(e);
        }

        let verification_token = self.issue_email_verification_token(realm_id, user.id())?;

        let new_user_id = user.id().clone();
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::Anonymous,
                metadata: None,
            }),
            AuditAction::UserCreated,
            "user",
            &new_user_id.as_uuid().to_string(),
        )?;

        Ok(RegisterUserResponse {
            user_id: new_user_id,
            verification_token,
        })
    }

    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError> {
        self.require_active_realm(realm_id)?;
        let normalized = validation::validate_email(email)?;

        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let Some(user) = self.get_user_by_email(realm_id, &normalized)? else {
            self.record_password_reset_request(realm_id, &normalized);
            return Ok(None);
        };

        let token =
            self.issue_password_link(realm_id, user.id(), &normalized, PasswordLinkPurpose::Reset)?;

        Ok(Some(token))
    }

    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<crate::identity::PasswordEmail, IdentityError> {
        use crate::identity::{PasswordEmail, PasswordEmailKind};

        self.require_active_realm(realm_id)?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.check_allowed_auth_method(realm_id, "password")?;
        let normalized = validation::validate_email(user.email())?;
        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let has_password = self
            .storage
            .get(realm_id, &keys::encode_credential_key(user_id))
            .map_err(Self::storage_err)?
            .is_some();
        let (kind, purpose) = if has_password {
            (PasswordEmailKind::Reset, PasswordLinkPurpose::Reset)
        } else {
            (PasswordEmailKind::Setup, PasswordLinkPurpose::Setup)
        };
        let token = self.issue_password_link(realm_id, user_id, &normalized, purpose)?;
        Ok(PasswordEmail {
            kind,
            email: user.email().to_string(),
            token,
        })
    }

    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<crate::identity::PasswordEmailKind>, IdentityError> {
        use crate::identity::PasswordEmailKind;

        let key = keys::encode_password_reset_token(&Self::sha256_hex(token.as_bytes()));
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if !self.password_link_is_live(realm_id, &stored)? {
            return Ok(None);
        }
        Ok(Some(match stored.purpose {
            PasswordLinkPurpose::Reset => PasswordEmailKind::Reset,
            PasswordLinkPurpose::Setup => PasswordEmailKind::Setup,
        }))
    }

    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        self.require_active_realm(realm_id)?;
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_password_reset_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?;

        let mut stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);
        if stored.created_at_micros < self.password_reset_watermark(realm_id, &user_id)? {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let current_email = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?
            .email()
            .to_string();
        if !current_email.eq_ignore_ascii_case(&stored.email) {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let expiry_micros = self.password_link_ttl_micros(realm_id, stored.purpose);
        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let history_depth = self.vet_new_password(realm_id, &user_id, new_password)?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_password_reset(&token_hash),
            Timestamp::from_micros(stored.created_at_micros.saturating_add(expiry_micros)),
        )? {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }
        self.store_vetted_password(realm_id, &user_id, new_password, history_depth)?;

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        {
            let mut offset = 0u64;
            let batch = crate::core::MAX_PAGE_LIMIT;
            loop {
                let page = self.list_sessions_by_user(
                    realm_id,
                    &user_id,
                    &crate::core::PageRequest::new(offset, batch),
                )?;
                let n = page.items.len() as u64;
                for session in &page.items {
                    if let Err(e) = self.revoke_session(realm_id, session.id()) {
                        tracing::warn!(
                            session_id = %session.id(),
                            error = %e,
                            "reset_password: failed to revoke session"
                        );
                    }
                }
                if n == 0 || offset + n >= page.total {
                    break;
                }
                offset += n;
            }
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user_id)
    }

    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let rng = ring::rand::SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate verification token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(bytes);

        let token_hash = Self::sha256_hex(token.as_bytes());
        let stored = StoredEmailVerification {
            user_id: user.id().as_uuid().to_string(),
            created_at_micros: self.clock.now().as_micros(),
            used: false,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_verify_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        Ok(token)
    }

    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: crate::identity::VerificationOrigin,
    ) -> Result<UserId, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_verify_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;

        let stored: StoredEmailVerification =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_VERIFY_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_verify(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_VERIFY_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let mut user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;
        if user.status() == UserStatus::PendingVerification
            && origin == crate::identity::VerificationOrigin::Elsewhere
        {
            self.drop_federated_links_on_verification(realm_id, &user_id)?;
        }
        let needs_update =
            user.status() == UserStatus::PendingVerification || !user.email_verified();
        if needs_update {
            let before = user.clone();
            if user.status() == UserStatus::PendingVerification {
                user.set_status(UserStatus::Active);
            }
            user.set_email_verified(true);
            user.set_updated_at(self.clock.now());
            let user_bytes = Self::serialize_user(&user)?;
            let user_key = keys::encode_user_id(&user_id);
            self.write_user_record(realm_id, Some(&before), &user, (user_key, user_bytes))?;
        }

        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;

        Ok(user_id)
    }

    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
    ) -> Result<String, IdentityError> {
        let normalized = crate::identity::validation::validate_email(new_email)?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let old_email = user.email().to_string();

        if normalized == old_email {
            return Err(IdentityError::InvalidInput {
                reason: "new email is the same as the current email".to_string(),
            });
        }

        let new_email_key = keys::encode_user_email(&normalized);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let reserved_key = keys::encode_email_reserved(&normalized);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reserved_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(r) = serde_json::from_slice::<StoredEmailReservation>(&bytes) {
                let now = self.clock.now().as_micros();
                if now - r.reserved_at_micros < EMAIL_RESERVED_MICROS {
                    return Err(IdentityError::EmailReserved);
                }
                let _ = self.storage.delete(realm_id, &reserved_key);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut buf = [0u8; 32];
        rng.fill(&mut buf)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate email change token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(buf);
        let token_hash = Self::sha256_hex(token.as_bytes());

        let stored = StoredEmailChangeToken {
            user_id: user_id.as_uuid().to_string(),
            new_email: normalized.clone(),
            old_email,
            created_at_micros: self.clock.now().as_micros(),
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_change_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeInitiated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(token)
    }

    fn confirm_email_change(&self, realm_id: &RealmId, token: &str) -> Result<User, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_change_token(&token_hash);

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;

        let stored: StoredEmailChangeToken =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_CHANGE_TOKEN_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);

        let new_email_key = keys::encode_user_email(&stored.new_email);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let mut user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;
        if user.email() != stored.old_email {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_change(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_CHANGE_TOKEN_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let old_email_key = keys::encode_user_email(&stored.old_email);
        self.storage
            .delete(realm_id, &old_email_key)
            .map_err(Self::storage_err)?;
        let user_id_bytes = keys::encode_user_id_value(&user_id);
        self.storage
            .put(realm_id, &new_email_key, &user_id_bytes)
            .map_err(Self::storage_err)?;

        let before = user.clone();
        user.set_email(stored.new_email.clone());
        user.set_email_verified(true);
        user.set_updated_at(self.clock.now());
        let user_bytes = Self::serialize_user(&user)?;
        let id_key = keys::encode_user_id(&user_id);
        self.write_user_record(realm_id, Some(&before), &user, (id_key, user_bytes))?;

        let _ = self.storage.delete(realm_id, &key);

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeConfirmed,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        if let Err(e) = self.revoke_all_user_sessions(realm_id, &user_id, None) {
            tracing::warn!(
                user_id = %user_id.as_uuid(),
                error = %e,
                "confirm_email_change: revoke_all_user_sessions failed"
            );
        }

        Ok(user)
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

    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<crate::identity::oidc::UserInfoResponse, IdentityError> {
        self.userinfo_inner(realm_id, access_token)
    }

    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        let prefix = keys::user_id_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let user: User = Self::deserialize_user(&entry.value)?;
            items.push(user);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        self.list_users_at_position_inner(realm_id, position, limit)
    }

    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError> {
        self.walk_users_inner(realm_id, walk, after, limit)
    }

    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError> {
        self.user_page_by_cursor_inner(realm_id, field, dir, cursor, limit)
    }

    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        use crate::identity::search::{SortDir, UserSortField};

        let (field, dir) = match sort_field {
            Some(field) => (field, sort_dir),
            None => (UserSortField::Email, SortDir::Asc),
        };
        if let Some(found) = self.search_users_indexed(
            realm_id,
            query,
            page,
            field,
            dir,
            user_search::IN_MEMORY_SORT_MAX,
        )? {
            return Ok(found);
        }

        let items = self.sorted_user_page(realm_id, field, dir, page)?;
        let total = self
            .storage
            .count_prefix(realm_id, &keys::user_id_scan_prefix(), 0)
            .map_err(Self::storage_err)?;
        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_realms(
        &self,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            all.push(realm);
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn search_realms(
        &self,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        use crate::identity::search::{RealmSortField, SearchQuery, SortDir};

        let matcher = SearchQuery::compile(query);
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            if matcher.matches(realm.name()) {
                all.push(realm);
            }
        }

        if let Some(field) = sort_field {
            all.sort_by(|a, b| {
                let ord = match field {
                    RealmSortField::Name => a.name().cmp(b.name()),
                    RealmSortField::Status => {
                        fn rank(s: crate::identity::types::RealmStatus) -> u8 {
                            use crate::identity::types::RealmStatus;
                            match s {
                                RealmStatus::Active => 0,
                                RealmStatus::Suspended => 1,
                                RealmStatus::Archived => 2,
                                RealmStatus::DeletingInProgress => 3,
                            }
                        }
                        rank(a.status()).cmp(&rank(b.status()))
                    }
                    RealmSortField::Created => a.created_at().cmp(&b.created_at()),
                };
                if sort_dir == SortDir::Desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_clients(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<OAuthClient>, IdentityError> {
        self.list_clients_inner(realm_id, page)
    }

    fn get_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        self.get_client_inner(realm_id, client_id)
    }

    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        self.authenticate_client_inner(realm_id, client_id, client_secret)
    }

    fn authenticate_confidential_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        self.authenticate_confidential_client_inner(realm_id, client_id, client_secret)
    }

    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &crate::identity::oidc::UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        let touches_credentials = request.jwks.is_some()
            || request.assertion_public_key.is_some()
            || request.dpop_bound_access_tokens.is_some()
            || request.require_pkce.is_some();
        if touches_credentials || request.access_token_authorization.is_some() {
            if let Some(client) = self.get_client(realm_id, client_id)? {
                let changes_mode = request
                    .access_token_authorization
                    .is_some_and(|mode| mode != client.access_token_authorization());
                if client.is_yaml_managed() && (touches_credentials || changes_mode) {
                    return Err(IdentityError::YamlManagedResource {
                        kind: "application",
                    });
                }
            }
        }
        self.update_client_inner(realm_id, client_id, request)
    }

    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &crate::identity::oidc::UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_client_inner(realm_id, client_id, request)
    }

    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError> {
        self.regenerate_client_secret_inner(realm_id, client_id)
    }

    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;

        if let Some(client) = self.get_client(realm_id, client_id)? {
            if client.is_yaml_managed() {
                return Err(IdentityError::YamlManagedResource {
                    kind: "application",
                });
            }
        }

        self.delete_client_inner(realm_id, client_id)
    }

    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.bulk_create_users_inner(realm_id, requests)
    }

    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.bulk_disable_users_inner(realm_id, user_ids)
    }

    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError> {
        self.get_consent_inner(realm_id, key)
    }

    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError> {
        self.list_consents_by_user_inner(realm_id, user_id)
    }

    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError> {
        self.grant_consent_inner(realm_id, grant)
    }

    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        actor: &crate::audit::Actor,
    ) -> Result<usize, IdentityError> {
        self.revoke_consent_inner(realm_id, user_id, client_id, actor)
    }

    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_all_consents_for_user_inner(realm_id, user_id)
    }

    fn put_pending_authorization(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError> {
        self.put_pending_authorization_inner(realm_id, request)
    }

    fn get_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError> {
        self.get_pending_authorization_inner(realm_id, ticket)
    }

    fn take_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError> {
        self.take_pending_authorization_inner(realm_id, ticket)
    }

    #[allow(clippy::too_many_arguments)]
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
        self.issue_authorization_code_inner(
            realm_id,
            user_id,
            client_id,
            redirect_uri,
            scope,
            state,
            code_challenge,
            code_challenge_method,
            nonce,
            amr_values,
            response_mode,
            jar_request,
        )
    }

    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
    ) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm",
            });
        }
        if let Some(ref id) = requested_id {
            if keys::is_system_realm(id) {
                return Err(IdentityError::SystemRealmProtected {
                    operation: "import_realm",
                });
            }
        }
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let realm_id = requested_id.unwrap_or_else(RealmId::generate);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&realm_id);
        if self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateRealmName);
        }
        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let now = self.clock.now();
        let config = request.config.clone().unwrap_or_default();
        let realm_signing_key = match signing_key_pkcs8 {
            Some(bytes) => SigningKey::from_pkcs8(bytes)?,
            None => SigningKey::generate()?,
        };
        self.refuse_rotated_away_active_key(
            &realm_id,
            KeyFamily::Ed25519,
            realm_signing_key.key_id(),
        )?;

        let realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            RealmStatus::Active,
            config,
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys
                .insert(id.clone(), Arc::new(realm_signing_key));
            self.publish_control(Some(control::ControlOp::SetRealmStatus(
                id,
                RealmStatus::Active,
            )));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_user",
            });
        }
        self.import_user_record(realm_id, request)
    }

    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>> {
        self.import_users_in_chunks(realm_id, requests, IMPORT_PIPELINE_DEPTH)
    }

    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>> {
        self.import_users_in_chunks(realm_id, requests, RESTORE_PIPELINE_DEPTH)
    }

    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError> {
        self.import_user_record(&keys::system_realm_id(), request)
    }

    fn import_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let sys_realm = keys::system_realm_id();
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let current = self.get_or_load_realm_signing_key(&sys_realm)?;
        let outcome = self.plan_system_key_import(&current, &archived, overwrite)?;
        if outcome == ImportOutcome::Skipped {
            return Ok(outcome);
        }
        let pristine = outcome == ImportOutcome::Created;

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let plaintext = Zeroizing::new(archived.pkcs8_bytes().to_vec());
        let stored = crate::identity::key_encryption::wrap_key(&plaintext, kek)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let mut puts = vec![(keys::encode_realm_signing_key(&sys_realm), stored)];
        puts.extend(Self::retired_record_puts(
            &sys_realm,
            KeyFamily::Ed25519,
            &[current.key_id().to_string()],
            now_secs,
        ));
        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(&sys_realm);
        puts.push(epoch_entry);
        self.storage
            .put_batch(&sys_realm, &puts)
            .map_err(Self::storage_err)?;
        self.evict_realm_key_caches_locked(&sys_realm, epoch);
        tracing::warn!(
            new_kid = %archived.key_id(),
            replaced_kid = %current.key_id(),
            pristine,
            "system realm signing key restored from a backup archive"
        );
        Ok(outcome)
    }

    fn preview_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let current = self.get_or_load_realm_signing_key(&keys::system_realm_id())?;
        self.plan_system_key_import(&current, &archived, overwrite)
    }

    fn check_archived_realm_keys(
        &self,
        realm_id: &RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        id_token_rsa_pkcs8: Option<&[u8]>,
    ) -> Result<(), IdentityError> {
        if let Some(pkcs8) = signing_key_pkcs8 {
            let key = SigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::Ed25519, key.key_id())?;
        }
        if let Some(pkcs8) = id_token_rsa_pkcs8 {
            let key = tokens::RsaIdTokenSigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::IdTokenRs256, key.key_id())?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "seed_demo_users",
            });
        }

        const CHUNK: u64 = 2_000;

        let count_key = keys::encode_demo_seed_count();
        let current: u64 = match self
            .storage
            .get(realm_id, &count_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            None => 0,
        };

        if current >= spec.target_count {
            return Ok(DemoSeedOutcome {
                created: 0,
                total: current,
                skipped: true,
            });
        }

        let now = self.clock.now();
        let cred_config = self.credential_config_for_realm(realm_id)?;
        let stored = credentials::hash_password(password, &cred_config, now.as_micros())?;
        let cred_bytes = Self::serialize_credential(&stored)?;

        const PROGRESS_EVERY: u64 = 100_000;
        let mut next_progress = current.saturating_add(PROGRESS_EVERY);

        let mut next = current + 1;
        while next <= spec.target_count {
            let chunk_end = next.saturating_add(CHUNK - 1).min(spec.target_count);
            let cap = usize::try_from((chunk_end - next + 1) * 3 + 1).unwrap_or(0);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(cap);

            for idx in next..=chunk_end {
                let user_id = UserId::generate();
                let email = format!("user{idx:07}@{}", spec.email_domain);
                let display_name = format!("{} {idx}", spec.display_name_prefix);
                let mut user = User::new(
                    user_id.clone(),
                    email.clone(),
                    display_name,
                    String::new(),
                    String::new(),
                    UserStatus::Active,
                    Vec::new(),
                    now,
                    now,
                );
                user.set_email_verified(spec.email_verified);

                let user_bytes = Self::serialize_user(&user)?;
                let id_bytes = keys::encode_user_id_value(&user_id);
                entries.push((keys::encode_user_email(&email), id_bytes));
                entries.push((keys::encode_user_id(&user_id), user_bytes));
                entries.push((keys::encode_credential_key(&user_id), cred_bytes.clone()));
                entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
            }

            entries.push((count_key.clone(), chunk_end.to_string().into_bytes()));
            self.storage
                .put_batch(realm_id, &entries)
                .map_err(Self::storage_err)?;

            if chunk_end >= next_progress {
                tracing::info!(
                    realm = %realm_id.as_uuid(),
                    seeded = chunk_end,
                    target = spec.target_count,
                    "demo seeding progress"
                );
                next_progress = chunk_end.saturating_add(PROGRESS_EVERY);
            }

            next = chunk_end + 1;
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::UserCreated,
            "demo_seed",
            &spec.target_count.to_string(),
        )?;

        Ok(DemoSeedOutcome {
            created: spec.target_count - current,
            total: spec.target_count,
            skipped: false,
        })
    }

    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_client",
            });
        }
        let client = self.build_imported_client(request)?;
        if client.id_token_signed_response_alg() == crate::identity::oidc::IdTokenSigningAlg::Rs256
        {
            self.load_realm_id_token_rsa_key(realm_id)?;
        }
        Ok(())
    }

    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_client",
            });
        }
        if let Some(id) = &request.id {
            if self
                .storage
                .get(realm_id, &keys::encode_oauth_client(id))
                .map_err(Self::storage_err)?
                .is_some()
            {
                return Err(IdentityError::InvalidInput {
                    reason: "a client with this id already exists".to_string(),
                });
            }
        }
        let client = self.build_imported_client(request)?;
        if client.id_token_signed_response_alg() == crate::identity::oidc::IdTokenSigningAlg::Rs256
        {
            self.ensure_realm_id_token_rsa_key(realm_id)?;
        }
        let key = keys::encode_oauth_client(client.client_id());
        let client_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &client_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientRegistered,
            "client",
            &client.client_id().as_uuid().to_string(),
        )?;

        Ok(client)
    }

    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.create_organization_impl(realm_id, request, false)
    }

    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.create_organization_impl(realm_id, request, true)
    }

    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError> {
        let key = keys::encode_org_id(org_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let org: Organization =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(org))
            }
            None => Ok(None),
        }
    }

    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError> {
        let slug_key = keys::encode_org_slug(slug);
        match self
            .storage
            .get(realm_id, &slug_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let uuid =
                    uuid::Uuid::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid org UUID in slug index: {e}"),
                    })?;
                let org_id = OrganizationId::new(uuid);
                self.get_organization(realm_id, &org_id)
            }
            None => Ok(None),
        }
    }

    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "update_organization",
            });
        }
        let mut org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;

        if let Some(ref name) = request.name {
            let validated = validation::validate_display_name(name)?;
            org.set_name(validated);
        }
        if let Some(ref description) = request.description {
            org.set_description(description.clone());
        }
        if let Some(status) = request.status {
            org.set_status(status);
        }
        let previous_mfa = org.config().mfa_required;
        if let Some(ref config) = request.config {
            org.set_config(config.clone());
        }
        if let Some(ref attrs) = request.attributes {
            let realm = self
                .get_realm(realm_id)?
                .ok_or(IdentityError::RealmNotFound)?;
            let org_attr_defs = realm
                .config()
                .attribute_definitions
                .as_ref()
                .map(|d| d.organizations.as_slice());
            validation::validate_attributes(attrs, org_attr_defs)?;
            org.set_attributes(attrs.clone());
        }

        let now = self.clock.now();
        org.set_updated_at(now);

        let id_key = keys::encode_org_id(org_id);
        let org_bytes = serde_json::to_vec(&org).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &id_key, &org_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgUpdated,
            "org",
            &org_id.as_uuid().to_string(),
        )?;
        let mfa = org.config().mfa_required;
        if mfa != previous_mfa {
            let ctx = AuditContext {
                actor: crate::audit::Actor::System,
                metadata: Some(AuditMetadata::of(&audit_metadata::Change {
                    old: previous_mfa,
                    new: mfa,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::MfaRequirementChanged,
                "organization",
                &org_id.as_uuid().to_string(),
            )?;
        }

        Ok(org)
    }

    #[allow(clippy::too_many_lines)]
    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;

        let member_prefix = keys::membership_by_org_prefix(org_id);
        let member_end = keys::prefix_end(&member_prefix);
        let members = self
            .storage
            .scan(realm_id, &member_prefix, &member_end)
            .map_err(Self::storage_err)?;

        for entry in &members {
            if let Ok(membership) = serde_json::from_slice::<OrganizationMembership>(&entry.value) {
                let reverse_key = keys::encode_membership_by_user(membership.user_id(), org_id);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let inv_list_prefix = keys::invitation_list_prefix(org_id);
        let inv_list_end = keys::prefix_end(&inv_list_prefix);
        let inv_list_entries = self
            .storage
            .scan(realm_id, &inv_list_prefix, &inv_list_end)
            .map_err(Self::storage_err)?;

        for entry in &inv_list_entries {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(inv_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(inv_uuid_str) {
                    let inv_id = InvitationId::new(uuid);
                    let inv_key = keys::encode_invitation_id(&inv_id);
                    if let Some(inv_bytes) = self
                        .storage
                        .get(realm_id, &inv_key)
                        .map_err(Self::storage_err)?
                    {
                        if let Ok(invitation) =
                            serde_json::from_slice::<OrganizationInvitation>(&inv_bytes)
                        {
                            let token_key = keys::encode_invitation_token(invitation.token_hash());
                            self.storage
                                .delete(realm_id, &token_key)
                                .map_err(Self::storage_err)?;
                            let email_key =
                                keys::encode_invitation_org_email(org_id, invitation.email());
                            self.storage
                                .delete(realm_id, &email_key)
                                .map_err(Self::storage_err)?;
                        }
                    }
                    self.storage
                        .delete(realm_id, &inv_key)
                        .map_err(Self::storage_err)?;
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let slug_key = keys::encode_org_slug(org.slug());
        self.storage
            .delete(realm_id, &slug_key)
            .map_err(Self::storage_err)?;

        {
            let now_micros = self.clock.now().as_micros();
            let cooldown_micros = self.config.slug_cooldown_secs as i64 * 1_000_000;
            let reservation = StoredSlugReservation {
                slug: org.slug().to_string(),
                expires_at_micros: now_micros + cooldown_micros,
            };
            if let Ok(bytes) = serde_json::to_vec(&reservation) {
                let reservation_key = keys::encode_org_slug_reservation(realm_id, org.slug());
                let _ = self.storage.put(realm_id, &reservation_key, &bytes);
            }
        }

        let scim_fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(ext_bytes) = self
            .storage
            .get(realm_id, &scim_fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(ext_str) = std::str::from_utf8(&ext_bytes) {
                let reverse_key = keys::encode_scim_ext_group_key(ext_str);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &scim_fwd_key)
                .map_err(Self::storage_err)?;
        }

        {
            let owner = AgentOwner::Organization(org_id.clone());
            let prefix = keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str());
            let end = keys::prefix_end(&prefix);
            if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                for entry in &entries {
                    if let Ok(key_str) = std::str::from_utf8(&entry.key) {
                        if let Some(uuid_str) = key_str.rsplit(':').next() {
                            if let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) {
                                let aid = AgentId::new(uuid);
                                let _ = <Self as IdentityEngine>::delete_agent(
                                    self, realm_id, &aid, None,
                                );
                            }
                        }
                    }
                }
            }
        }

        self.rbac
            .purge_org_roles_for_org(realm_id, org_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_organization: {e}"),
            })?;

        let id_key = keys::encode_org_id(org_id);
        self.storage
            .delete(realm_id, &id_key)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgDeleted,
            "org",
            &org_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Organization>, IdentityError> {
        let prefix = keys::org_id_scan_prefix();
        let (entries, total) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let org: Organization =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(org);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn import_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Organizations(std::slice::from_ref(org)),
            overwrite,
        )
    }

    fn export_all_organization_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationMembership>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::membership_org_scan_prefix(),
            &mut |_, value| match serde_json::from_slice::<OrganizationMembership>(value) {
                Ok(membership) => visit(membership),
                Err(_) => std::ops::ControlFlow::Continue(()),
            },
        )
    }

    fn import_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::OrganizationMemberships(std::slice::from_ref(
                membership,
            )),
            overwrite,
        )
    }

    fn export_all_consents(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ConsentExport>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::oauth_consent_scan_prefix(),
            &mut |key, value| {
                let (Ok(storage_key), Ok(record)) = (
                    String::from_utf8(key.to_vec()),
                    serde_json::from_slice::<ConsentRecord>(value),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(ConsentExport {
                    storage_key,
                    record,
                })
            },
        )
    }

    fn import_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Consents(std::slice::from_ref(consent)),
            overwrite,
        )
    }

    fn export_all_agents(&self, realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError> {
        let prefix = keys::agent_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let Ok(agent) = serde_json::from_slice::<Agent>(&entry.value) else {
                continue;
            };
            let credentials = self.list_agent_credentials(realm_id, agent.id())?;
            out.push(AgentExport { agent, credentials });
        }
        Ok(out)
    }

    fn import_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Agents(std::slice::from_ref(export)),
            overwrite,
        )
    }

    fn export_all_identity_providers(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Ok(idp) =
                serde_json::from_slice::<crate::identity::federation::IdpConfig>(&entry.value)
            {
                out.push(idp);
            }
        }
        Ok(out)
    }

    fn import_identity_provider(
        &self,
        realm_id: &RealmId,
        idp: &crate::identity::federation::IdpConfig,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_identity_provider",
            });
        }
        let key = keys::encode_idp_key(&idp.id);
        let exists = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let bytes = serde_json::to_vec(idp).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn export_all_federation_links(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, FederationLinkExport>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::fed_ext_fwd_scan_prefix(),
            &mut |key, value| {
                let (Some((user_id, idp_id)), Ok(external_sub)) = (
                    keys::decode_federation_ext_fwd(key),
                    String::from_utf8(value.to_vec()),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(FederationLinkExport {
                    user_id,
                    idp_id,
                    external_sub,
                })
            },
        )
    }

    fn import_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::FederationLinks(std::slice::from_ref(link)),
            overwrite,
        )
    }

    fn export_all_webhooks(&self, realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError> {
        let prefix = keys::webhook_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Ok(webhook) = serde_json::from_slice::<Webhook>(&entry.value) {
                out.push(webhook);
            }
        }
        Ok(out)
    }

    fn import_webhook(
        &self,
        realm_id: &RealmId,
        webhook: &Webhook,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let key = keys::encode_webhook_id(webhook.id());
        let exists = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let bytes = serde_json::to_vec(webhook).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        let Some(raw) = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
        Ok(Some(plaintext))
    }

    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm_saml_key",
            });
        }
        let stored: SamlStoredKey =
            serde_json::from_slice(plaintext_json).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let _usable = crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
            &stored.pkcs8,
            &stored.cert,
        )?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let body = crate::identity::key_encryption::wrap_key(plaintext_json, kek)?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_saml_keys
            .lock()
            .expect("saml key cache")
            .remove(&realm_id.as_uuid().to_string());
        Ok(())
    }

    fn export_all_scim_mappings(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ScimMappingExport>,
    ) -> Result<(), IdentityError> {
        use std::ops::ControlFlow;
        for (kind, prefix, decode) in [
            (
                ScimMappingKind::User,
                keys::scim_ext_user_scan_prefix(),
                keys::decode_scim_ext_user_external_id as fn(&[u8]) -> Option<String>,
            ),
            (
                ScimMappingKind::Group,
                keys::scim_ext_group_scan_prefix(),
                keys::decode_scim_ext_group_external_id as fn(&[u8]) -> Option<String>,
            ),
        ] {
            let mut stopped = false;
            self.walk_prefix(realm_id, &prefix, &mut |key, value| {
                let (Some(external_id), Ok(bytes)) = (decode(key), <[u8; 16]>::try_from(value))
                else {
                    return ControlFlow::Continue(());
                };
                let flow = visit(ScimMappingExport {
                    kind,
                    external_id,
                    subject_id: uuid::Uuid::from_bytes(bytes),
                });
                stopped = flow.is_break();
                flow
            })?;
            if stopped {
                break;
            }
        }
        Ok(())
    }

    fn import_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::ScimMappings(std::slice::from_ref(mapping)),
            overwrite,
        )
    }

    fn export_all_invitations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationInvitation>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::invitation_id_scan_prefix(),
            &mut |_, value| match serde_json::from_slice::<OrganizationInvitation>(value) {
                Ok(invitation) => visit(invitation),
                Err(_) => std::ops::ControlFlow::Continue(()),
            },
        )
    }

    fn import_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Invitations(std::slice::from_ref(invitation)),
            overwrite,
        )
    }

    fn export_revocations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RevocationExport>,
    ) -> Result<(), IdentityError> {
        use std::ops::ControlFlow;
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let mut walk = |prefix: Vec<u8>,
                        pick: &dyn Fn(String, &[u8]) -> Option<RevocationExport>|
         -> Result<bool, IdentityError> {
            let mut stopped = false;
            self.walk_prefix(realm_id, &prefix, &mut |key, value| {
                let id =
                    String::from_utf8_lossy(key.get(prefix.len()..).unwrap_or(&[])).into_owned();
                let Some(record) = pick(id, value) else {
                    return ControlFlow::Continue(());
                };
                let flow = visit(record);
                stopped = flow.is_break();
                flow
            })?;
            Ok(stopped)
        };
        if walk(keys::revoked_jti_scan_prefix(), &|jti, value| {
            let exp = control::decode_revoked_jti_expiry(value);
            (exp == i64::MAX || now_secs < exp).then(|| RevocationExport::Jti {
                jti,
                exp: (exp != i64::MAX).then_some(exp),
            })
        })? {
            return Ok(());
        }
        if walk(keys::blocked_dpop_jkt_scan_prefix(), &|jkt, _| {
            Some(RevocationExport::DpopJkt { jkt })
        })? {
            return Ok(());
        }
        if walk(keys::aat_revoked_jti_scan_prefix(), &|jti, _| {
            Some(RevocationExport::AatJti { jti })
        })? {
            return Ok(());
        }
        if walk(keys::ra_generation_scan_prefix(), &|user_id, value| {
            let generation = <[u8; 8]>::try_from(value).map_or(0, u64::from_le_bytes);
            (generation != 0).then_some(RevocationExport::RaGeneration {
                user_id,
                generation,
            })
        })? {
            return Ok(());
        }
        for kind in keys::RA_CONSUMED_KINDS {
            if walk(keys::consumed_ra_scan_prefix(kind), &|hash, value| {
                let expires_at = i64::from_le_bytes(<[u8; 8]>::try_from(value).ok()?);
                (now_secs < expires_at).then(|| RevocationExport::RaConsumed {
                    marker: kind.to_string(),
                    hash,
                    expires_at,
                })
            })? {
                return Ok(());
            }
        }
        Ok(())
    }

    fn import_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Revocations(std::slice::from_ref(revocation)),
            overwrite,
        )
    }

    fn export_retiring_signing_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let mut out = Vec::new();
        for entry in entries {
            let Some(deadline_secs) = keys::parse_retiring_key_deadline(&entry.key) else {
                continue;
            };
            if deadline_secs <= now_secs {
                continue;
            }
            let Some(key_id) = keys::parse_retiring_key_id(&entry.key) else {
                continue;
            };
            let plaintext = crate::identity::key_encryption::unwrap_key_strict(&entry.value, kek)?;
            out.push(RetiringSigningKeyExport {
                key_id,
                deadline_secs,
                pkcs8: plaintext.to_vec(),
            });
        }
        Ok(out)
    }

    fn import_retiring_signing_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        if key.deadline_secs <= now_secs {
            return Ok(ImportOutcome::Skipped);
        }
        let usable = SigningKey::from_pkcs8(&key.pkcs8)?;
        if usable.key_id() != key.key_id {
            return Err(IdentityError::InvalidInput {
                reason: "retiring signing key's key_id does not match its key material".to_string(),
            });
        }
        self.refuse_purged_retiring_key(realm_id, KeyFamily::Ed25519, usable.key_id())?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_retiring_key(realm_id, key.deadline_secs, &key.key_id);
        let exists = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let body = crate::identity::key_encryption::wrap_key(&key.pkcs8, kek)?;
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_retiring_keys.remove(realm_id);
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }

        self.get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        if self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::AlreadyMember);
        }

        if let Some(max) = org.config().max_members {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let count = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?
                .len();
            if count >= max as usize {
                return Err(IdentityError::MemberLimitReached);
            }
        }

        let now = self.clock.now();
        let membership =
            OrganizationMembership::new(org_id.clone(), user_id.clone(), role, now, None);

        let membership_bytes =
            serde_json::to_vec(&membership).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        self.storage
            .put(realm_id, &fwd_key, &membership_bytes)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .put(realm_id, &rev_key, &membership_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberAdded,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let membership_bytes = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::NotAMember)?;

        let membership: OrganizationMembership = serde_json::from_slice(&membership_bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if membership.role() == OrganizationRole::Owner {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let all_members = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?;

            let owner_count = all_members
                .iter()
                .filter_map(|e| serde_json::from_slice::<OrganizationMembership>(&e.value).ok())
                .filter(|m| m.role() == OrganizationRole::Owner)
                .count();

            if owner_count <= 1 {
                return Err(IdentityError::LastOwner);
            }
        }

        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .delete(realm_id, &rev_key)
            .map_err(Self::storage_err)?;

        self.rbac
            .purge_org_roles_for_user(realm_id, org_id, user_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during remove_member: {e}"),
            })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRemoved,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let membership_bytes = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::NotAMember)?;

        let mut membership: OrganizationMembership = serde_json::from_slice(&membership_bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if membership.role() == OrganizationRole::Owner && new_role != OrganizationRole::Owner {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let all_members = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?;

            let owner_count = all_members
                .iter()
                .filter_map(|e| serde_json::from_slice::<OrganizationMembership>(&e.value).ok())
                .filter(|m| m.role() == OrganizationRole::Owner)
                .count();

            if owner_count <= 1 {
                return Err(IdentityError::LastOwner);
            }
        }

        membership.set_role(new_role);

        let updated_bytes =
            serde_json::to_vec(&membership).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        self.storage
            .put(realm_id, &fwd_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .put(realm_id, &rev_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRoleChanged,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError> {
        let key = keys::encode_membership_by_org(org_id, user_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let membership: OrganizationMembership =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(membership))
            }
            None => Ok(None),
        }
    }

    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_org_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:org:{}:user:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.user_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_user_prefix(user_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:user:{}:org:{}", user_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.org_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError> {
        self.require_active_realm(realm_id)?;

        let org = self
            .get_organization(realm_id, &request.org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }

        let email = validation::validate_email(&request.email)?;

        let dedup_key = keys::encode_invitation_org_email(&request.org_id, &email);
        if self
            .storage
            .get(realm_id, &dedup_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateInvitation);
        }

        if let Some(user) = self.get_user_by_email(realm_id, &email)? {
            if self
                .get_membership(realm_id, &request.org_id, user.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut token_bytes = [0u8; 32];
        rng.fill(&mut token_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure".to_string(),
            })?;
        let plaintext_token = URL_SAFE_NO_PAD.encode(token_bytes);

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, plaintext_token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let now = self.clock.now();
        let expires_at = now.add_micros(7 * 24 * 60 * 60 * 1_000_000);

        let invitation_id = InvitationId::generate();
        let invitation = OrganizationInvitation::new(
            invitation_id.clone(),
            request.org_id.clone(),
            email.clone(),
            request.role,
            token_hash.clone(),
            InvitationStatus::Pending,
            expires_at,
            request.invited_by.clone(),
            now,
        );

        let inv_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let id_key = keys::encode_invitation_id(&invitation_id);
        self.storage
            .put(realm_id, &id_key, &inv_bytes)
            .map_err(Self::storage_err)?;

        let token_key = keys::encode_invitation_token(&token_hash);
        self.storage
            .put(realm_id, &token_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        self.storage
            .put(realm_id, &dedup_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        let list_key = keys::encode_invitation_list(&request.org_id, &invitation_id);
        self.storage
            .put(realm_id, &list_key, &[])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(request.invited_by.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationCreated {
                org_id: request.org_id.as_uuid().to_string(),
                email: &email,
                role: format!("{:?}", request.role),
                expires_at_micros: expires_at.as_micros(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationCreated,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok((invitation, plaintext_token))
    }

    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;

        let _inv_guard = self.org_write_lock.lock().expect("org write lock");

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let token_key = keys::encode_invitation_token(&token_hash);
        let inv_id_bytes = self
            .storage
            .get(realm_id, &token_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let inv_uuid =
            uuid::Uuid::from_slice(&inv_id_bytes).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid invitation UUID: {e}"),
            })?;
        let invitation_id = InvitationId::new(inv_uuid);

        let inv_key = keys::encode_invitation_id(&invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }

        let now = self.clock.now();
        if now >= invitation.expires_at() {
            return Err(IdentityError::InvitationInvalid);
        }

        let org = self
            .get_organization(realm_id, invitation.org_id())?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }
        if let Some(existing) = self.get_user_by_email(realm_id, invitation.email())? {
            if self
                .get_membership(realm_id, invitation.org_id(), existing.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(&invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        let existing_user = self.get_user_by_email(realm_id, invitation.email())?;
        let user_created = existing_user.is_none();
        let user = if let Some(u) = existing_user {
            u
        } else {
            self.create_user(
                realm_id,
                &CreateUserRequest {
                    email: invitation.email().to_string(),
                    display_name: invitation.email().to_string(),
                    ..Default::default()
                },
            )?
        };

        let membership =
            self.add_member(realm_id, invitation.org_id(), user.id(), invitation.role())?;

        invitation.set_accepted();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .write_batch(realm_id, &[(inv_key, updated_bytes)], &[dedup_key])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(user.id().clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationAccepted {
                org_id: invitation.org_id().as_uuid().to_string(),
                role: format!("{:?}", invitation.role()),
                user_id: user.id().as_uuid().to_string(),
                user_created,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationAccepted,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let inv_key = keys::encode_invitation_id(invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }
        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        invitation.set_revoked();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &inv_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .delete(realm_id, &dedup_key)
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::InvitationRole {
                org_id: invitation.org_id().as_uuid().to_string(),
                role: format!("{:?}", invitation.role()),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationRevoked,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError> {
        let prefix = keys::invitation_list_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = format!("orgi:list:{}:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(inv_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(inv_uuid_str) {
                    let inv_id = InvitationId::new(uuid);
                    let inv_key = keys::encode_invitation_id(&inv_id);
                    if let Some(inv_bytes) = self
                        .storage
                        .get(realm_id, &inv_key)
                        .map_err(Self::storage_err)?
                    {
                        let invitation: OrganizationInvitation = serde_json::from_slice(&inv_bytes)
                            .map_err(|e| IdentityError::Serialization {
                                reason: e.to_string(),
                            })?;
                        items.push(invitation);
                    }
                }
            }
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn register_idp(
        &self,
        config: &crate::identity::federation::IdpConfig,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_idp_key(&config.id);
        let bytes = serde_json::to_vec(config).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.record_audit(
            &config.realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "idp",
            &config.id.as_uuid().to_string(),
        )?;
        self.storage
            .put(&config.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let key = keys::encode_idp_key(idp_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let cfg: crate::identity::federation::IdpConfig =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(cfg))
    }

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if cfg.name == name {
                return Ok(Some(cfg));
            }
        }
        Ok(None)
    }

    fn list_idps(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            out.push(cfg);
        }
        Ok(out)
    }

    fn delete_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let ext_prefix = keys::encode_federation_ext_prefix_for_idp(idp_id);
        let ext_end = keys::prefix_end(&ext_prefix);
        let ext_entries = self
            .storage
            .scan(realm_id, &ext_prefix, &ext_end)
            .map_err(Self::storage_err)?;
        for entry in &ext_entries {
            if entry.value.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&entry.value);
                let user_id = UserId::new(uuid::Uuid::from_bytes(b));
                let fwd_key = keys::encode_federation_ext_fwd_key(&user_id, idp_id);
                self.storage
                    .delete(realm_id, &fwd_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "idp",
            &idp_id.as_uuid().to_string(),
        )?;
        let key = keys::encode_idp_key(idp_id);
        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)
    }

    fn put_federation_state(
        &self,
        bag: &crate::identity::federation::StateBag,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_state_key(&bag.state_token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<crate::identity::federation::StateBag, IdentityError> {
        let bag: crate::identity::federation::StateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_state_key(state_token),
            &keys::encode_consumed_federation_state(&Self::sha256_hex(state_token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::StateBag| bag.expires_at,
        )?;
        if self.clock.now().as_micros() >= bag.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    fn put_confirm_link_ticket(
        &self,
        ticket: &crate::identity::federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_confirm_key(&ticket.ticket);
        let bytes = serde_json::to_vec(ticket).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&ticket.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let t: crate::identity::federation::ConfirmLinkTicket = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_confirm_key(ticket),
            &keys::encode_consumed_confirm_link(&Self::sha256_hex(ticket.as_bytes())),
            || IdentityError::FederationInvalidState,
            |t: &crate::identity::federation::ConfirmLinkTicket| t.expires_at,
        )?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_federation_confirm_key(ticket))
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationInvalidState)?;
        let t: crate::identity::federation::ConfirmLinkTicket = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<(), IdentityError> {
        let reverse_key = keys::encode_federation_ext_key(idp_id, external_sub);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = UserId::new(uuid::Uuid::from_bytes(b));
                if &existing != user_id {
                    return Err(IdentityError::FederationAlreadyLinked);
                }
            }
        }
        let forward_key = keys::encode_federation_ext_fwd_key(user_id, idp_id);
        self.storage
            .put(realm_id, &reverse_key, user_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        self.storage
            .put(realm_id, &forward_key, external_sub.as_bytes())
            .map_err(Self::storage_err)
    }

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        let forward_key = keys::encode_federation_ext_fwd_key(user_id, idp_id);
        let external_sub_bytes = self
            .storage
            .get(realm_id, &forward_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationNotLinked)?;
        let external_sub =
            std::str::from_utf8(&external_sub_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_federation_ext_key(idp_id, external_sub);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        self.storage
            .delete(realm_id, &forward_key)
            .map_err(Self::storage_err)
    }

    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError> {
        let key = keys::encode_federation_ext_key(idp_id, external_sub);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "federation reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        Ok(Some(UserId::new(uuid::Uuid::from_bytes(b))))
    }

    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError> {
        let prefix = keys::encode_federation_ext_fwd_prefix_for_user(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            let Some(idp_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(idp_uuid) = uuid::Uuid::parse_str(idp_uuid_str) else {
                continue;
            };
            let external_sub = std::str::from_utf8(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
                .to_string();
            out.push((crate::core::IdpId::new(idp_uuid), external_sub));
        }
        Ok(out)
    }

    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_user_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = UserId::new(uuid::Uuid::from_bytes(b));
                if &existing != user_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_user_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, user_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_user_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError> {
        let key = keys::encode_scim_ext_user_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let user_id = UserId::new(uuid::Uuid::from_bytes(b));
        self.get_user(realm_id, &user_id)
    }

    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_group_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = OrganizationId::new(uuid::Uuid::from_bytes(b));
                if &existing != org_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_group_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, org_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_group_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<crate::identity::Organization>, IdentityError> {
        let key = keys::encode_scim_ext_group_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM group reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let org_id = OrganizationId::new(uuid::Uuid::from_bytes(b));
        self.get_organization(realm_id, &org_id)
    }

    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &crate::identity::CreateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.require_active_realm(realm_id)?;
        use crate::identity::types::Webhook;
        let id = WebhookId::generate();
        let now = self.clock.now();
        let webhook = Webhook::new(
            id.clone(),
            realm_id.clone(),
            req.url.clone(),
            req.secret.clone(),
            req.events.clone(),
            req.enabled,
            now,
            now,
        );
        let value = serde_json::to_vec(&webhook).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &keys::encode_webhook_id(&id), &value)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        Ok(webhook)
    }

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<crate::identity::Webhook>, IdentityError> {
        use crate::identity::types::Webhook;
        match self
            .storage
            .get(realm_id, &keys::encode_webhook_id(webhook_id))
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            Some(bytes) => {
                let wh: Webhook =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(wh))
            }
            None => Ok(None),
        }
    }

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<crate::identity::Webhook>, IdentityError> {
        use crate::identity::types::Webhook;
        let prefix = keys::webhook_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        let mut all: Vec<Webhook> = Vec::with_capacity(entries.len());
        for entry in &entries {
            match serde_json::from_slice::<Webhook>(&entry.value) {
                Ok(wh) => all.push(wh),
                Err(e) => {
                    tracing::warn!(error = %e, "webhook deserialization failed, skipping");
                }
            }
        }
        all.sort_by_key(|w| w.created_at);

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &crate::identity::UpdateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.require_active_realm(realm_id)?;
        use crate::identity::types::Webhook;
        let existing = self
            .get_webhook(realm_id, webhook_id)?
            .ok_or(IdentityError::WebhookNotFound)?;
        let now = self.clock.now();
        let updated = Webhook::new(
            existing.id().clone(),
            realm_id.clone(),
            req.url.clone(),
            req.secret.clone(),
            req.events.clone(),
            req.enabled,
            existing.created_at,
            now,
        );
        let value = serde_json::to_vec(&updated).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &keys::encode_webhook_id(webhook_id), &value)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        Ok(updated)
    }

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_webhook_id(webhook_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            None => Err(IdentityError::WebhookNotFound),
            Some(_) => {
                self.storage
                    .delete(realm_id, &key)
                    .map_err(|e| IdentityError::Storage(Box::new(e)))?;
                Ok(())
            }
        }
    }

    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_agent",
            });
        }
        self.require_active_realm(realm_id)?;

        let name = request.display_name.trim();
        if name.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not be empty".to_string(),
            });
        }
        if name.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not exceed 256 characters".to_string(),
            });
        }

        self.check_delegation_depth(request.max_delegation_depth)?;

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
        }

        validate_agent_capabilities(&request.capabilities)?;
        let endpoint_url = super::validation::agent_endpoint_url(request.endpoint_url.as_deref())?;

        match &request.owner {
            AgentOwner::User(uid) => {
                if self.get_user(realm_id, uid)?.is_none() {
                    return Err(IdentityError::UserNotFound);
                }
            }
            AgentOwner::Organization(oid) => {
                if self.get_organization(realm_id, oid)?.is_none() {
                    return Err(IdentityError::OrganizationNotFound);
                }
            }
        }

        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_agents {
                    let prefix = keys::agent_id_scan_prefix();
                    self.check_resource_quota(realm_id, "agents", &prefix, max)?;
                }
            }
        }

        let now = self.clock.now();
        let agent_id = AgentId::generate();
        let description = request.description.clone().unwrap_or_default();

        let agent = Agent::new(
            agent_id.clone(),
            realm_id.clone(),
            request.owner.clone(),
            name.to_string(),
            description,
            request.capabilities.clone(),
            AgentStatus::Active,
            request.max_delegation_depth,
            endpoint_url,
            now,
            now,
        );

        let id_key = keys::encode_agent_id(&agent_id);
        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let owner_index_key = keys::encode_agent_owner_index(
            request.owner.storage_tag(),
            &request.owner.uuid_str(),
            &agent_id,
        );

        self.storage
            .put_batch(
                realm_id,
                &[(id_key, agent_bytes), (owner_index_key, vec![])],
            )
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCreated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<Agent>, IdentityError> {
        let key = keys::encode_agent_id(agent_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let agent: Agent =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(agent))
            }
            None => Ok(None),
        }
    }

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_agent_id(agent_id);
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if let Some(name) = &request.display_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not be empty".to_string(),
                });
            }
            if trimmed.len() > 256 {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not exceed 256 characters".to_string(),
                });
            }
            agent.set_display_name(trimmed.to_string());
        }

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
            agent.set_description(desc.clone());
        }

        if let Some(caps) = &request.capabilities {
            validate_agent_capabilities(caps)?;
            agent.set_capabilities(caps.clone());
        }

        if let Some(depth) = request.max_delegation_depth {
            self.check_delegation_depth(depth)?;
            agent.set_max_delegation_depth(depth);
        }

        if let Some(url) = request.endpoint_url.as_deref() {
            agent.set_endpoint_url(super::validation::agent_endpoint_url(Some(url))?);
        }

        agent.set_updated_at(self.clock.now());

        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &agent_bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentUpdated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let cred_entries = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        for entry in &cred_entries {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let spiffe_index_key = keys::encode_spiffe_agent_index(agent_id);
        if let Some(spiffe_id_bytes) = self
            .storage
            .get(realm_id, &spiffe_index_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(spiffe_id) = std::str::from_utf8(&spiffe_id_bytes) {
                self.storage
                    .delete(realm_id, &keys::encode_spiffe_mapping(spiffe_id))
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &spiffe_index_key)
                .map_err(Self::storage_err)?;
        }

        let agent_subject_id = UserId::new(*agent_id.as_uuid());
        self.rbac
            .purge_user_from_realm(realm_id, &agent_subject_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_agent: {e}"),
            })?;

        let id_key = keys::encode_agent_id(agent_id);
        let owner_index_key = keys::encode_agent_owner_index(
            agent.owner().storage_tag(),
            &agent.owner().uuid_str(),
            agent_id,
        );
        self.storage
            .delete(realm_id, &owner_index_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &id_key)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentDeleted,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Agent>, IdentityError> {
        let limit = crate::identity::cap_page_size(limit)?;
        let scan_by_owner = query.owner_id.is_some();

        let prefix = if let Some(owner) = &query.owner_id {
            keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str())
        } else {
            keys::agent_id_scan_prefix()
        };

        let start = if let Some(cursor_str) = cursor {
            let uuid_str = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = prefix.clone();
            cursor_key.extend_from_slice(uuid_str.as_bytes());
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items: Vec<Agent> = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let agent: Agent = if scan_by_owner {
                let key_str = String::from_utf8_lossy(&entry.key);
                let agent_uuid_str = key_str.rsplit(':').next().unwrap_or("");
                let uuid = uuid::Uuid::parse_str(agent_uuid_str).map_err(|_| {
                    IdentityError::Serialization {
                        reason: format!("invalid agent UUID in owner index: {key_str}"),
                    }
                })?;
                match self.get_agent(realm_id, &AgentId::new(uuid))? {
                    Some(a) => a,
                    None => continue,
                }
            } else {
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
            };

            if let Some(status_filter) = query.status {
                if agent.status() != status_filter {
                    continue;
                }
            }
            if let Some(cap_filter) = &query.capability {
                if !agent.capabilities().contains(cap_filter) {
                    continue;
                }
            }

            items.push(agent);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.suspend_agent_audited(realm_id, agent_id, audit_ctx.as_ref())
    }

    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(AgentStatus::Active);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentReactivated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Ok(agent);
        }

        agent.set_status(AgentStatus::Revoked);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentRevoked,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<CreateAgentApiKeyResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        let label = request.label.trim();
        if label.is_empty() || label.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "credential label must be 1–256 characters".to_string(),
            });
        }

        const MAX_CREDENTIALS_PER_AGENT: usize = 25;
        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let existing = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        let active_count = existing
            .iter()
            .filter(|e| {
                serde_json::from_slice::<AgentCredential>(&e.value)
                    .map(|c| !c.is_revoked())
                    .unwrap_or(false)
            })
            .count();
        if active_count >= MAX_CREDENTIALS_PER_AGENT {
            return Err(IdentityError::QuotaExceeded {
                resource: "agent_credentials",
                limit: MAX_CREDENTIALS_PER_AGENT as u64,
                current: active_count as u64,
            });
        }

        let mut raw = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure generating agent API key".to_string(),
            })?;
        let plaintext_hex = hex::encode(raw);

        use sha2::{Digest, Sha256};
        let hash_bytes = Sha256::digest(raw);
        let hash_hex = hex::encode(hash_bytes);
        raw.zeroize();

        let cred_id = AgentCredentialId::generate();
        let cred = AgentCredential::new(
            cred_id,
            agent_id.clone(),
            AgentCredentialKind::ApiKey,
            label.to_string(),
            hash_hex,
            self.clock.now(),
        );

        let cred_bytes = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let cred_key = keys::encode_agent_credential(agent_id, cred.id());
        self.storage
            .put(realm_id, &cred_key, &cred_bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialCreated,
            "agent_credential",
            &cred.id().as_uuid().to_string(),
        )?;

        Ok(CreateAgentApiKeyResponse {
            credential: cred,
            plaintext_key: PlaintextApiKey::new(plaintext_hex),
        })
    }

    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<AgentCredential>, IdentityError> {
        let prefix = keys::agent_credential_scan_prefix(agent_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut creds = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cred: AgentCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            creds.push(cred);
        }
        Ok(creds)
    }

    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_key = keys::encode_agent_credential(agent_id, cred_id);
        let bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::AgentCredentialNotFound)?;

        let mut cred: AgentCredential =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if cred.agent_id() != agent_id {
            return Err(IdentityError::AgentCredentialNotFound);
        }

        if !cred.is_revoked() {
            cred.revoke(self.clock.now());
            let updated = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            self.storage
                .put(realm_id, &cred_key, &updated)
                .map_err(Self::storage_err)?;
        }

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialRevoked,
            "agent_credential",
            &cred_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError> {
        use crate::abuse::agent_monitor::RateDecision;
        match self.agent_rate_monitor.check_and_record(
            realm_id,
            agent_id,
            std::time::Instant::now(),
        ) {
            RateDecision::Deny {
                triggered_suspension,
            } => {
                if triggered_suspension {
                    let ctx = crate::audit::AuditContext {
                        actor: crate::audit::Actor::System,
                        metadata: Some(AuditMetadata::of(&audit_metadata::AbuseSignal {
                            signal: "agent_rate_limit",
                        })),
                    };
                    if let Err(e) = self.suspend_agent_audited(realm_id, agent_id, Some(&ctx)) {
                        tracing::error!(
                            error = %e,
                            agent_id = %agent_id.as_uuid(),
                            "rate-triggered agent suspension failed"
                        );
                    }
                }
                return Err(IdentityError::AgentRateLimitExceeded);
            }
            RateDecision::Allow => {}
        }

        let agent = IdentityEngine::get_agent(self, realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() != AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }

        use sha2::{Digest, Sha256};
        use subtle::ConstantTimeEq;

        let raw = match hex::decode(plaintext_key_hex) {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };
        let candidate_hash = hex::encode(Sha256::digest(&raw));

        let creds = self.list_agent_credentials(realm_id, agent_id)?;
        for cred in &creds {
            if cred.is_revoked() {
                continue;
            }
            if cred.kind() != AgentCredentialKind::ApiKey {
                continue;
            }
            let stored = cred.credential_hash().as_bytes();
            let candidate = candidate_hash.as_bytes();
            if stored.len() == candidate.len() && stored.ct_eq(candidate).unwrap_u8() == 1 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError> {
        if !self.storage.accepts_writes() {
            return Ok(0);
        }
        self.merge_search_outbox(realm_id, max_entries)
    }

    #[allow(clippy::too_many_lines)]
    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError> {
        let mut stats = crate::identity::cleanup::sweep_expired(
            realm_id,
            self.storage.as_ref(),
            self.clock.as_ref(),
            &self.config.cleanup,
        );

        let now = self.clock.now().as_micros();
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .magic_link_rate_trackers
                .lock()
                .expect("magic link tracker lock"),
            now - Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .password_reset_rate_trackers
                .lock()
                .expect("password reset tracker lock"),
            now - Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock"),
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock"),
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock"),
            now - self.config.rate_limit.ip_window_micros * 2,
        );

        let rl_sweep_specs: &[(&[u8], i64)] = &[
            (
                &keys::ip_login_tracker_scan_prefix(),
                self.config.rate_limit.ip_window_micros * 2,
            ),
            (
                &keys::mfa_tracker_scan_prefix(),
                Self::MFA_LOCKOUT_MICROS * 2,
            ),
            (
                &keys::magic_link_rl_scan_prefix(),
                Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::password_reset_rl_scan_prefix(),
                Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::registration_email_rl_scan_prefix(),
                Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
            ),
        ];
        for (prefix, cutoff_age) in rl_sweep_specs {
            let end = keys::prefix_end(prefix);
            let Ok(entries) = self.storage.scan(realm_id, prefix, &end) else {
                stats.errors += 1;
                continue;
            };
            for entry in entries {
                let Ok(RateTrackerLastFailure {
                    last_failure_micros: last_micros,
                }) = serde_json::from_slice(&entry.value)
                else {
                    continue;
                };
                if now - last_micros >= *cutoff_age {
                    if self.storage.delete(realm_id, &entry.key).is_err() {
                        stats.errors += 1;
                    } else {
                        stats.rate_trackers_pruned += 1;
                    }
                }
            }
        }

        let (max_attempts, _) = self.effective_rate_limit(realm_id);
        stats.rate_trackers_pruned += forget_failure_counts(
            &mut self.attempt_trackers.lock().expect("tracker lock"),
            &format!("{}:", realm_id.as_uuid()),
            max_attempts,
            now,
        );
        stats.rate_trackers_pruned += forget_failure_counts(
            &mut self.mfa_attempt_trackers.lock().expect("mfa tracker lock"),
            &format!("mfa:{}:", realm_id.as_uuid()),
            Self::MFA_MAX_ATTEMPTS,
            now,
        );
        let prefix = keys::attempt_tracker_scan_prefix();
        match self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
        {
            Ok(entries) => {
                for entry in entries {
                    let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value) else {
                        continue;
                    };
                    let tracker = AttemptTracker {
                        failed_count,
                        last_failure_micros,
                    };
                    if !failure_count_is_forgotten(&tracker, max_attempts, now) {
                        continue;
                    }
                    if self
                        .storage
                        .delete_node_local(realm_id, &entry.key)
                        .is_err()
                    {
                        stats.errors += 1;
                    }
                }
            }
            Err(_) => stats.errors += 1,
        }

        match self.sweep_expired_sessions(realm_id) {
            Ok(n) => stats.sessions_evicted += n,
            Err(e) => {
                stats.errors += 1;
                tracing::warn!(
                    realm = %realm_id,
                    error = %e,
                    "cleanup: expired-session sweep failed"
                );
            }
        }

        self.agent_rate_monitor
            .prune_idle(std::time::Instant::now());

        if stats.total_deleted() > 0 {
            let metadata = Some(AuditMetadata::of(&audit_metadata::CleanupCounts {
                auth_codes_deleted: stats.auth_codes_deleted,
                device_codes_deleted: stats.device_codes_deleted,
                pending_tickets_deleted: stats.pending_tickets_deleted,
                grant_families_deleted: stats.grant_families_deleted,
                rate_trackers_pruned: stats.rate_trackers_pruned,
                sessions_evicted: stats.sessions_evicted,
                sessions_deleted: stats.sessions_deleted,
                errors: stats.errors,
            }));
            let ctx = crate::audit::context::AuditContext {
                actor: crate::audit::context::Actor::System,
                metadata,
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                crate::audit::AuditAction::Cleanup,
                "system",
                &realm_id.to_string(),
            )?;
        }

        Ok(stats)
    }

    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64) {
        self.flush_approval_webhook_outbox_inner(realm_id)
    }

    fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<crate::core::OrganizationId>,
    ) -> Option<crate::core::OrganizationId> {
        Self::active_org_context(self, realm_id, org_id)
    }

    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Arc<crate::identity::tokens::RsaSigningKey>, IdentityError> {
        let key_str = realm_id.as_uuid().to_string();
        {
            let cache = self.realm_saml_keys.lock().expect("saml key cache");
            if let Some(k) = cache.get(&key_str) {
                return Ok(k.clone());
            }
        }
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);

        use SamlStoredKey as Stored;

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key = if let Some(raw) = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
        {
            let json_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            let stored: Stored =
                serde_json::from_slice(&json_bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
                &stored.pkcs8,
                &stored.cert,
            )?
        } else {
            let generated = crate::identity::tokens::RsaSigningKey::generate(
                issuer_cn,
                3650,
                self.clock.now(),
            )?;
            let stored_struct = Stored {
                pkcs8: generated.pkcs8_bytes().to_vec(),
                cert: generated.cert_der().to_vec(),
            };
            let json_bytes =
                serde_json::to_vec(&stored_struct).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let body = crate::identity::key_encryption::wrap_key(&json_bytes, kek)?;
            self.storage
                .put(&sys_realm, &storage_key, &body)
                .map_err(Self::storage_err)?;
            generated
        };
        let arc = Arc::new(key);
        {
            let mut cache = self.realm_saml_keys.lock().expect("saml key cache");
            cache.insert(key_str, arc.clone());
        }
        Ok(arc)
    }

    fn put_saml_state(
        &self,
        bag: &crate::identity::federation::saml::SamlStateBag,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let live = crate::identity::cleanup::sweep_saml_states(
            &bag.realm_id,
            self.storage.as_ref(),
            now_secs,
        )
        .map(|_| ())
        .and_then(|()| {
            let prefix = keys::saml_state_scan_prefix();
            let end = keys::prefix_end(&prefix);
            self.storage
                .scan(&bag.realm_id, &prefix, &end)
                .map(|e| e.len())
        })
        .map_err(Self::storage_err)?;
        if live >= crate::identity::federation::saml::SAML_STATE_MAX_PER_REALM {
            tracing::warn!(
                realm = %bag.realm_id,
                live,
                "SAML request-state capacity reached; refusing new SP-initiated login"
            );
            return Err(IdentityError::RateLimited);
        }

        let key = keys::encode_saml_state_key(&bag.token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::federation::saml::SamlStateBag, IdentityError> {
        let bag: crate::identity::federation::saml::SamlStateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_saml_state_key(token),
            &keys::encode_consumed_saml_state(&Self::sha256_hex(token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::saml::SamlStateBag| {
                bag.created_at
                    .add_micros(crate::identity::federation::saml::SAML_STATE_TTL_SECS * 1_000_000)
            },
        )?;
        let age_secs = (self.clock.now().as_micros() - bag.created_at.as_micros()) / 1_000_000;
        if age_secs > crate::identity::federation::saml::SAML_STATE_TTL_SECS {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_saml_assertion_id(idp_id, assertion_id);
        if self
            .storage
            .put_if_absent(realm_id, &key, &expires_at_secs.to_le_bytes())
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::Saml(SamlError::Replay))
        }
    }

    fn is_storage_healthy(&self) -> bool {
        let probe_realm = keys::system_realm_id();
        self.storage.get(&probe_realm, b"health:probe").is_ok()
    }

    fn is_write_fenced(&self) -> bool {
        self.storage.is_write_fenced()
    }

    fn export_all_users(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, User>,
    ) -> Result<(), IdentityError> {
        let mut failure = None;
        self.walk_prefix(realm_id, &keys::user_id_scan_prefix(), &mut |_, value| {
            match Self::deserialize_user(value) {
                Ok(user) => visit(user),
                Err(e) => {
                    failure = Some(e);
                    std::ops::ControlFlow::Break(())
                }
            }
        })?;
        failure.map_or(Ok(()), Err)
    }

    fn export_all_credentials(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, crate::identity::CredentialExport>,
    ) -> Result<(), IdentityError> {
        use crate::identity::credentials::StoredCredential;
        use std::ops::ControlFlow;
        let prefix = keys::credential_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, value| {
            let Ok(stored) = crate::codec::decode::<StoredCredential>(value) else {
                return ControlFlow::Continue(());
            };
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
            else {
                return ControlFlow::Continue(());
            };
            visit(crate::identity::CredentialExport {
                user_id: UserId::new(uuid),
                phc_string: stored.hash,
                created_at_micros: stored.created_at,
            })
        })
    }

    fn export_all_mfa_factors(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, crate::identity::MfaFactorExport>,
    ) -> Result<(), IdentityError> {
        use crate::identity::MfaFactorExport;
        use std::ops::ControlFlow;

        let mut failure = None;
        let mut stopped = false;

        let prefix = keys::mfa_totp_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, _| {
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
            else {
                tracing::warn!("skipping TOTP export: unparseable user id in storage key");
                return ControlFlow::Continue(());
            };
            let user_id = UserId::new(uuid);
            let factor = self
                .load_mfa_state(realm_id, &user_id)
                .map(|state| state.map(|state| MfaFactorExport::Totp { user_id, state }));
            match factor {
                Ok(None) => ControlFlow::Continue(()),
                Ok(Some(factor)) => {
                    let flow = visit(factor);
                    stopped = flow.is_break();
                    flow
                }
                Err(e) => {
                    failure = Some(e);
                    ControlFlow::Break(())
                }
            }
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        if stopped {
            return Ok(());
        }

        let prefix = keys::webauthn_credential_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, value| {
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| s.split_once(':'))
                .and_then(|(uuid_str, _)| uuid::Uuid::parse_str(uuid_str).ok())
            else {
                tracing::warn!("skipping passkey export: unparseable user id in storage key");
                return ControlFlow::Continue(());
            };
            let stored: crate::identity::webauthn::StoredWebAuthnCredential =
                match serde_json::from_slice(value) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(err = %e, "skipping passkey export: undecodable record");
                        return ControlFlow::Continue(());
                    }
                };
            visit(MfaFactorExport::Passkey {
                user_id: UserId::new(uuid),
                credential: stored,
            })
        })?;
        failure.map_or(Ok(()), Err)
    }

    fn import_mfa_factor(
        &self,
        realm_id: &RealmId,
        factor: &crate::identity::MfaFactorExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::MfaFactors(std::slice::from_ref(factor)),
            overwrite,
        )
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: crate::identity::ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        self.import_records_batch(realm_id, records, overwrite)
    }

    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        Ok(key.pkcs8_bytes().to_vec())
    }

    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.export_realm_id_token_rsa_key_inner(realm_id)
    }

    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_realm_id_token_rsa_key_inner(realm_id, pkcs8, overwrite)
    }

    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        self.export_retiring_id_token_rsa_keys_inner(realm_id)
    }

    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_retiring_id_token_rsa_key_inner(realm_id, key, overwrite)
    }

    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, IdentityError> {
        self.storage
            .read_snapshot()
            .map_err(|e| IdentityError::Storage(Box::new(e)))
    }

    fn read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Option<Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(Some(Arc::new(EmbeddedIdentityEngine::read_view(
            self, storage, rbac, audit,
        )?)))
    }

    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
    ) -> Result<RpLogoutResult, IdentityError> {
        self.initiate_logout_inner(realm_id, request)
    }

    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &crate::identity::email::EmailService,
        realm_branding: Option<&crate::identity::email::EmailBranding>,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError> {
        use crate::identity::otp::{self as otp_mod, StoredOtp, OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS};

        self.require_mfa_method(realm_id, "email_otp")?;

        let resend_suffix = otp_mod::recipient_resend_key_suffix(&email.to_ascii_lowercase());
        self.count_otp_resend(
            realm_id,
            &keys::encode_email_resend_count(&resend_suffix),
            now_unix_ts,
            IdentityError::RateLimited,
        )?;

        let (expiry_secs, max_attempts) = match self.get_realm(realm_id) {
            Ok(Some(realm)) => {
                let cfg = realm.config();
                (
                    cfg.email_otp_expiry_seconds.unwrap_or(OTP_EXPIRY_SECS),
                    cfg.email_otp_max_attempts.unwrap_or(OTP_MAX_ATTEMPTS),
                )
            }
            _ => (OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS),
        };

        let rng = ring::rand::SystemRandom::new();
        let nonce = otp_mod::generate_otp_nonce(&rng)?;
        let expiry_unix_ts = now_unix_ts.saturating_add(expiry_secs);
        let (digits, stored) = StoredOtp::create(
            &rng,
            otp_hmac_key_bytes,
            email,
            expiry_unix_ts,
            max_attempts,
        )?;

        let otp_key = keys::encode_email_pending_otp(&nonce);
        let otp_bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &otp_key, &otp_bytes)
            .map_err(Self::storage_err)?;

        email_service
            .send_otp_email(email, digits.as_str(), realm_branding)
            .map_err(|e| IdentityError::Internal {
                reason: format!(
                    "email OTP delivery failed: {}",
                    e.to_string()
                        .replace(email, &crate::identity::email::mask_email_address(email))
                ),
            })?;

        Ok(nonce)
    }

    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        now_unix_ts: u64,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredOtp;

        self.require_mfa_method(realm_id, "email_otp")?;
        let otp_key = keys::encode_email_pending_otp(nonce);

        let redemption_lock =
            self.otp_redemption_lock(&Self::pending_otp_lock_key(realm_id, "email", nonce));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &otp_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidEmailOtp)?;

        let stored: StoredOtp =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.is_expired(now_unix_ts) {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::InvalidEmailOtp);
        }

        let Some(slot) = self.claim_guess_slot(
            realm_id,
            &keys::encode_guess_slot_prefix("email-otp", nonce),
            stored.max_attempts,
            Self::otp_expiry(&stored),
        )?
        else {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::InvalidEmailOtp);
        };

        let result = stored.verify(candidate_code, email, otp_hmac_key_bytes);

        match result {
            Ok(()) => {
                if !self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_otp("email", nonce),
                    Self::otp_expiry(&stored),
                )? {
                    return Err(IdentityError::InvalidEmailOtp);
                }
                self.storage
                    .delete(realm_id, &otp_key)
                    .map_err(Self::storage_err)?;
                Ok(())
            }
            Err(_) => {
                if slot >= stored.max_attempts {
                    let _ = self.storage.delete(realm_id, &otp_key);
                }
                Err(IdentityError::InvalidEmailOtp)
            }
        }
    }

    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<crate::identity::session_version::SvDeltaResponse>, IdentityError> {
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.list_deltas(realm_id, since, limit)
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
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump(realm_id, session_id, retention)
    }

    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError> {
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump_all(realm_id, retention)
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

    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &RegisterProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_active_realm(realm_id)?;
        let canonical = Self::validate_protected_resource_request(request)?;
        let uri_key = keys::encode_resource_server_uri_index(canonical.as_str());
        if self
            .storage
            .get(realm_id, &uri_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateResourceUri);
        }
        let now = self.clock.now();
        let id = crate::core::ResourceServerId::generate();
        let resource = ProtectedResource {
            id: id.clone(),
            realm_id: realm_id.clone(),
            resource_uri: canonical.as_str().to_string(),
            display_name: request.display_name.clone(),
            scopes: request.scopes.clone(),
            required_claims: request.required_claims.clone(),
            introspection_client_id: request.introspection_client_id.clone(),
            created_at: now,
            updated_at: now,
        };
        let primary_key = keys::encode_resource_server_id(&id);
        let bytes = serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put_batch(
                realm_id,
                &[
                    (primary_key, bytes),
                    (uri_key, id.as_uuid().as_bytes().to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(
                &audit_metadata::ResourceServerRegistered {
                    resource_id: id.as_uuid().to_string(),
                    resource_uri: canonical.as_str(),
                    display_name: &request.display_name,
                },
            )),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceRegistered,
            "protected_resource",
            &id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<Option<ProtectedResource>, IdentityError> {
        let key = keys::encode_resource_server_id(resource_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let resource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(resource))
    }

    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<ProtectedResource>, IdentityError> {
        let prefix = keys::resource_server_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut resources = Vec::with_capacity(entries.len());
        for entry in entries {
            let r =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            resources.push(r);
        }
        Ok(resources)
    }

    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
        request: &UpdateProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let mut resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if let Some(name) = &request.display_name {
            resource.display_name = name.clone();
        }
        if let Some(scopes) = &request.scopes {
            crate::identity::mcp::validate_mcp_scope_vocabulary(scopes)
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
            resource.scopes = scopes.clone();
        }
        if let Some(claims) = &request.required_claims {
            resource.required_claims = claims.clone();
        }
        if let Some(client) = &request.introspection_client_id {
            resource.introspection_client_id.clone_from(client);
        }
        resource.updated_at = self.clock.now();
        let new_bytes =
            serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &new_bytes)
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: None,
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceUpdated,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let canonical =
            crate::core::Uri::try_from(resource.resource_uri.clone()).map_err(|_| {
                IdentityError::Internal {
                    reason: "stored protected resource has an invalid resource_uri".to_string(),
                }
            })?;
        self.revoke_resource_tokens(realm_id, &canonical)?;
        let uri_key = keys::encode_resource_server_uri_index(&resource.resource_uri);
        self.storage
            .write_batch(realm_id, &[], &[key, uri_key])
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::ResourceServerRemoved {
                resource_id: resource_id.as_uuid().to_string(),
                resource_uri: &resource.resource_uri,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceDeleted,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError> {
        self.resolve_authorization_resource(realm_id, resource)
            .map(|uri| uri.as_str().to_string())
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[RegisterProtectedResourceRequest],
    ) -> Result<ProtectedResourceReconcileReport, IdentityError> {
        let mut canonical: Vec<String> = Vec::with_capacity(declared.len());
        let mut declared_uris: HashSet<String> = HashSet::with_capacity(declared.len());
        for request in declared {
            let uri = Self::validate_protected_resource_request(request)?;
            if !declared_uris.insert(uri.as_str().to_string()) {
                return Err(IdentityError::InvalidInput {
                    reason: format!(
                        "protected resource resource_uri `{}` is declared more than once",
                        uri.as_str()
                    ),
                });
            }
            canonical.push(uri.as_str().to_string());
        }

        let existing = self.list_protected_resources(realm_id)?;
        let mut report = ProtectedResourceReconcileReport::default();

        for resource in &existing {
            if !declared_uris.contains(resource.resource_uri.as_str()) {
                self.delete_protected_resource(realm_id, &resource.id)?;
                report.removed.push(resource.resource_uri.clone());
            }
        }

        let by_uri: HashMap<&str, &ProtectedResource> = existing
            .iter()
            .map(|r| (r.resource_uri.as_str(), r))
            .collect();
        for (request, uri) in declared.iter().zip(&canonical) {
            match by_uri.get(uri.as_str()) {
                Some(current) => {
                    let drifted = current.display_name != request.display_name
                        || current.scopes != request.scopes
                        || current.required_claims != request.required_claims
                        || current.introspection_client_id != request.introspection_client_id;
                    if drifted {
                        self.update_protected_resource(
                            realm_id,
                            &current.id,
                            &UpdateProtectedResourceRequest {
                                display_name: Some(request.display_name.clone()),
                                scopes: Some(request.scopes.clone()),
                                required_claims: Some(request.required_claims.clone()),
                                introspection_client_id: Some(
                                    request.introspection_client_id.clone(),
                                ),
                            },
                        )?;
                        report.updated.push(uri.clone());
                    }
                }
                None => {
                    self.register_protected_resource(realm_id, request)?;
                    report.registered.push(uri.clone());
                }
            }
        }
        Ok(report)
    }

    #[allow(clippy::too_many_lines)]
    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
    ) -> Result<Rfc8693Response, IdentityError> {
        use crate::identity::mcp::intersect_three;
        use crate::identity::tokens::ActClaim;

        self.require_active_realm(realm_id)?;

        self.require_token_exchange_client(realm_id, &request.client_id)?;

        let now_micros = self.clock.now().as_micros();
        let now_secs = now_micros / 1_000_000;

        const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
        if request.subject_token_type != ACCESS_TOKEN_TYPE {
            return Err(IdentityError::TokenExchangeRejected {
                reason: format!(
                    "subject_token_type must be {ACCESS_TOKEN_TYPE} (got {})",
                    request.subject_token_type
                ),
                oauth_error: "invalid_request",
            });
        }

        self.require_serving_reads()?;
        let subject_claims = self
            .validate_token(realm_id, &request.subject_token)
            .map_err(|_| IdentityError::TokenExchangeRejected {
                reason: "invalid or expired subject_token".into(),
                oauth_error: "invalid_grant",
            })?;
        let subject_remaining = subject_claims.exp.saturating_sub(now_secs);

        if let Some(ref subject_cnf) = subject_claims.cnf {
            match request.dpop_jkt {
                Some(ref presented_jkt) if *presented_jkt == subject_cnf.jkt => {}
                _ => {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "subject_token is DPoP-bound; a DPoP proof matching \
                                 cnf.jkt is required to exchange it"
                            .to_string(),
                        oauth_error: "invalid_grant",
                    });
                }
            }
        }
        if let Some(ref jti) = request.dpop_jti {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        let (actor_sub, actor_scope_owned, actor_permissions_owned) =
            if let Some(ref actor_jwt) = request.actor_token {
                const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
                if request.actor_token_type.as_deref() != Some(JWT_TOKEN_TYPE) {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: format!("actor_token_type must be {JWT_TOKEN_TYPE}"),
                        oauth_error: "invalid_request",
                    });
                }

                let actor_claims = self
                    .verify_token_signature_for_realm(realm_id, actor_jwt)
                    .map_err(|_| IdentityError::TokenExchangeRejected {
                        reason: "actor_token signature verification failed".to_string(),
                        oauth_error: "invalid_grant",
                    })?;

                if actor_claims.token_type != "access" {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token must be an access token".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if actor_claims.exp <= now_secs {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token has expired".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if crate::core::TokenSubject::parse(&actor_claims.sub)
                    != Some(crate::core::TokenSubject::Client(request.client_id.clone()))
                {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token.sub does not match client_id".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                let actor_jti = actor_claims.jti.clone().ok_or_else(|| {
                    IdentityError::TokenExchangeRejected {
                        reason: "actor_token missing jti".to_string(),
                        oauth_error: "invalid_grant",
                    }
                })?;
                let actor_exp = actor_claims.exp;
                self.check_and_record_actor_jti(realm_id, &actor_jti, now_secs, actor_exp)?;

                let scope = actor_claims
                    .scope
                    .unwrap_or_else(|| subject_claims.scope.clone().unwrap_or_default());

                (
                    crate::identity::tokens::issued_client_id(&request.client_id),
                    scope,
                    actor_claims.permissions.clone(),
                )
            } else {
                let actor_sub = crate::identity::tokens::issued_client_id(&request.client_id);
                let actor_scope = subject_claims.scope.clone().unwrap_or_default();
                (actor_sub, actor_scope, Vec::new())
            };

        if self.agent_sub_is_not_active(realm_id, &actor_sub)? {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "actor is not an active agent".to_string(),
                oauth_error: "invalid_grant",
            });
        }
        let mut chain_entry = subject_claims.act.as_ref();
        while let Some(act) = chain_entry {
            if self.agent_sub_is_not_active(realm_id, &act.sub)? {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "act chain contains an agent that is not active".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
            chain_entry = act.act.as_deref();
        }

        let existing_depth = subject_claims.act.as_ref().map_or(0, |a| {
            a.depth_up_to(usize::from(self.config.max_act_chain_depth))
        });
        let new_depth = existing_depth + 1;

        let actor_ceiling = self.actor_depth_ceiling(realm_id, &actor_sub)?;
        let chain_ceiling =
            self.chain_depth_ceiling(realm_id, subject_claims.act.as_ref(), actor_ceiling)?;

        if new_depth as u8 > chain_ceiling {
            return Err(IdentityError::DelegationDepthExceeded {
                max: chain_ceiling,
                attempted: new_depth as u8,
            });
        }

        let subject_scope = subject_claims.scope.as_deref().unwrap_or("");
        let effective_scope =
            intersect_three(subject_scope, &actor_scope_owned, request.scope.as_deref());
        if effective_scope.is_empty() {
            return Err(IdentityError::EmptyScopeIntersection);
        }

        let ttl = subject_remaining.min(self.config.token.access_token_ttl_secs);
        let exp = now_secs + ttl;

        let new_act = ActClaim {
            sub: actor_sub.clone(),
            act: subject_claims.act.clone().map(Box::new),
        };

        let resource_target = request
            .resource
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let audience_target = request
            .audience
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let aud = if let Some(resource_uri) = resource_target {
            crate::identity::tokens::Audience::Multi(vec![
                subject_claims.aud.base().to_string(),
                resource_uri,
            ])
        } else if let Some(audience) = audience_target {
            crate::identity::tokens::Audience::Single(audience)
        } else {
            subject_claims.aud.clone()
        };

        let permissions: Vec<String> = {
            let actor_perm_set: std::collections::HashSet<&str> =
                actor_permissions_owned.iter().map(|s| s.as_str()).collect();
            subject_claims
                .permissions
                .iter()
                .filter(|p| actor_perm_set.contains(p.as_str()))
                .cloned()
                .collect()
        };

        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &subject_claims.sub,
            &crate::identity::tokens::issued_client_id(&request.client_id),
            "urn:ietf:params:oauth:grant-type:token-exchange",
            Some(effective_scope.as_str()),
            (!subject_claims.sid.is_empty()).then_some(subject_claims.sid.as_str()),
            &[],
            &[],
            &permissions,
            &subject_claims.custom,
        )?;
        let custom = crate::identity::pre_token_webhook::merge_extra_claims(
            subject_claims.custom.clone(),
            extra_claims,
        );

        let signing_key = self.get_signing_key_or_default(realm_id);
        let jti = uuid::Uuid::new_v4().to_string();
        let issued_claims = crate::identity::tokens::TokenClaims {
            sub: subject_claims.sub.clone(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp,
            iat: now_secs,
            sid: subject_claims.sid.clone(),
            tid: realm_id.to_string(),
            oid: subject_claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(jti.clone()),
            fid: subject_claims.fid.clone(),
            scope: Some(effective_scope.clone()),
            nonce: None,
            azp: None,
            cnf: request
                .dpop_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions,
            act: Some(new_act),
            amr: subject_claims.amr.clone(),
            sv: subject_claims.sv,
            custom,
        };
        let access_token = signing_key.issue_token(&issued_claims)?;

        let audit_ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::TokenExchanged {
                actor: &actor_sub,
                on_behalf_of: &subject_claims.sub,
                delegation_chain: crate::identity::tokens::delegation_chain(
                    &subject_claims.sub,
                    issued_claims.act.as_ref(),
                ),
                delegation_depth: new_depth,
                effective_scope: &effective_scope,
                token_jti: &jti,
                dpop_jkt: request.dpop_jkt.as_deref(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::AgentDelegation,
            "token",
            &jti,
        )?;

        let delegation_id = uuid::Uuid::new_v4().to_string();
        let now_ts = self.clock.now();
        let expires_ts = crate::core::Timestamp::from_micros(exp * 1_000_000);
        let grant = crate::identity::types::StoredDelegationGrant {
            delegation_id,
            actor_sub: actor_sub.clone(),
            user_sub: subject_claims.sub.clone(),
            granted_scope: effective_scope.clone(),
            created_at: now_ts,
            expires_at: expires_ts,
            revoked: false,
            token_jti: jti.clone(),
            parent_token_jti: subject_claims.jti.clone(),
        };
        self.store_delegation_grant_inner(realm_id, &grant)?;
        if let Some(parent_jti) = &grant.parent_token_jti {
            if self.jti_revoked_in_storage(realm_id, parent_jti)? {
                self.revoke_delegation_tree(realm_id, grant, "parent_revoked")?;
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "the subject token was revoked".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
        }

        Ok(Rfc8693Response {
            access_token,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            token_type: if request.dpop_jkt.is_some() {
                "DPoP"
            } else {
                "Bearer"
            }
            .to_string(),
            expires_in: ttl,
            scope: effective_scope,
        })
    }

    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        _now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_actor_jti(jti);
        let fresh = self
            .storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)?;
        if !fresh {
            return Err(IdentityError::ActorTokenReplayed);
        }
        Ok(())
    }

    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<crate::identity::types::DelegationGrantEntry>, IdentityError> {
        self.list_delegation_grants_inner(realm_id, user_sub)
    }

    fn revoke_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_delegation_grant_inner(realm_id, delegation_id, user_sub)
    }

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateApprovalRequestInput,
    ) -> Result<crate::identity::types::ApprovalRequest, IdentityError> {
        self.require_active_realm(realm_id)?;
        let approval = self.create_approval_request_inner(realm_id, request)?;
        self.notify_approval_webhook_inner(realm_id, &approval);
        Ok(approval)
    }
    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<crate::identity::types::ApprovalRequest, IdentityError> {
        self.get_approval_request_inner(realm_id, request_id)
    }
    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        capability_ttl_secs: Option<i64>,
    ) -> Result<crate::identity::types::ApprovalRequestResponse, IdentityError> {
        self.approve_approval_request_inner(realm_id, request_id, capability_ttl_secs)
    }
    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        reason: Option<String>,
    ) -> Result<crate::identity::types::ApprovalRequestResponse, IdentityError> {
        self.deny_approval_request_inner(realm_id, request_id, reason)
    }
    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        status_filter: Option<crate::identity::types::ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<crate::identity::types::Page<crate::identity::types::ApprovalRequest>, IdentityError>
    {
        self.list_approval_requests_inner(realm_id, status_filter, cursor, limit)
    }

    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<crate::core::AgentId, IdentityError> {
        self.validate_capability_token_inner(realm_id, token, tool_name, action, caller_sub)
    }

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::IssueAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.issue_aat_inner(realm_id, request)
    }

    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::DeriveAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.derive_aat_inner(realm_id, request)
    }

    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<crate::identity::types::AatClaims, IdentityError> {
        self.parse_and_validate_aat(realm_id, aat, expected_aud)
    }

    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_aat_inner(realm_id, jti)
    }

    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateTransactionTokenRequest,
    ) -> Result<crate::identity::types::TransactionTokenResponse, IdentityError> {
        self.issue_transaction_token_inner(realm_id, request)
    }

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::types::TransactionTokenClaims, IdentityError> {
        self.consume_transaction_token_inner(realm_id, token)
    }

    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.block_dpop_jkt_inner(realm_id, jkt)
    }

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.unblock_dpop_jkt_inner(realm_id, jkt)
    }

    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateCrossRealmPolicyRequest,
    ) -> Result<crate::identity::types::CrossRealmTrustPolicy, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.create_cross_realm_policy_inner(realm_id, request)
    }

    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.get_cross_realm_policy_inner(realm_id, policy_id)
    }

    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.list_cross_realm_policies_inner(realm_id)
    }

    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_cross_realm_policy_inner(realm_id, policy_id)
    }

    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError> {
        self.check_cross_realm_policy_inner(target_realm, source_realm, capability)
    }

    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::RegisterSpiffeIdRequest,
    ) -> Result<crate::identity::types::SpiffeIdentityMapping, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.register_spiffe_mapping_inner(realm_id, request)
    }

    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError> {
        self.lookup_agent_by_spiffe_id_inner(realm_id, spiffe_id)
    }

    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_spiffe_mapping_inner(realm_id, agent_id)
    }

    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError> {
        self.validate_spiffe_svid_inner(realm_id, der_cert)
    }
}
