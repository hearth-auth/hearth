use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata, CreateAuditEvent};
use crate::core::{ClientId, RealmId, Timestamp, UserId};
use crate::identity::credentials::{self, StoredCredential};
use crate::identity::error::IdentityError;
use crate::identity::oidc::OAuthClient;
use crate::identity::types::{
    ImportClientRequest, ImportUserRequest, RawCredential, RealmConfig, User,
};
use crate::identity::{keys, validation};
use crate::identity::{RealmEngine as _, RecordEngine as _};
use crate::storage::write_pipeline::WRITE_PIPELINE_DEPTH;
use crate::storage::{Precondition, RowWrite};

use super::profile::ask_for_missing_details;
use super::{audit_metadata, classify_phc_algorithm, EmbeddedIdentityEngine};

pub(super) const IMPORT_PIPELINE_DEPTH: usize = 64;

pub(super) const RESTORE_PIPELINE_DEPTH: usize = WRITE_PIPELINE_DEPTH;

pub(super) type ImportRows = Vec<(Vec<u8>, Vec<u8>)>;

pub(super) enum ImportSlot {
    Done(Result<User, IdentityError>),
    Pending(User, Box<crate::audit::AuditPendingWrite>),
}

pub(super) struct PreparedImport {
    pub(super) user: User,
    pub(super) unclaimed: Vec<Precondition>,
    pub(super) puts: ImportRows,
    pub(super) deletes: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct LiveImport<'a> {
    pub(super) realm: Option<RealmConfig>,
    pub(super) users_left: Option<u64>,
    pub(super) audit: Option<&'a AuditContext>,
}

impl LiveImport<'_> {
    fn check_users_left(
        &self,
        results: &[Result<User, IdentityError>],
        slots: &[ImportSlot],
    ) -> Result<(), IdentityError> {
        let Some(left) = self.users_left else {
            return Ok(());
        };
        let pending = slots
            .iter()
            .filter(|slot| !matches!(slot, ImportSlot::Done(Err(_))));
        let imported = results.iter().filter(|r| r.is_ok()).count() + pending.count();
        if (imported as u64) < left {
            return Ok(());
        }
        let quotas = self.realm.as_ref().and_then(|realm| realm.quotas.as_ref());
        let limit = quotas.and_then(|quotas| quotas.max_users).unwrap_or(0);
        Err(IdentityError::QuotaExceeded {
            resource: "users",
            limit,
            current: limit,
        })
    }
}

impl ImportSlot {
    pub(super) fn leads_commit(&self) -> bool {
        matches!(self, Self::Pending(_, pending) if pending.handle.leads_commit())
    }
}

const IMPORTED_PASSWORD: audit_metadata::ImportedPassword = audit_metadata::ImportedPassword {
    password: "imported",
};

fn imported_password(request: &ImportUserRequest) -> Option<AuditMetadata> {
    let credential = request.credential.as_ref();
    credential.map(|_| AuditMetadata::of(&IMPORTED_PASSWORD))
}

fn import_audit(request: &ImportUserRequest, live: &LiveImport<'_>) -> AuditContext {
    let context = live.audit.cloned().unwrap_or(AuditContext {
        actor: Actor::System,
        metadata: None,
    });
    let password = imported_password(request);
    let metadata = match (context.metadata, password) {
        (Some(known), Some(_)) => Some(known.with(&IMPORTED_PASSWORD)),
        (known, password) => known.or(password),
    };
    AuditContext {
        metadata,
        ..context
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn import_user_record(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        self.import_live_user(realm_id, request, &LiveImport::default())
    }

    fn import_live_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
        live: &LiveImport<'_>,
    ) -> Result<User, IdentityError> {
        let user = loop {
            let import = self.prepare_import(realm_id, request, live.realm.as_ref())?;
            if self.write_if(realm_id, &import.unclaimed, &import.puts, &import.deletes)? {
                break import.user;
            }
        };

        self.record_audit(
            realm_id,
            Some(&import_audit(request, live)),
            AuditAction::UserCreated,
            "user",
            &user.id().as_uuid().to_string(),
        )?;

        Ok(user)
    }

    fn imported_credential(
        &self,
        raw: &RawCredential,
        live_realm: Option<&RealmConfig>,
        now: i64,
    ) -> Result<Vec<u8>, IdentityError> {
        if let Some(realm) = live_realm {
            self.check_password_hash_field(realm, &raw.phc_string)?;
        }
        let algorithm =
            classify_phc_algorithm(&raw.phc_string).ok_or_else(|| IdentityError::InvalidInput {
                reason: "unrecognized password hash format".to_string(),
            })?;
        Self::serialize_credential(&StoredCredential {
            algorithm,
            hash: raw.phc_string.clone(),
            created_at: raw.created_at_micros.map_or(now, |at| at.min(now)),
            pepper_version: raw.pepper_version,
        })
    }

    pub(super) fn prepare_import(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
        live_realm: Option<&RealmConfig>,
    ) -> Result<PreparedImport, IdentityError> {
        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name =
            Self::display_name_or_full_name(&request.display_name, &first_name, &last_name)?;

        let email_key = keys::encode_user_email(&email);
        if self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let user_id = request.id.clone().unwrap_or_else(UserId::generate);
        let id_key = keys::encode_user_id(&user_id);
        if self
            .storage
            .get(realm_id, &id_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::InvalidInput {
                reason: "a user with this id already exists".to_string(),
            });
        }

        let now = self.clock.now();
        let restored = request.restored.as_ref();
        let required_actions = match (restored, live_realm) {
            (Some(restored), _) => restored.required_actions.clone(),
            (None, Some(realm)) => realm.default_required_actions.clone(),
            (None, None) => Vec::new(),
        };
        let mut user = User::new(
            user_id.clone(),
            email.clone(),
            display_name,
            first_name,
            last_name,
            request.status,
            required_actions,
            restored.and_then(|r| r.created_at).unwrap_or(now),
            restored.and_then(|r| r.updated_at).unwrap_or(now),
        );
        if let Some(r) = restored {
            user.set_email_verified(r.email_verified);
            user.set_email_otp_enabled(r.email_otp_enabled);
            user.set_email_codes_off(r.email_codes_off);
        }

        if let Some(realm) = live_realm {
            let definitions = realm.attribute_definitions.as_ref().map(|d| &d.users);
            validation::validate_attributes(&request.attributes, definitions.map(Vec::as_slice))?;
        }
        if !request.attributes.is_empty() {
            Self::validate_user_attributes(&request.attributes)?;
            user.set_attributes(request.attributes.clone());
        }
        if let Some(realm) = live_realm {
            ask_for_missing_details(&mut user, realm.attribute_definitions.as_ref());
        }

        let user_bytes = Self::serialize_user(&user)?;
        let user_id_bytes = keys::encode_user_id_value(&user_id);

        let mut unclaimed = vec![
            Precondition::absent(email_key.clone()),
            Precondition::absent(id_key.clone()),
        ];
        let mut deletes = Vec::new();
        if live_realm.is_some() {
            let reservation = self.unreserved_email(realm_id, &email, &user_id, false)?;
            deletes.push(reservation.key.clone());
            unclaimed.push(reservation);
        }
        let mut entries = Vec::with_capacity(10);
        entries.push((email_key, user_id_bytes));
        entries.push((id_key, user_bytes));
        entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);

        if let Some(raw) = &request.credential {
            let cred_bytes = self.imported_credential(raw, live_realm, now.as_micros())?;
            let cred_key = keys::encode_credential_key(&user_id);
            entries.push((cred_key, cred_bytes));
        }

        Ok(PreparedImport {
            user,
            unclaimed,
            puts: entries,
            deletes,
        })
    }

    fn check_password_hash_field(
        &self,
        realm: &RealmConfig,
        phc_string: &str,
    ) -> Result<(), IdentityError> {
        let config = self.credential_config_with(realm);
        credentials::check_importable_hash(phc_string, &config).map_err(|e| match e {
            IdentityError::InvalidInput { reason } => IdentityError::InvalidInput {
                reason: format!("password_hash: {reason}"),
            },
            other => other,
        })
    }

    pub(super) fn import_live_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
        audit: &AuditContext,
    ) -> Vec<Result<User, IdentityError>> {
        let active = if keys::is_system_realm(realm_id) {
            Ok(())
        } else {
            self.require_active_realm(realm_id)
        };
        let realm = match active.and_then(|()| self.get_realm(realm_id)) {
            Ok(realm) => realm
                .map(|realm| realm.config().clone())
                .unwrap_or_default(),
            Err(e) => {
                let reason = e.to_string();
                return requests
                    .iter()
                    .map(|_| {
                        Err(IdentityError::InvalidInput {
                            reason: reason.clone(),
                        })
                    })
                    .collect();
            }
        };
        let max_users = realm.quotas.as_ref().and_then(|quotas| quotas.max_users);
        let users_left = max_users.map(|max| {
            let prefix = keys::user_id_scan_prefix();
            let users = self.storage.count_prefix(realm_id, &prefix, max);
            max.saturating_sub(users.unwrap_or(max))
        });
        self.import_users_in_chunks(
            realm_id,
            requests,
            IMPORT_PIPELINE_DEPTH,
            &LiveImport {
                realm: Some(realm),
                users_left,
                audit: Some(audit),
            },
        )
    }

    pub(super) fn import_users_in_chunks(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
        depth: usize,
        live: &LiveImport<'_>,
    ) -> Vec<Result<User, IdentityError>> {
        if keys::is_system_realm(realm_id) {
            return requests
                .iter()
                .map(|_| {
                    Err(IdentityError::SystemRealmProtected {
                        operation: "import_user",
                    })
                })
                .collect();
        }
        let mut results = Vec::with_capacity(requests.len());
        for chunk in requests.chunks(depth.max(1)) {
            self.import_user_chunk(realm_id, chunk, live, &mut results);
        }
        results
    }

    pub(super) fn import_user_chunk(
        &self,
        realm_id: &RealmId,
        chunk: &[ImportUserRequest],
        live: &LiveImport<'_>,
        results: &mut Vec<Result<User, IdentityError>>,
    ) {
        let mut slots: Vec<ImportSlot> = Vec::with_capacity(chunk.len());
        for request in chunk {
            let prepared = live
                .check_users_left(results, &slots)
                .and_then(|()| self.prepare_import(realm_id, request, live.realm.as_ref()));
            let PreparedImport {
                user,
                unclaimed,
                puts,
                deletes,
            } = match prepared {
                Ok(prepared) => prepared,
                Err(e) => {
                    slots.push(ImportSlot::Done(Err(e)));
                    continue;
                }
            };
            let audit = import_audit(request, live);
            let event = CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: audit.actor.label(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: user.id().as_uuid().to_string(),
                metadata: audit.metadata,
            };
            let rows = RowWrite {
                conditions: &unclaimed,
                puts: &puts,
                deletes: &deletes,
            };
            let merged = self.audit.with_pending_append(&event, rows);
            if let Ok(pending) = merged {
                slots.push(ImportSlot::Pending(user, Box::new(pending)));
            } else {
                slots = self
                    .settle_imports(slots)
                    .into_iter()
                    .map(ImportSlot::Done)
                    .collect();
                slots.push(ImportSlot::Done(
                    self.import_live_user(realm_id, request, live),
                ));
            }
        }
        results.extend(self.settle_imports(slots));
    }

    pub(super) fn settle_imports(
        &self,
        mut slots: Vec<ImportSlot>,
    ) -> Vec<Result<User, IdentityError>> {
        if let Some(i) = slots.iter().position(ImportSlot::leads_commit) {
            let settled = self.settle_import(slots.remove(i));
            slots.insert(i, ImportSlot::Done(settled));
        }
        slots
            .into_iter()
            .map(|slot| self.settle_import(slot))
            .collect()
    }

    pub(super) fn settle_import(&self, slot: ImportSlot) -> Result<User, IdentityError> {
        match slot {
            ImportSlot::Done(result) => result,
            ImportSlot::Pending(user, pending) => {
                let pending = *pending;
                let durable = self.storage.await_batch_durable(pending.handle);
                if durable.is_err() {
                    (pending.on_failure)();
                } else {
                    (pending.on_success)();
                }
                durable.map(|()| user).map_err(Self::storage_err)
            }
        }
    }

    pub(super) fn build_imported_client(
        &self,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        Self::build_client(request, self.clock.now(), || {
            self.imported_client_secret_hash(request)
        })
    }

    pub(crate) fn check_declared_client(
        request: &ImportClientRequest,
        declared: &crate::identity::DeclaredClient,
    ) -> Result<(), IdentityError> {
        super::oauth_clients::check_registration_redirect_uris(
            &request.grant_types,
            &request.redirect_uris,
        )?;
        let mut client = Self::build_client(request, Timestamp::from_micros(0), || {
            Ok(request.client_secret.clone())
        })?;
        client.set_cors_origins(Vec::new());
        Self::check_declared_settings(&mut client, &declared.settings)
    }

    fn build_client(
        request: &ImportClientRequest,
        now: Timestamp,
        secret_hash: impl FnOnce() -> Result<Option<String>, IdentityError>,
    ) -> Result<OAuthClient, IdentityError> {
        let client_name = validation::validate_client_name(&request.client_name)?;

        for uri in &request.redirect_uris {
            validation::validate_redirect_uri(uri)?;
        }

        let client_id = request.id.clone().unwrap_or_else(ClientId::generate);

        let created_at = request.created_at.unwrap_or(now);
        let grant_types = if request.grant_types.is_empty() {
            crate::identity::oidc::default_grant_types()
        } else {
            request.grant_types.clone()
        };

        let secret_hash = secret_hash()?;
        let mut client = if let Some(secret_hash) = secret_hash {
            OAuthClient::new_confidential(
                client_id,
                client_name,
                request.redirect_uris.clone(),
                created_at,
                secret_hash,
                grant_types,
            )
        } else {
            let mut c = OAuthClient::new(
                client_id,
                client_name,
                request.redirect_uris.clone(),
                created_at,
            );
            c.set_grant_types(grant_types);
            c
        };
        Self::apply_imported_client_settings(&mut client, request)?;
        Ok(client)
    }

    fn imported_client_secret_hash(
        &self,
        request: &ImportClientRequest,
    ) -> Result<Option<String>, IdentityError> {
        let secret_hash = match (&request.client_secret, &request.client_secret_hash) {
            (Some(_), Some(_)) => {
                return Err(IdentityError::InvalidInput {
                    reason: "client_secret and client_secret_hash are mutually exclusive"
                        .to_string(),
                });
            }
            (Some(secret), None) => Some(self.hash_client_secret(secret)?),
            (None, Some(hash)) => {
                credentials::validate_stored_client_secret_hash(hash)?;
                Some(hash.clone())
            }
            (None, None) => None,
        };
        Ok(secret_hash)
    }

    fn apply_imported_client_settings(
        client: &mut OAuthClient,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError> {
        client.set_agent(request.agent);
        client.set_slug(
            request
                .slug
                .clone()
                .unwrap_or_else(|| client.client_name().to_lowercase().replace(' ', "-")),
        );
        client.set_trust_level(request.trust_level);
        client.set_require_consent(
            request
                .require_consent
                .unwrap_or(request.trust_level == crate::identity::ClientTrustLevel::ThirdParty),
        );
        client.set_declared_scopes(request.declared_scopes.clone());
        client.set_consent_spans_orgs(request.consent_spans_orgs);
        client.set_client_logo_url(request.client_logo_url.clone());
        client.set_status(request.status);
        if let Some(uri) = &request.backchannel_logout_uri {
            validation::validate_logout_uri("backchannel_logout_uri", uri, false)?;
        }
        client.set_backchannel_logout_uri(request.backchannel_logout_uri.clone());
        if let Some(uri) = &request.frontchannel_logout_uri {
            validation::validate_logout_uri("frontchannel_logout_uri", uri, true)?;
        }
        client.set_frontchannel_logout_uri(request.frontchannel_logout_uri.clone());
        client.set_post_logout_redirect_uris(request.post_logout_redirect_uris.clone());
        client.set_token_exchange_clients(request.token_exchange_clients.clone());
        client.set_cors_origins(request.cors_origins.clone());
        client.set_yaml_managed(request.yaml_managed);
        client.set_access_token_authorization(request.access_token_authorization);
        client.set_mfa_required(request.mfa_required.into());
        if let Some(key) = request.assertion_public_key.as_deref() {
            Self::check_assertion_public_key(key)?;
        }
        client.set_assertion_public_key(request.assertion_public_key.clone());
        if let Some(jwks) = request.jwks.as_deref() {
            Self::check_client_jwks(jwks)?;
        }
        client.set_jwks(request.jwks.clone());
        if request
            .jwks_uri
            .as_deref()
            .is_some_and(|u| u.trim().is_empty())
        {
            return Err(IdentityError::InvalidInput {
                reason: "jwks_uri must not be empty".to_string(),
            });
        }
        client.set_jwks_uri(request.jwks_uri.clone());
        client.set_dpop_bound_access_tokens(request.dpop_bound_access_tokens);
        client.set_id_token_signed_response_alg(Self::parse_client_id_token_alg(
            request.id_token_signed_response_alg.as_deref(),
        )?);
        client.set_require_pkce(request.require_pkce.unwrap_or(true));
        Self::check_require_pkce(client)?;
        Ok(())
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn import_user_into_realm(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_user",
            });
        }
        if let Some(raw) = &request.credential {
            self.check_importable_hash(realm_id, &raw.phc_string)?;
        }
        self.import_user_record(realm_id, request)
    }

    pub(super) fn check_import_client(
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

    pub(super) fn import_client_record(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_client",
            });
        }
        self.require_realm_to_configure(realm_id)?;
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
        let mut client = self.build_imported_client(request)?;
        if client.is_agent() {
            let agent_id = crate::core::AgentId::new(*client.client_id().as_uuid());
            if let Some(agent) = crate::identity::AgentEngine::get_agent(self, realm_id, &agent_id)?
            {
                client.set_status(super::agent_login::login_status(agent.status()));
            }
        }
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
}
