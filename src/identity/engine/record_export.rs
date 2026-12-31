use zeroize::Zeroizing;

use crate::core::{ImportOutcome, LockUnpoisoned, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions, CrossRealmMigrationReport,
};
use crate::identity::migration::{history, MigrationHistoryRecord};
use crate::identity::oidc::OAuthClient;
use crate::identity::prelude::*;
use crate::identity::tokens::SigningKey;
use crate::identity::types::{
    Agent, AgentExport, ConsentExport, ConsentRecord, FederationLinkExport, ImportClientRequest,
    ImportUserRequest, Organization, OrganizationInvitation, OrganizationMembership,
    RetiringSigningKeyExport, RevocationExport, ScimMappingExport, ScimMappingKind, User, Webhook,
};

use super::bulk_import::LiveImport;
use super::retired_keys::KeyFamily;
use super::user_write::AddressOfRemoved;
use super::{control, EmbeddedIdentityEngine, RESTORE_PIPELINE_DEPTH};
use crate::audit::AuditContext;

impl RecordEngine for EmbeddedIdentityEngine {
    fn password_pepper_versions(&self) -> Vec<u32> {
        self.config
            .credential
            .pepper
            .iter()
            .flat_map(|p| [Some(p.active_version), p.previous_version])
            .flatten()
            .collect()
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
            out.push(AgentExport { agent });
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
        self.stored_idps(realm_id)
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
        let bytes = self.sealed_idp(realm_id, &key, idp)?;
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
        let mut policies = self.load_cross_realm_policies(realm_id)?;
        let now = self.clock.now();
        policies.sort_by_key(|policy| {
            let ends = policy.expires_at.map_or(i64::MAX, |end| end.as_micros());
            (!policy.permits_operators(now), std::cmp::Reverse(ends))
        });
        for policy in policies {
            if visit(RevocationExport::TrustPolicy { policy }).is_break() {
                break;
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
            .map(crate::storage::kek::StorageKek::as_bytes);
        let now_secs = self.clock.now().as_unix_secs();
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
        let now_secs = self.clock.now().as_unix_secs();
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
            .map(crate::storage::kek::StorageKek::as_bytes);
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
                pepper_version: stored.pepper_version,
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
            let factor = self.export_totp_factor(realm_id, &user_id);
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

    fn export_totp_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<crate::identity::MfaFactorExport>, IdentityError> {
        let Some(mut state) = self.load_mfa_state(realm_id, user_id)? else {
            return Ok(None);
        };
        for slot in &mut state.recovery_code_hashes {
            if let Some(hash) = slot {
                if self.recovery_code_is_claimed(realm_id, user_id, hash)? {
                    *slot = None;
                }
            }
        }
        Ok(Some(crate::identity::MfaFactorExport::Totp {
            user_id: user_id.clone(),
            state,
        }))
    }

    fn move_realm_users(
        &self,
        source: &RealmId,
        destination: &RealmId,
        opts: &CrossRealmMigrateOptions,
    ) -> Result<CrossRealmMigrationReport, IdentityError> {
        let _one_at_a_time = self.realm_move_lock.lock_unpoisoned();
        let name = |id: &RealmId| {
            let realm = self.get_realm(id)?.ok_or(IdentityError::RealmNotFound)?;
            Ok::<_, IdentityError>(realm.name().to_string())
        };
        let names = (name(source)?, name(destination)?);
        let storage = self.storage.as_ref();
        let round = execute_cross_realm_migration(
            self,
            self.rbac.as_ref(),
            storage,
            source,
            destination,
            &names.0,
            opts,
        );
        if let Err(e) = history::record_round(
            storage,
            (&names.0, &names.1),
            opts,
            &round,
            self.clock.now(),
        ) {
            tracing::warn!(error = %e, "the history of the realm move was not stored");
        }
        round.map_err(|e| IdentityError::RealmMoveRefused {
            reason: e.to_string(),
        })
    }

    fn realm_move_history(&self) -> Result<Vec<MigrationHistoryRecord>, IdentityError> {
        history::load(self.storage.as_ref()).map_err(Self::storage_err)
    }

    fn check_room_for_user(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        self.check_user_quota(realm_id)
    }

    fn remove_moved_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        self.delete_user_impl(realm_id, user_id, AddressOfRemoved::Reserved, None)?
            .finish()
    }

    fn remove_unfinished_copy(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        match self.delete_user_impl(realm_id, user_id, AddressOfRemoved::AsBefore, None) {
            Ok(removed) => removed.finish(),
            Err(IdentityError::UserNotFound) => Ok(()),
            Err(e) => Err(e),
        }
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

    fn check_importable_hash(
        &self,
        realm_id: &RealmId,
        phc_string: &str,
    ) -> Result<(), IdentityError> {
        let config = self.credential_config_for_realm(realm_id)?;
        crate::identity::credentials::check_importable_hash(phc_string, &config)
    }

    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        self.import_user_into_realm(realm_id, request)
    }

    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
        audit_ctx: &AuditContext,
    ) -> Vec<Result<User, IdentityError>> {
        self.import_live_users(realm_id, requests, audit_ctx)
    }

    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>> {
        self.import_users_in_chunks(
            realm_id,
            requests,
            RESTORE_PIPELINE_DEPTH,
            &LiveImport::default(),
        )
    }

    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError> {
        self.import_user_record(&keys::system_realm_id(), request)
    }

    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.import_client_record(realm_id, request)
    }

    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError> {
        self.check_import_client(realm_id, request)
    }

    fn preview_records(
        &self,
        realm_id: &RealmId,
        records: crate::identity::ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        self.preview_records_batch(realm_id, records, overwrite)
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: crate::identity::ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        self.import_records_batch(realm_id, records, overwrite)
    }

    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.load_realm_saml_key_plaintext(realm_id)
    }

    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.store_realm_saml_key_plaintext(realm_id, plaintext_json, overwrite)
    }

    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        Ok(key.pkcs8_bytes().to_vec())
    }

    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.load_realm_id_token_rsa_key_plaintext(realm_id)
    }

    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.store_realm_id_token_rsa_key_pkcs8(realm_id, pkcs8, overwrite)
    }

    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        self.load_retiring_id_token_rsa_key_exports(realm_id)
    }

    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.store_retiring_id_token_rsa_key(realm_id, key, overwrite)
    }
}
