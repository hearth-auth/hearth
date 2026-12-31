use crate::core::LockUnpoisoned;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::core::{ImportOutcome, OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::totp;
use crate::identity::types::{
    AgentExport, ConsentExport, FederationLinkExport, ImportRecords, MfaFactorExport, Organization,
    OrganizationInvitation, OrganizationMembership, RevocationExport, ScimMappingExport,
    ScimMappingKind,
};
use crate::identity::{CrossRealmTrustPolicy, RecordEngine};
use crate::storage::write_pipeline::WritePipeline;

use super::control::{self, ControlOp};
use super::EmbeddedIdentityEngine;

type ImportPipeline<'s> = WritePipeline<'s, ImportOutcome, IdentityError>;

enum Staged {
    Skipped,
    Rows {
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        outcome: ImportOutcome,
        control: Option<ControlOp>,
    },
    IfAbsent {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Enqueued,
}

impl Staged {
    fn rows(rows: Vec<(Vec<u8>, Vec<u8>)>, exists: bool) -> Self {
        Staged::Rows {
            rows,
            outcome: if exists {
                ImportOutcome::Overwritten
            } else {
                ImportOutcome::Created
            },
            control: None,
        }
    }
}

fn ra_user(user_id: &str) -> Result<UserId, IdentityError> {
    uuid::Uuid::parse_str(user_id)
        .map(UserId::new)
        .map_err(|_| IdentityError::InvalidInput {
            reason: "required-action generation names no user id".to_string(),
        })
}

fn has_ended(revocation: &RevocationExport, now: i64) -> bool {
    match revocation {
        RevocationExport::Jti { exp, .. } => exp.is_some_and(|exp| exp <= now),
        RevocationExport::RaConsumed { expires_at, .. } => *expires_at <= now,
        _ => false,
    }
}

fn serialization(e: &serde_json::Error) -> IdentityError {
    IdentityError::Serialization {
        reason: e.to_string(),
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn import_records_batch(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        match records {
            ImportRecords::Organizations(orgs) => self.import_staged(realm_id, orgs, |_, org| {
                self.stage_organization(realm_id, org, overwrite)
            }),
            ImportRecords::MfaFactors(factors) => {
                self.import_staged(realm_id, factors, |pipeline, factor| {
                    self.stage_mfa_factor(pipeline, realm_id, factor, overwrite)
                })
            }
            ImportRecords::OrganizationMemberships(memberships) => {
                self.import_staged(realm_id, memberships, |_, membership| {
                    self.stage_organization_membership(realm_id, membership, overwrite)
                })
            }
            ImportRecords::Consents(consents) => {
                self.import_staged(realm_id, consents, |_, consent| {
                    self.stage_consent(realm_id, consent, overwrite)
                })
            }
            ImportRecords::Agents(agents) => self.import_staged(realm_id, agents, |_, export| {
                self.stage_agent(realm_id, export, overwrite)
            }),
            ImportRecords::FederationLinks(links) => {
                self.import_staged(realm_id, links, |_, link| {
                    self.stage_federation_link(realm_id, link, overwrite)
                })
            }
            ImportRecords::ScimMappings(mappings) => {
                self.import_staged(realm_id, mappings, |_, mapping| {
                    self.stage_scim_mapping(realm_id, mapping, overwrite)
                })
            }
            ImportRecords::Invitations(invitations) => {
                self.import_staged(realm_id, invitations, |_, invitation| {
                    self.stage_invitation(realm_id, invitation, overwrite)
                })
            }
            ImportRecords::Revocations(revocations) => {
                self.import_staged(realm_id, revocations, |pipeline, revocation| {
                    self.stage_revocation(pipeline, realm_id, revocation, overwrite)
                })
            }
            ImportRecords::IdentityProviders(providers) => providers
                .iter()
                .map(|idp| self.import_identity_provider(realm_id, idp, overwrite))
                .collect(),
            ImportRecords::RetiringSigningKeys(retiring) => retiring
                .iter()
                .map(|key| self.import_retiring_signing_key(realm_id, key, overwrite))
                .collect(),
            ImportRecords::RetiringIdTokenKeys(retiring) => retiring
                .iter()
                .map(|key| self.import_retiring_id_token_rsa_key(realm_id, key, overwrite))
                .collect(),
        }
    }

    pub(super) fn preview_records_batch(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        let system_realm = keys::system_realm_id();
        let now = self.clock.now().as_unix_secs();
        let mut realm = realm_id;
        let mut ended: Vec<bool> = Vec::new();
        let keys: Vec<Vec<u8>> = match records {
            ImportRecords::Organizations(orgs) => {
                orgs.iter().map(|o| keys::encode_org_id(o.id())).collect()
            }
            ImportRecords::MfaFactors(factors) => factors
                .iter()
                .map(|factor| match factor {
                    MfaFactorExport::Totp { user_id, .. } => keys::encode_mfa_totp_key(user_id),
                    MfaFactorExport::Passkey {
                        user_id,
                        credential,
                    } => keys::encode_webauthn_credential(user_id, &credential.credential_id_b64),
                })
                .collect(),
            ImportRecords::OrganizationMemberships(memberships) => memberships
                .iter()
                .map(|m| keys::encode_membership_by_org(m.org_id(), m.user_id()))
                .collect(),
            ImportRecords::Consents(consents) => consents
                .iter()
                .map(|c| c.storage_key.as_bytes().to_vec())
                .collect(),
            ImportRecords::Agents(agents) => agents
                .iter()
                .map(|a| keys::encode_agent_id(a.agent.id()))
                .collect(),
            ImportRecords::FederationLinks(links) => links
                .iter()
                .map(|l| keys::encode_federation_ext_key(&l.idp_id, &l.external_sub))
                .collect(),
            ImportRecords::ScimMappings(mappings) => mappings
                .iter()
                .map(|m| match m.kind {
                    ScimMappingKind::User => keys::encode_scim_ext_user_key(&m.external_id),
                    ScimMappingKind::Group => keys::encode_scim_ext_group_key(&m.external_id),
                })
                .collect(),
            ImportRecords::Invitations(invitations) => invitations
                .iter()
                .map(|i| keys::encode_invitation_id(i.id()))
                .collect(),
            ImportRecords::Revocations(revocations) => {
                return revocations
                    .iter()
                    .map(|revocation| self.preview_revocation(realm_id, revocation, overwrite))
                    .collect()
            }
            ImportRecords::IdentityProviders(providers) => providers
                .iter()
                .map(|idp| keys::encode_idp_key(&idp.id))
                .collect(),
            ImportRecords::RetiringSigningKeys(retiring) => {
                realm = &system_realm;
                ended = retiring.iter().map(|k| k.deadline_secs <= now).collect();
                retiring
                    .iter()
                    .map(|k| keys::encode_realm_retiring_key(realm_id, k.deadline_secs, &k.key_id))
                    .collect()
            }
            ImportRecords::RetiringIdTokenKeys(retiring) => {
                realm = &system_realm;
                ended = retiring.iter().map(|k| k.deadline_secs <= now).collect();
                let key = keys::encode_realm_id_token_rsa_retiring_key;
                retiring
                    .iter()
                    .map(|k| key(realm_id, k.deadline_secs, &k.key_id))
                    .collect()
            }
        };
        let preview = |(i, key): (usize, &Vec<u8>)| {
            let exists = self.row_exists(realm, key)?;
            Ok(match (exists, overwrite) {
                _ if ended.get(i) == Some(&true) => ImportOutcome::Skipped,
                (true, false) => ImportOutcome::Skipped,
                (true, true) => ImportOutcome::Overwritten,
                (false, _) => ImportOutcome::Created,
            })
        };
        keys.iter().enumerate().map(preview).collect()
    }

    fn preview_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let (key, replaces) = match revocation {
            RevocationExport::Jti { jti, .. } => (keys::encode_revoked_jti(jti), overwrite),
            RevocationExport::DpopJkt { jkt } => (keys::encode_blocked_dpop_jkt(jkt), overwrite),
            RevocationExport::AatJti { jti } => (keys::encode_aat_revoked_jti(jti), overwrite),
            RevocationExport::RaGeneration {
                user_id,
                generation,
            } => {
                let user_id = ra_user(user_id)?;
                if self.ra_generation(realm_id, &user_id)? >= *generation {
                    return Ok(ImportOutcome::Skipped);
                }
                (keys::encode_ra_generation(&user_id), true)
            }
            RevocationExport::RaConsumed { marker, hash, .. } => {
                (keys::encode_consumed_ra(marker, hash), false)
            }
            RevocationExport::TrustPolicy { policy } => {
                return self.outcome_of_trust_policy(realm_id, policy, overwrite)
            }
        };
        if has_ended(revocation, self.clock.now().as_micros() / 1_000_000) {
            return Ok(ImportOutcome::Skipped);
        }
        Ok(match (self.row_exists(realm_id, &key)?, replaces) {
            (false, _) => ImportOutcome::Created,
            (true, false) => ImportOutcome::Skipped,
            (true, true) => ImportOutcome::Overwritten,
        })
    }

    pub(super) fn import_one_record(
        &self,
        realm_id: &RealmId,
        record: ImportRecords<'_>,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_records_batch(realm_id, record, overwrite)
            .pop()
            .unwrap_or_else(|| {
                Err(IdentityError::Internal {
                    reason: "a one-record import returned no result".to_string(),
                })
            })
    }

    fn import_staged<T>(
        &self,
        realm_id: &RealmId,
        records: &[T],
        mut stage: impl FnMut(&mut ImportPipeline<'_>, &T) -> Result<Staged, IdentityError>,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        let mut pipeline = WritePipeline::new(&*self.storage, realm_id, Self::storage_err);
        let mut controls = Vec::new();
        for (i, record) in records.iter().enumerate() {
            match stage(&mut pipeline, record) {
                Ok(Staged::Skipped) => pipeline.push_result(Ok(ImportOutcome::Skipped)),
                Ok(Staged::Rows {
                    rows,
                    outcome,
                    control,
                }) => {
                    pipeline.push_rows(&rows, outcome);
                    if let Some(op) = control {
                        controls.push((i, op));
                    }
                }
                Ok(Staged::IfAbsent { key, value }) => pipeline.push_if_absent(
                    &key,
                    &value,
                    ImportOutcome::Created,
                    ImportOutcome::Skipped,
                ),
                Ok(Staged::Enqueued) => {}
                Err(e) => pipeline.push_result(Err(e)),
            }
            if pipeline.is_full() {
                pipeline.settle();
            }
        }
        let results = pipeline.finish();
        let ops: Vec<ControlOp> = controls
            .into_iter()
            .filter(|(i, _)| results.get(*i).is_some_and(Result::is_ok))
            .map(|(_, op)| op)
            .collect();
        self.publish_controls(ops);
        results
    }

    fn publish_controls(&self, ops: Vec<ControlOp>) {
        if ops.is_empty() {
            return;
        }
        let _in_flight = self.control.begin_local_bump();
        let epoch = self.persist_control_epoch_bump();
        for op in ops {
            self.control.apply(Some(op), None);
        }
        self.control.apply(None, epoch);
        if epoch.is_none() {
            self.control.owe_bump();
        }
    }

    fn mfa_dek_is_cached(&self, realm_id: &RealmId) -> bool {
        self.mfa_dek_cache.lock_unpoisoned().contains_key(realm_id)
    }

    fn row_exists(&self, realm_id: &RealmId, key: &[u8]) -> Result<bool, IdentityError> {
        Ok(self
            .storage
            .get(realm_id, key)
            .map_err(Self::storage_err)?
            .is_some())
    }

    fn refuse_system_realm(
        realm_id: &RealmId,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        Ok(())
    }

    fn stage_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_organization")?;
        let id_key = keys::encode_org_id(org.id());
        let exists = self.row_exists(realm_id, &id_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let org_bytes = serde_json::to_vec(org).map_err(|e| serialization(&e))?;
        let slug_key = keys::encode_org_slug(org.slug());
        Ok(Staged::rows(
            vec![
                (id_key, org_bytes),
                (slug_key, org.id().as_uuid().as_bytes().to_vec()),
            ],
            exists,
        ))
    }

    fn stage_mfa_factor(
        &self,
        pipeline: &mut ImportPipeline<'_>,
        realm_id: &RealmId,
        factor: &MfaFactorExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        match factor {
            MfaFactorExport::Totp { user_id, state } => {
                let key = keys::encode_mfa_totp_key(user_id);
                let exists = self.row_exists(realm_id, &key)?;
                if exists && !overwrite {
                    return Ok(Staged::Skipped);
                }
                if !self.mfa_dek_is_cached(realm_id) {
                    pipeline.settle();
                }
                let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
                let bytes = totp::serialize_mfa_state(state, &dek)?;
                Ok(Staged::rows(vec![(key, bytes)], exists))
            }
            MfaFactorExport::Passkey {
                user_id,
                credential,
            } => {
                let stored = credential;
                if URL_SAFE_NO_PAD
                    .decode(stored.credential_id_b64.as_bytes())
                    .is_err()
                {
                    return Err(IdentityError::InvalidInput {
                        reason: "passkey credential_id_b64 is not valid base64url".into(),
                    });
                }
                let owner = user_id.as_uuid().to_string().into_bytes();
                let owner_key = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
                let current = self
                    .storage
                    .get(realm_id, &owner_key)
                    .map_err(Self::storage_err)?;
                if current.is_some_and(|current| current != owner) {
                    return Err(IdentityError::InvalidInput {
                        reason: "the passkey id belongs to another user of this realm".into(),
                    });
                }
                let key = keys::encode_webauthn_credential(user_id, &stored.credential_id_b64);
                let exists = self.row_exists(realm_id, &key)?;
                if exists && !overwrite {
                    return Ok(Staged::Skipped);
                }
                let bytes = serde_json::to_vec(&stored).map_err(|e| serialization(&e))?;
                let mut rows = vec![(key, bytes)];
                if stored.discoverable {
                    rows.push((owner_key, owner));
                }
                Ok(Staged::rows(rows, exists))
            }
        }
    }

    fn stage_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_organization_membership")?;
        let fwd_key = keys::encode_membership_by_org(membership.org_id(), membership.user_id());
        let exists = self.row_exists(realm_id, &fwd_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let bytes = serde_json::to_vec(membership).map_err(|e| serialization(&e))?;
        let rev_key = keys::encode_membership_by_user(membership.user_id(), membership.org_id());
        Ok(Staged::rows(
            vec![(fwd_key, bytes.clone()), (rev_key, bytes)],
            exists,
        ))
    }

    fn stage_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_consent")?;
        if !keys::is_oauth_consent_key(&consent.storage_key) {
            return Err(IdentityError::Serialization {
                reason: "consent record carries a storage key outside the consent key space"
                    .to_string(),
            });
        }
        let key = consent.storage_key.as_bytes().to_vec();
        let exists = self.row_exists(realm_id, &key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let bytes = serde_json::to_vec(&consent.record).map_err(|e| serialization(&e))?;
        Ok(Staged::rows(vec![(key, bytes)], exists))
    }

    fn stage_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_agent")?;
        let agent = &export.agent;
        let id_key = keys::encode_agent_id(agent.id());
        let exists = self.row_exists(realm_id, &id_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let agent_bytes = serde_json::to_vec(agent).map_err(|e| serialization(&e))?;
        let owner_index_key = keys::encode_agent_owner_index(
            agent.owner().storage_tag(),
            &agent.owner().uuid_str(),
            agent.id(),
        );
        let rows = vec![(id_key, agent_bytes), (owner_index_key, Vec::new())];
        Ok(Staged::rows(rows, exists))
    }

    fn stage_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_federation_link")?;
        let reverse_key = keys::encode_federation_ext_key(&link.idp_id, &link.external_sub);
        let forward_key = keys::encode_federation_ext_fwd_key(&link.user_id, &link.idp_id);
        let exists = self.row_exists(realm_id, &reverse_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        Ok(Staged::rows(
            vec![
                (reverse_key, link.user_id.as_uuid().as_bytes().to_vec()),
                (forward_key, link.external_sub.as_bytes().to_vec()),
            ],
            exists,
        ))
    }

    fn stage_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_scim_mapping")?;
        let (reverse_key, forward_key) = match mapping.kind {
            ScimMappingKind::User => (
                keys::encode_scim_ext_user_key(&mapping.external_id),
                keys::encode_scim_ext_user_fwd_key(&UserId::new(mapping.subject_id)),
            ),
            ScimMappingKind::Group => (
                keys::encode_scim_ext_group_key(&mapping.external_id),
                keys::encode_scim_ext_group_fwd_key(&OrganizationId::new(mapping.subject_id)),
            ),
        };
        let exists = self.row_exists(realm_id, &reverse_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        Ok(Staged::rows(
            vec![
                (reverse_key, mapping.subject_id.as_bytes().to_vec()),
                (forward_key, mapping.external_id.as_bytes().to_vec()),
            ],
            exists,
        ))
    }

    fn stage_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        Self::refuse_system_realm(realm_id, "import_invitation")?;
        let id_key = keys::encode_invitation_id(invitation.id());
        let exists = self.row_exists(realm_id, &id_key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let bytes = serde_json::to_vec(invitation).map_err(|e| serialization(&e))?;
        let id_bytes = invitation.id().as_uuid().as_bytes().to_vec();
        let token_key = keys::encode_invitation_token(invitation.token_hash());
        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        let list_key = keys::encode_invitation_list(invitation.org_id(), invitation.id());
        Ok(Staged::rows(
            vec![
                (id_key, bytes),
                (token_key, id_bytes.clone()),
                (dedup_key, id_bytes),
                (list_key, Vec::new()),
            ],
            exists,
        ))
    }

    fn outcome_of_trust_policy(
        &self,
        realm_id: &RealmId,
        policy: &CrossRealmTrustPolicy,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let present = self.load_cross_realm_policies(realm_id)?;
        let exists = present.iter().any(|p| p.policy_id == policy.policy_id);
        let has_a_policy = present.iter().any(CrossRealmTrustPolicy::is_of_operators);
        let widens = has_a_policy && policy.permits_operators(self.clock.now());
        Ok(match exists {
            _ if widens => ImportOutcome::Skipped,
            true if overwrite => ImportOutcome::Overwritten,
            true => ImportOutcome::Skipped,
            false => ImportOutcome::Created,
        })
    }

    fn stage_trust_policy(
        &self,
        realm_id: &RealmId,
        policy: &CrossRealmTrustPolicy,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        let outcome = self.outcome_of_trust_policy(realm_id, policy, overwrite)?;
        if outcome == ImportOutcome::Skipped {
            return Ok(Staged::Skipped);
        }
        let policy = CrossRealmTrustPolicy {
            target_realm_id: realm_id.clone(),
            ..policy.clone()
        };
        let replaces = outcome == ImportOutcome::Overwritten;
        Ok(Staged::rows(Self::trust_policy_rows(&policy)?, replaces))
    }

    fn stage_revocation(
        &self,
        pipeline: &mut ImportPipeline<'_>,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<Staged, IdentityError> {
        const MAX_ID_LEN: usize = 512;
        let (key, id) = match revocation {
            RevocationExport::Jti { jti, .. } => (keys::encode_revoked_jti(jti), jti),
            RevocationExport::DpopJkt { jkt } => (keys::encode_blocked_dpop_jkt(jkt), jkt),
            RevocationExport::AatJti { jti } => (keys::encode_aat_revoked_jti(jti), jti),
            RevocationExport::RaGeneration {
                user_id,
                generation,
            } => return self.stage_ra_generation(pipeline, realm_id, user_id, *generation),
            RevocationExport::RaConsumed {
                marker,
                hash,
                expires_at,
            } => return self.stage_ra_consumed(marker, hash, *expires_at),
            RevocationExport::TrustPolicy { policy } => {
                return self.stage_trust_policy(realm_id, policy, overwrite)
            }
        };
        if id.is_empty() || id.len() > MAX_ID_LEN {
            return Err(IdentityError::InvalidInput {
                reason: "revocation identifier is empty or too long".to_string(),
            });
        }
        if has_ended(revocation, self.clock.now().as_micros() / 1_000_000) {
            return Ok(Staged::Skipped);
        }
        let exists = self.row_exists(realm_id, &key)?;
        if exists && !overwrite {
            return Ok(Staged::Skipped);
        }
        let (value, control) = match revocation {
            RevocationExport::Jti { jti, exp } => (
                exp.map_or_else(|| b"1".to_vec(), |e| e.to_le_bytes().to_vec()),
                Some(ControlOp::RevokeJti {
                    key: control::revoked_jti_cache_key(realm_id, jti),
                    exp: exp.unwrap_or(i64::MAX),
                }),
            ),
            RevocationExport::DpopJkt { jkt } => {
                (Vec::new(), Some(ControlOp::BlockJkt(jkt.clone())))
            }
            RevocationExport::AatJti { .. } => (b"1".to_vec(), None),
            RevocationExport::RaGeneration { .. }
            | RevocationExport::RaConsumed { .. }
            | RevocationExport::TrustPolicy { .. } => {
                return Err(IdentityError::Internal {
                    reason: "required-action revocation staged twice".to_string(),
                })
            }
        };
        Ok(Staged::Rows {
            rows: vec![(key, value)],
            outcome: if exists {
                ImportOutcome::Overwritten
            } else {
                ImportOutcome::Created
            },
            control,
        })
    }

    fn stage_ra_consumed(
        &self,
        kind: &str,
        hash: &str,
        expires_at: i64,
    ) -> Result<Staged, IdentityError> {
        let hex_digest = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !keys::RA_CONSUMED_KINDS.contains(&kind) || !hex_digest {
            return Err(IdentityError::InvalidInput {
                reason: "required-action marker is not one Hearth wrote".to_string(),
            });
        }
        if self.clock.now().as_micros() / 1_000_000 >= expires_at {
            return Ok(Staged::Skipped);
        }
        Ok(Staged::IfAbsent {
            key: keys::encode_consumed_ra(kind, hash),
            value: expires_at.to_le_bytes().to_vec(),
        })
    }

    fn stage_ra_generation(
        &self,
        pipeline: &mut ImportPipeline<'_>,
        realm_id: &RealmId,
        user_id: &str,
        generation: u64,
    ) -> Result<Staged, IdentityError> {
        let user_id = ra_user(user_id)?;
        let lock = self.token_redemption_lock(&format!(
            "ra-gen:{}:{}",
            realm_id.as_uuid(),
            user_id.as_uuid()
        ));
        let _guard = lock.try_hold().unwrap_or_else(|| {
            pipeline.settle();
            lock.hold()
        });
        let key = keys::encode_ra_generation(&user_id);
        let exists = self.row_exists(realm_id, &key)?;
        if self.ra_generation(realm_id, &user_id)? >= generation {
            return Ok(Staged::Skipped);
        }
        pipeline.push_rows(
            &[(key, generation.to_le_bytes().to_vec())],
            if exists {
                ImportOutcome::Overwritten
            } else {
                ImportOutcome::Created
            },
        );
        Ok(Staged::Enqueued)
    }
}
