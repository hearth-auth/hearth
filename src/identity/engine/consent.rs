use std::collections::{BTreeMap, BTreeSet};

use super::access_cut::Made;
use super::audit_metadata;
use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, RealmId, UserId};
use crate::identity::claims_config::released_claim_targets;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::OAuthClient;
use crate::identity::prelude::*;
use crate::identity::types::{
    canonicalize_scopes, ConsentDisclosure, ConsentGrant, ConsentKey, ConsentListEntry,
    ConsentPreview, ConsentRecord, ConsentState, ScopesByResource,
};

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn find_consent(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError> {
        if let Some(row) = self.get_consent(realm_id, key)? {
            return Ok(Some(row));
        }
        if key.org_id.is_some() && client.consent_spans_orgs() {
            let realm_row = ConsentKey {
                org_id: None,
                ..key.clone()
            };
            return self.get_consent(realm_id, &realm_row);
        }
        Ok(None)
    }

    pub(super) fn consent_disclosure(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        scopes: &[String],
        resource: Option<&crate::core::Uri>,
    ) -> Result<ConsentDisclosure, IdentityError> {
        let permissions = self
            .rbac
            .scope_definitions(realm_id, scopes, resource)
            .map_err(|e| IdentityError::Internal {
                reason: format!("scope definitions: {e}"),
            })?;
        let oidc_scopes: BTreeSet<String> = scopes
            .iter()
            .filter(|s| crate::rbac::registry::is_oidc_standard_scope(s))
            .cloned()
            .collect();
        let granted: BTreeSet<String> = scopes.iter().cloned().collect();
        let overrides = self.claim_profile_overrides(realm_id)?;
        let claims: BTreeSet<String> = released_claim_targets(&overrides, client, &granted)
            .into_iter()
            .map(|(claim, target)| format!("{claim}@{}", target.as_str()))
            .collect();
        Ok(ConsentDisclosure {
            permissions,
            oidc_scopes: oidc_scopes.into_iter().collect(),
            claims: claims.into_iter().collect(),
        })
    }

    pub(super) fn consent_to_ask(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<ConsentState, IdentityError> {
        let state = self.consent_state(realm_id, client, key, scopes)?;
        Ok(match state {
            ConsentState::Held if client.metadata_document().is_some() => ConsentState::Missing,
            state => state,
        })
    }

    pub(super) fn consent_state(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<ConsentState, IdentityError> {
        if !client.has_consent_step() {
            return Ok(ConsentState::NotRequired);
        }
        let Some(row) = self.find_consent(realm_id, client, key)? else {
            return Ok(ConsentState::Missing);
        };
        let current = self.consent_disclosure(realm_id, client, scopes, key.resource.as_ref())?;
        Ok(if current.is_subset_of(&row.disclosure) {
            ConsentState::Held
        } else {
            ConsentState::Missing
        })
    }

    pub(super) fn require_refresh_scopes_defined(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<(), IdentityError> {
        if !client.has_consent_step() {
            return Ok(());
        }
        let mut undefined = false;
        for scope in scopes {
            if crate::rbac::registry::is_oidc_standard_scope(scope) {
                continue;
            }
            let defined = self
                .rbac
                .scope_definitions(realm_id, std::slice::from_ref(scope), key.resource.as_ref())
                .map_err(|e| IdentityError::Internal {
                    reason: format!("scope definitions: {e}"),
                })?;
            if defined.is_empty() {
                undefined = true;
                break;
            }
        }
        if !undefined {
            return Ok(());
        }
        let row_key = if self.get_consent(realm_id, key)?.is_some() {
            Some(key.clone())
        } else if key.org_id.is_some() && client.consent_spans_orgs() {
            Some(ConsentKey {
                org_id: None,
                ..key.clone()
            })
        } else {
            None
        };
        if let Some(row_key) = row_key {
            self.storage
                .delete(realm_id, &keys::encode_consent_key(&row_key))
                .map_err(Self::storage_err)?;
        }
        self.refuse_refresh_for_consent(realm_id, key)
    }

    pub(super) fn require_refresh_disclosure(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<(), IdentityError> {
        match self.consent_state(realm_id, client, key, scopes)? {
            ConsentState::NotRequired | ConsentState::Held => Ok(()),
            ConsentState::Missing => self.refuse_refresh_for_consent(realm_id, key),
        }
    }

    fn refuse_refresh_for_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<(), IdentityError> {
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::Client(key.client_id.clone()),
                metadata: Some(consent_row_metadata(key)),
            }),
            AuditAction::ConsentRequiredOnRefresh,
            "consent",
            &key.client_id.as_uuid().to_string(),
        )?;
        Err(IdentityError::RefreshConsentRequired)
    }

    fn parse_consent(bytes: &[u8]) -> Result<ConsentRecord, IdentityError> {
        serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    fn delete_consent_rows(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        actor: &Actor,
    ) -> Result<Made<usize>, IdentityError> {
        let end = keys::prefix_end(prefix);
        let entries = self
            .storage
            .scan(realm_id, prefix, &end)
            .map_err(Self::storage_err)?;
        if entries.is_empty() {
            self.storage
                .await_writes_so_far()
                .map_err(Self::storage_err)?;
        }
        let mut deleted = Made::new(entries.len());
        for entry in &entries {
            let rec: ConsentRecord =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
            deleted = deleted.and(self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: actor.clone(),
                    metadata: Some(AuditMetadata::of(&audit_metadata::ConsentRevoked {
                        client_id: rec.client_id.as_uuid().to_string(),
                        target_user: rec.user_id.as_uuid().to_string(),
                        context_oid: rec.context_oid.as_ref().map(|o| o.as_uuid().to_string()),
                        resource_uri: rec.resource.as_deref(),
                    })),
                }),
                AuditAction::ClientConsentRevoked,
                "consent",
                &rec.client_id.as_uuid().to_string(),
            ));
        }
        Ok(deleted)
    }

    pub(super) fn delete_user_consents(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError> {
        let prefix = keys::encode_consent_prefix_for_user(user_id);
        self.delete_consent_rows(realm_id, &prefix, &Actor::User(user_id.clone()))?
            .and(
                self.end_client_grants(realm_id, Some(user_id), None)
                    .map(drop),
            )
            .finish()
    }
}

fn consent_row_metadata(key: &ConsentKey) -> AuditMetadata {
    AuditMetadata::of(&audit_metadata::ConsentRow {
        client_id: key.client_id.as_uuid().to_string(),
        context_oid: key.org_id.as_ref().map(|o| o.as_uuid().to_string()),
        resource_uri: key.resource.as_ref().map(crate::core::Uri::as_str),
    })
}

impl ConsentEngine for EmbeddedIdentityEngine {
    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError> {
        self.storage
            .get(realm_id, &keys::encode_consent_key(key))
            .map_err(Self::storage_err)?
            .map(|bytes| Self::parse_consent(&bytes))
            .transpose()
    }

    fn consent_preview(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<ConsentPreview, IdentityError> {
        let client = self
            .get_client(realm_id, &key.client_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        let resource = key.resource.as_ref();
        let of = |scopes: &[String]| self.consent_disclosure(realm_id, &client, scopes, resource);
        Ok(ConsentPreview {
            scopes: scopes
                .iter()
                .map(|scope| {
                    let alone = of(std::slice::from_ref(scope))?;
                    Ok((scope.clone(), alone.permissions))
                })
                .collect::<Result<_, IdentityError>>()?,
            claims: of(scopes)?.claims,
            held: self.find_consent(realm_id, &client, key)?,
        })
    }

    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError> {
        let key = &grant.key;
        let client = self
            .get_client(realm_id, &key.client_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        let disclosure =
            self.consent_disclosure(realm_id, &client, &grant.scopes, key.resource.as_ref())?;
        let now = self.clock.now();
        let row_key = keys::encode_consent_key(key);
        let record = loop {
            let unchanged = self.row_as_seen(realm_id, row_key.clone())?;
            let mut record = match unchanged.expected.as_deref() {
                Some(bytes) => Self::parse_consent(bytes)?,
                None => ConsentRecord {
                    user_id: key.user_id.clone(),
                    client_id: key.client_id.clone(),
                    context_oid: key.org_id.clone(),
                    resource: key.resource.as_ref().map(|r| r.as_str().to_string()),
                    granted_scopes: Vec::new(),
                    disclosure: disclosure.clone(),
                    granted_at: now,
                    updated_at: now,
                    granted_by: key.user_id.clone(),
                    granted_via: grant.via,
                },
            };
            record.granted_scopes.extend(grant.scopes.iter().cloned());
            record.granted_scopes = canonicalize_scopes(record.granted_scopes);
            record.disclosure.merge(&disclosure);
            record.updated_at = now;
            record.granted_by = key.user_id.clone();
            record.granted_via = grant.via;
            let bytes = serde_json::to_vec(&record).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            if self.write_if(realm_id, &[unchanged], &[(row_key.clone(), bytes)], &[])? {
                break record;
            }
        };
        let metadata = consent_row_metadata(key).with(&audit_metadata::GrantedVia {
            granted_via: grant.via,
        });
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(key.user_id.clone()),
                metadata: Some(metadata),
            }),
            AuditAction::ConsentGranted,
            "consent",
            &key.client_id.as_uuid().to_string(),
        )?;
        Ok(record)
    }

    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError> {
        let prefix = keys::encode_consent_prefix_for_user(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut by_client: BTreeMap<ClientId, ConsentRecord> = BTreeMap::new();
        let mut scopes: BTreeMap<ClientId, ScopesByResource> = BTreeMap::new();
        for entry in &entries {
            let rec: ConsentRecord =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            scopes
                .entry(rec.client_id.clone())
                .or_default()
                .push((rec.resource.clone(), rec.granted_scopes.clone()));
            match by_client.remove(&rec.client_id) {
                None => {
                    by_client.insert(rec.client_id.clone(), rec);
                }
                Some(seen) => {
                    let (mut newer, older) = if rec.updated_at >= seen.updated_at {
                        (rec, seen)
                    } else {
                        (seen, rec)
                    };
                    let mut all = newer.granted_scopes.clone();
                    all.extend(older.granted_scopes);
                    newer.granted_scopes = canonicalize_scopes(all);
                    newer.granted_at = newer.granted_at.min(older.granted_at);
                    by_client.insert(newer.client_id.clone(), newer);
                }
            }
        }
        let mut out = Vec::with_capacity(by_client.len());
        for rec in by_client.into_values() {
            let Some(client) = self.get_client(realm_id, &rec.client_id)? else {
                continue;
            };
            out.push(ConsentListEntry {
                client_name: client.client_name().to_string(),
                client_logo_url: client.client_logo_url().map(str::to_string),
                scopes_by_resource: scopes.remove(&rec.client_id).unwrap_or_default(),
                record: rec,
            });
        }
        Ok(out)
    }

    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &ClientId,
        actor: &Actor,
    ) -> Result<usize, IdentityError> {
        let _ending = crate::storage::ending_access();
        let prefix = keys::encode_consent_prefix_for_client(user_id, client_id);
        let deleted = self.delete_consent_rows(realm_id, &prefix, actor)?;
        if deleted.change == 0 {
            return Err(IdentityError::ConsentNotFound);
        }
        let ended = self.end_client_grants(realm_id, Some(user_id), Some(client_id));
        deleted.and(ended.map(drop)).finish()
    }

    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        self.delete_user_consents(realm_id, user_id)
    }
}
