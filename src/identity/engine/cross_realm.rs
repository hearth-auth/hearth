use crate::audit::AuditAction;
use crate::core::RealmId;
use crate::identity::types::{CreateCrossRealmPolicyRequest, CrossRealmTrustPolicy};
use crate::identity::{keys, IdentityError};

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn store_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &CreateCrossRealmPolicyRequest,
    ) -> Result<CrossRealmTrustPolicy, IdentityError> {
        if !keys::is_system_realm(&request.source_realm_id) {
            return Err(IdentityError::InvalidInput {
                reason: "source_realm_id must be the system realm: a trust policy between two \
                         tenant realms has no effect"
                    .to_string(),
            });
        }
        let now = self.clock.now();
        let expires_at = request
            .expires_in_secs
            .map(|secs| {
                secs.checked_mul(1_000_000)
                    .and_then(|micros| now.as_micros().checked_add(micros))
                    .map(crate::core::Timestamp::from_micros)
                    .ok_or_else(|| IdentityError::InvalidInput {
                        reason: "expires_in_secs is out of range".to_string(),
                    })
            })
            .transpose()?;

        let policy_id = uuid::Uuid::new_v4().to_string();

        let policy = CrossRealmTrustPolicy {
            policy_id: policy_id.clone(),
            target_realm_id: realm_id.clone(),
            source_realm_id: request.source_realm_id.clone(),
            allowed_capabilities: request.allowed_capabilities.clone(),
            expires_at,
            created_at: now,
        };

        let primary_key = keys::encode_cross_realm_policy(&policy_id);
        let from_index_key =
            keys::encode_cross_realm_from_index(&request.source_realm_id, &policy_id);
        let bytes = serde_json::to_vec(&policy).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        self.storage
            .put_batch(
                realm_id,
                &[(primary_key, bytes), (from_index_key, b"1".to_vec())],
            )
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::CrossRealmTrustCreated,
            "cross_realm_policy",
            &policy_id,
        )?;

        Ok(policy)
    }

    pub(super) fn load_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<CrossRealmTrustPolicy>, IdentityError> {
        let key = keys::encode_cross_realm_policy(policy_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            None => Ok(None),
            Some(bytes) => {
                let policy: CrossRealmTrustPolicy =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(policy))
            }
        }
    }

    pub(super) fn load_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<CrossRealmTrustPolicy>, IdentityError> {
        let prefix = keys::cross_realm_policy_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        entries
            .into_iter()
            .map(|entry| {
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })
            })
            .collect()
    }

    pub(super) fn remove_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let policy = self
            .load_cross_realm_policy(realm_id, policy_id)?
            .ok_or(IdentityError::CrossRealmPolicyNotFound)?;

        let primary_key = keys::encode_cross_realm_policy(policy_id);
        let from_index_key =
            keys::encode_cross_realm_from_index(&policy.source_realm_id, policy_id);

        self.storage
            .delete(realm_id, &primary_key)
            .map_err(Self::storage_err)?;
        let _ = self.storage.delete(realm_id, &from_index_key);

        self.record_audit(
            realm_id,
            None,
            AuditAction::CrossRealmTrustRevoked,
            "cross_realm_policy",
            policy_id,
        )?;

        Ok(())
    }

    pub(super) fn cross_realm_policy_allows(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError> {
        let prefix = keys::cross_realm_from_scan_prefix(source_realm);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(target_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let now = self.clock.now();

        for entry in entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            let policy_id = key_str.rsplit(':').next().unwrap_or(key_str);

            if let Ok(Some(policy)) = self.load_cross_realm_policy(target_realm, policy_id) {
                if let Some(exp) = policy.expires_at {
                    if now >= exp {
                        continue;
                    }
                }
                if policy
                    .allowed_capabilities
                    .iter()
                    .any(|c| c == capability || c == "*")
                {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemSourcedPolicy {
    pub target_realm_id: RealmId,
    pub target_realm_name: String,
    pub policy_id: String,
    pub allowed_capabilities: Vec<String>,
}

pub fn find_system_sourced_cross_realm_policies(
    identity: &dyn crate::identity::IdentityEngine,
) -> Vec<SystemSourcedPolicy> {
    const PAGE: u32 = 200;

    let mut found = Vec::new();
    let mut offset = 0u64;
    loop {
        let Ok(page) = identity.list_realms(&crate::core::PageRequest::new(offset, PAGE)) else {
            break;
        };
        let batch = u32::try_from(page.items.len()).unwrap_or(0);
        for realm in &page.items {
            if realm.id().as_uuid().is_nil() {
                continue;
            }
            let Ok(policies) = identity.list_cross_realm_policies(realm.id()) else {
                continue;
            };
            for policy in policies {
                if policy.source_realm_id.as_uuid().is_nil() {
                    found.push(SystemSourcedPolicy {
                        target_realm_id: realm.id().clone(),
                        target_realm_name: realm.name().to_string(),
                        policy_id: policy.policy_id.clone(),
                        allowed_capabilities: policy.allowed_capabilities.clone(),
                    });
                }
            }
        }
        if batch < PAGE {
            break;
        }
        offset = offset.saturating_add(u64::from(batch));
    }
    found
}
