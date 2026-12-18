use crate::core::{RealmId, WebhookId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;

use super::EmbeddedIdentityEngine;

impl RealmWebhookEngine for EmbeddedIdentityEngine {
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
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all.len());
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
        if self
            .storage
            .get(realm_id, &key)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
            .is_none()
        {
            Err(IdentityError::WebhookNotFound)
        } else {
            self.storage
                .delete(realm_id, &key)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?;
            Ok(())
        }
    }
}
