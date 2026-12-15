use crate::core::{RealmId, WebhookId};
use crate::identity::error::IdentityError;
use crate::identity::prelude::*;

use super::EmbeddedIdentityEngine;

impl IdentityEngine for EmbeddedIdentityEngine {
    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &crate::identity::CreateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.create_webhook_inner(realm_id, req)
    }

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<crate::identity::Webhook>, IdentityError> {
        self.get_webhook_inner(realm_id, webhook_id)
    }

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<crate::identity::Webhook>, IdentityError> {
        self.list_webhooks_inner(realm_id, page)
    }

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &crate::identity::UpdateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.update_webhook_inner(realm_id, webhook_id, req)
    }

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError> {
        self.delete_webhook_inner(realm_id, webhook_id)
    }
}
