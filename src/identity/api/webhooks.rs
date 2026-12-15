use crate::core::{PageRequest, PagedResult, RealmId, WebhookId};
use crate::identity::{CreateWebhookRequest, IdentityError, UpdateWebhookRequest, Webhook};

pub trait RealmWebhookEngine: Send + Sync {
    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &CreateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<Webhook>, IdentityError>;

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Webhook>, IdentityError>;

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &UpdateWebhookRequest,
    ) -> Result<Webhook, IdentityError>;

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError>;
}
