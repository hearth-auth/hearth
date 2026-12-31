use std::ops::ControlFlow;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::{Clock, ImportOutcome, RealmId, WebhookDeliveryId, WebhookId};
use crate::storage::kek::{unwrap, wrap, RowName};
use crate::storage::{Precondition, StorageEngine};

use super::error::WebhookError;
use super::keys;
use super::types::{
    CreateWebhookRequest, DeliveryQuery, DeliveryStatus, PendingDeliveries, PendingDelivery,
    UpdateWebhookRequest, WebhookDelivery, WebhookQuery, WebhookSubscription,
    MAX_DELIVERY_ATTEMPTS, MIN_SECRET_LEN,
};
use super::WebhookEngine;

const ROWS_PER_DELETE: usize = 512;

pub struct EmbeddedWebhookEngine {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    known_realms_only: bool,
    kek: Option<[u8; 32]>,
}

impl EmbeddedWebhookEngine {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            storage,
            clock,
            known_realms_only: false,
            kek: None,
        }
    }

    #[must_use]
    pub fn with_known_realms_only(mut self) -> Self {
        self.known_realms_only = true;
        self
    }

    #[must_use]
    pub fn with_kek(mut self, kek: Option<[u8; 32]>) -> Self {
        self.kek = kek;
        self
    }

    fn sealed(
        &self,
        realm: &RealmId,
        key: &[u8],
        sub: &WebhookSubscription,
    ) -> Result<Vec<u8>, WebhookError> {
        let json = Zeroizing::new(encode(sub)?);
        Ok(wrap(
            &json,
            self.kek.as_ref(),
            Some(RowName { realm, key }),
        )?)
    }

    fn opened(
        &self,
        realm: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<WebhookSubscription, WebhookError> {
        let json = unwrap(value, self.kek.as_ref(), Some(RowName { realm, key }))?;
        serde_json::from_slice(&json).map_err(|e| WebhookError::Serialization {
            reason: e.to_string(),
        })
    }

    fn webhook_exists(&self, realm_id: &RealmId, id: &WebhookId) -> Result<bool, WebhookError> {
        let system = RealmId::system();
        if self.known_realms_only
            && *realm_id != system
            && self
                .storage
                .get(&system, &crate::core::encode_realm_id(realm_id))?
                .is_none()
        {
            return Ok(false);
        }
        Ok(self.storage.get(realm_id, &keys::sub_key(id))?.is_some())
    }

    fn delete_rows(&self, realm_id: &RealmId, prefix: &[u8]) -> Result<(), WebhookError> {
        loop {
            let mut rows: Vec<Vec<u8>> = Vec::new();
            self.storage.visit_entries(
                realm_id,
                prefix,
                &keys::prefix_end(prefix),
                &mut |key, _| {
                    rows.push(key.to_vec());
                    if rows.len() < ROWS_PER_DELETE {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                },
            )?;
            if rows.is_empty() {
                return Ok(());
            }
            self.storage.write_batch(realm_id, &[], &rows)?;
        }
    }

    fn write_while_webhook_exists(
        &self,
        realm_id: &RealmId,
        id: &WebhookId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, WebhookError> {
        let mut written = false;
        if self.webhook_exists(realm_id, id)? {
            written = self
                .storage
                .write_batch_if(realm_id, conditions, puts, deletes)?;
            if self.webhook_exists(realm_id, id)? {
                return Ok(written);
            }
        }
        let keys = puts.iter().map(|(key, _)| key);
        let gone: Vec<Vec<u8>> = keys.chain(deletes).cloned().collect();
        self.storage.write_batch(realm_id, &[], &gone)?;
        Ok(written)
    }

    fn pending_row(
        &self,
        of: &PendingDelivery,
    ) -> Result<Option<(PendingDelivery, Vec<u8>)>, WebhookError> {
        let key = keys::pending_key(&of.webhook_id, &of.event.id);
        let Some(bytes) = self.storage.get(&of.event.realm_id, &key)? else {
            return Ok(None);
        };
        let row = serde_json::from_slice(&bytes).map_err(|e| WebhookError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some((row, bytes)))
    }
}

impl WebhookEngine for EmbeddedWebhookEngine {
    fn read_view(&self, storage: Arc<dyn StorageEngine>) -> Option<Arc<dyn WebhookEngine>> {
        Some(Arc::new(Self {
            storage,
            clock: Arc::clone(&self.clock),
            known_realms_only: self.known_realms_only,
            kek: self.kek,
        }))
    }

    fn create(&self, req: &CreateWebhookRequest) -> Result<WebhookSubscription, WebhookError> {
        if req.secret.len() < MIN_SECRET_LEN {
            return Err(WebhookError::SecretTooShort);
        }
        validate_url(&req.url)?;

        let now = self.clock.now();
        let sub = WebhookSubscription {
            id: WebhookId::generate(),
            realm_id: req.realm_id.clone(),
            url: req.url.clone(),
            secret: req.secret.clone(),
            enabled: req.enabled,
            event_filters: req.event_filters.clone(),
            created_at: now,
            updated_at: now,
        };

        let key = keys::sub_key(&sub.id);
        let value = self.sealed(&req.realm_id, &key, &sub)?;
        self.storage.put(&req.realm_id, &key, &value)?;
        Ok(sub)
    }

    fn get(&self, realm_id: &RealmId, id: &WebhookId) -> Result<WebhookSubscription, WebhookError> {
        let key = keys::sub_key(id);
        match self.storage.get(realm_id, &key)? {
            Some(bytes) => self.opened(realm_id, &key, &bytes),
            None => Err(WebhookError::NotFound { id: id.clone() }),
        }
    }

    fn update(
        &self,
        realm_id: &RealmId,
        id: &WebhookId,
        req: &UpdateWebhookRequest,
    ) -> Result<WebhookSubscription, WebhookError> {
        let mut sub = self.get(realm_id, id)?;

        if let Some(url) = &req.url {
            validate_url(url)?;
            sub.url.clone_from(url);
        }
        if let Some(secret) = &req.secret {
            if secret.len() < MIN_SECRET_LEN {
                return Err(WebhookError::SecretTooShort);
            }
            sub.secret.clone_from(secret);
        }
        if let Some(enabled) = req.enabled {
            sub.enabled = enabled;
        }
        if let Some(filters) = &req.event_filters {
            sub.event_filters.clone_from(filters);
        }
        sub.updated_at = self.clock.now();

        let key = keys::sub_key(id);
        let value = self.sealed(realm_id, &key, &sub)?;
        self.storage.put(realm_id, &key, &value)?;
        Ok(sub)
    }

    fn delete(&self, realm_id: &RealmId, id: &WebhookId) -> Result<(), WebhookError> {
        let key = keys::sub_key(id);
        self.get(realm_id, id)?;
        self.storage.delete(realm_id, &key)?;
        self.delete_rows(realm_id, &keys::pending_scan_prefix_for_webhook(id))?;
        self.delete_rows(realm_id, &keys::dlv_scan_prefix_for_webhook(id))
    }

    fn list(&self, query: &WebhookQuery) -> Result<Vec<WebhookSubscription>, WebhookError> {
        let prefix = keys::sub_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(&query.realm_id, &prefix, &end)?;

        let mut subs = Vec::with_capacity(entries.len());
        for entry in entries {
            let sub: WebhookSubscription =
                match self.opened(&query.realm_id, &entry.key, &entry.value) {
                    Ok(sub) => sub,
                    Err(e) if query.enabled_only => {
                        tracing::error!(
                            realm_id = %query.realm_id,
                            error = %e,
                            "unreadable webhook; it gets no events"
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                };
            if !query.enabled_only || sub.enabled {
                subs.push(sub);
            }
        }
        Ok(subs)
    }

    fn import(
        &self,
        realm_id: &RealmId,
        sub: &WebhookSubscription,
        overwrite: bool,
    ) -> Result<ImportOutcome, WebhookError> {
        if sub.secret.len() < MIN_SECRET_LEN {
            return Err(WebhookError::SecretTooShort);
        }
        validate_url(&sub.url)?;

        let key = keys::sub_key(&sub.id);
        let exists = self.storage.get(realm_id, &key)?.is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let sub = WebhookSubscription {
            realm_id: realm_id.clone(),
            ..sub.clone()
        };
        let value = self.sealed(realm_id, &key, &sub)?;
        self.storage.put(realm_id, &key, &value)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn save_pending(&self, pending: &PendingDelivery) -> Result<(), WebhookError> {
        let key = keys::pending_key(&pending.webhook_id, &pending.event.id);
        self.write_while_webhook_exists(
            &pending.event.realm_id,
            &pending.webhook_id,
            &[],
            &[(key, encode(pending)?)],
            &[],
        )
        .map(drop)
    }

    fn drop_pending(&self, pending: &PendingDelivery) -> Result<(), WebhookError> {
        let key = keys::pending_key(&pending.webhook_id, &pending.event.id);
        self.storage.delete(&pending.event.realm_id, &key)?;
        Ok(())
    }

    fn list_pending(&self) -> Result<PendingDeliveries, WebhookError> {
        let prefix = keys::pending_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let mut pending = PendingDeliveries {
            rows: Vec::new(),
            every_realm_read: true,
        };
        for realm_id in self.storage.list_realms()? {
            let entries = match self.storage.scan(&realm_id, &prefix, &end) {
                Ok(entries) => entries,
                Err(e) => {
                    tracing::warn!(
                        %realm_id,
                        error = %e,
                        "cannot read the pending webhook deliveries of this realm yet"
                    );
                    pending.every_realm_read = false;
                    continue;
                }
            };
            for entry in entries {
                match serde_json::from_slice(&entry.value) {
                    Ok(row) => pending.rows.push(row),
                    Err(e) => {
                        tracing::error!(%realm_id, error = %e, "unreadable pending webhook delivery");
                    }
                }
            }
        }
        Ok(pending)
    }

    fn claim_pending(
        &self,
        seen: &PendingDelivery,
        claimed: &PendingDelivery,
    ) -> Result<bool, WebhookError> {
        let Some((_, bytes)) = self.pending_row(seen)?.filter(|(row, _)| row == seen) else {
            return Ok(false);
        };
        let key = keys::pending_key(&seen.webhook_id, &seen.event.id);
        let unchanged = Precondition::unchanged(key.clone(), bytes);
        let claimed = encode(claimed)?;
        let realm_id = &seen.event.realm_id;
        Ok(self
            .storage
            .write_batch_if(realm_id, &[unchanged], &[(key, claimed)], &[])?)
    }

    fn record_attempt(
        &self,
        delivery: &WebhookDelivery,
        stored: Option<&PendingDelivery>,
        next: &PendingDelivery,
    ) -> Result<bool, WebhookError> {
        let key = keys::pending_key(&next.webhook_id, &next.event.id);
        let (row, bytes) = self.pending_row(next)?.unzip();
        let waits_again =
            delivery.status == DeliveryStatus::Failed && next.next_attempt < MAX_DELIVERY_ATTEMPTS;
        if waits_again && stored != Some(next) && row.as_ref() == Some(next) {
            return Ok(true);
        }
        let log_key = keys::dlv_key(&delivery.webhook_id, delivery.attempted_at, &delivery.id);
        let log = (log_key, encode(delivery)?);
        let (realm_id, webhook_id) = (&delivery.realm_id, &delivery.webhook_id);
        if row.as_ref() == stored {
            let unchanged = Precondition {
                key: key.clone(),
                expected: bytes,
            };
            let mut puts = vec![log.clone()];
            let mut deletes = Vec::new();
            if waits_again {
                puts.push((key, encode(next)?));
            } else {
                deletes.push(key);
            }
            if self.write_while_webhook_exists(
                realm_id,
                webhook_id,
                &[unchanged],
                &puts,
                &deletes,
            )? {
                return Ok(true);
            }
        }
        self.write_while_webhook_exists(realm_id, webhook_id, &[], &[log], &[])?;
        Ok(false)
    }

    fn list_deliveries(&self, query: &DeliveryQuery) -> Result<Vec<WebhookDelivery>, WebhookError> {
        let (prefix, end) = if let Some(wid) = &query.webhook_id {
            let p = keys::dlv_scan_prefix_for_webhook(wid);
            let e = keys::prefix_end(&p);
            (p, e)
        } else {
            let p = keys::dlv_scan_prefix();
            let e = keys::prefix_end(&p);
            (p, e)
        };

        let entries = self.storage.scan(&query.realm_id, &prefix, &end)?;
        let limit = query.limit.unwrap_or(1_000);

        let mut deliveries = Vec::new();
        for entry in entries.into_iter().rev().take(limit) {
            let d: WebhookDelivery =
                serde_json::from_slice(&entry.value).map_err(|e| WebhookError::Serialization {
                    reason: e.to_string(),
                })?;
            deliveries.push(d);
        }
        Ok(deliveries)
    }
}

fn encode(row: &impl serde::Serialize) -> Result<Vec<u8>, WebhookError> {
    serde_json::to_vec(row).map_err(|e| WebhookError::Serialization {
        reason: e.to_string(),
    })
}

pub(crate) fn make_delivery(
    webhook_id: WebhookId,
    realm_id: RealmId,
    event_id: crate::core::AuditEventId,
    attempt: u32,
    status: DeliveryStatus,
    response_status: Option<u16>,
    error_message: Option<String>,
    attempted_at: crate::core::Timestamp,
) -> WebhookDelivery {
    WebhookDelivery {
        id: WebhookDeliveryId::generate(),
        webhook_id,
        realm_id,
        event_id,
        attempt,
        status,
        response_status,
        error_message,
        attempted_at,
    }
}

fn validate_url(url: &str) -> Result<(), WebhookError> {
    if url.len() > 2048 {
        return Err(WebhookError::InvalidUrl {
            reason: "URL exceeds 2048 characters".to_string(),
        });
    }
    if !url.starts_with("https://") {
        return Err(WebhookError::InvalidUrl {
            reason: "webhook URL must use the https:// scheme".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditAction;
    use crate::core::{FakeClock, Timestamp};
    use crate::storage::EmbeddedStorageEngine;
    use std::sync::Arc;

    fn make_engine() -> EmbeddedWebhookEngine {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = crate::storage::StorageConfig::dev(temp_dir.path().to_path_buf());
        let _ = temp_dir.keep();
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        EmbeddedWebhookEngine::new(storage, clock)
    }

    #[test]
    fn create_and_get_webhook() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![AuditAction::UserCreated],
        };
        let sub = engine.create(&req).expect("create");
        assert_eq!(sub.url, "https://example.com/hook");
        assert!(sub.enabled);
        assert_eq!(sub.event_filters, vec![AuditAction::UserCreated]);

        let fetched = engine.get(&realm, &sub.id).expect("get");
        assert_eq!(fetched, sub);
    }

    #[test]
    fn create_rejects_short_secret() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm,
            url: "https://example.com/hook".to_string(),
            secret: "short".to_string(),
            enabled: true,
            event_filters: vec![],
        };
        assert!(matches!(
            engine.create(&req),
            Err(WebhookError::SecretTooShort)
        ));
    }

    #[test]
    fn create_rejects_bad_url() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "ftp://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![],
        };
        assert!(matches!(
            engine.create(&req),
            Err(WebhookError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn create_rejects_http_scheme() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm,
            url: "http://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![],
        };
        assert!(matches!(
            engine.create(&req),
            Err(WebhookError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn update_webhook() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![],
        };
        let sub = engine.create(&req).expect("create");
        let update = UpdateWebhookRequest {
            enabled: Some(false),
            ..Default::default()
        };
        let updated = engine.update(&realm, &sub.id, &update).expect("update");
        assert!(!updated.enabled);
    }

    #[test]
    fn a_deleted_webhook_takes_its_deliveries_with_it() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let hook = || {
            let request = CreateWebhookRequest {
                realm_id: realm.clone(),
                url: "https://example.com/hook".to_string(),
                secret: "super-secret-key-16+".to_string(),
                enabled: true,
                event_filters: vec![],
            };
            engine.create(&request).expect("create").id
        };
        let (gone, kept) = (hook(), hook());
        let at = Timestamp::from_micros(1_000_000);
        for (id, n) in [(&gone, ROWS_PER_DELETE + 3), (&kept, 2)] {
            for _ in 0..n {
                let delivery = keys::dlv_key(id, at, &WebhookDeliveryId::generate());
                engine.storage.put(&realm, &delivery, b"{}").expect("put");
            }
            let event = crate::core::AuditEventId::generate();
            let pending = keys::pending_key(id, &event);
            engine.storage.put(&realm, &pending, b"{}").expect("put");
        }

        engine.delete(&realm, &gone).expect("delete");

        let count = |prefix: Vec<u8>| {
            let rows = engine
                .storage
                .scan(&realm, &prefix, &keys::prefix_end(&prefix));
            rows.expect("scan").len()
        };
        assert_eq!(count(keys::dlv_scan_prefix_for_webhook(&gone)), 0);
        assert_eq!(count(keys::pending_scan_prefix_for_webhook(&gone)), 0);
        assert_eq!(count(keys::dlv_scan_prefix_for_webhook(&kept)), 2);
        assert_eq!(count(keys::pending_scan_prefix_for_webhook(&kept)), 1);
    }

    #[test]
    fn delete_webhook() {
        let engine = make_engine();
        let realm = RealmId::generate();
        let req = CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![],
        };
        let sub = engine.create(&req).expect("create");
        engine.delete(&realm, &sub.id).expect("delete");
        assert!(matches!(
            engine.get(&realm, &sub.id),
            Err(WebhookError::NotFound { .. })
        ));
    }

    #[test]
    fn list_webhooks() {
        let engine = make_engine();
        let realm = RealmId::generate();
        for i in 0..3 {
            let req = CreateWebhookRequest {
                realm_id: realm.clone(),
                url: format!("https://example.com/hook{i}"),
                secret: "super-secret-key-16+".to_string(),
                enabled: i % 2 == 0,
                event_filters: vec![],
            };
            engine.create(&req).expect("create");
        }
        let all = engine
            .list(&WebhookQuery {
                realm_id: realm.clone(),
                enabled_only: false,
            })
            .expect("list");
        assert_eq!(all.len(), 3);

        let active = engine
            .list(&WebhookQuery {
                realm_id: realm,
                enabled_only: true,
            })
            .expect("list enabled");
        assert_eq!(active.len(), 2);
    }

    #[test]
    fn subscription_matches_filters() {
        let sub = WebhookSubscription {
            id: WebhookId::generate(),
            realm_id: RealmId::generate(),
            url: "https://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![AuditAction::UserCreated],
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        };
        assert!(sub.matches(&AuditAction::UserCreated));
        assert!(!sub.matches(&AuditAction::UserDeleted));
    }

    #[test]
    fn subscription_empty_filter_matches_all() {
        let sub = WebhookSubscription {
            id: WebhookId::generate(),
            realm_id: RealmId::generate(),
            url: "https://example.com/hook".to_string(),
            secret: "super-secret-key-16+".to_string(),
            enabled: true,
            event_filters: vec![],
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        };
        assert!(sub.matches(&AuditAction::UserCreated));
        assert!(sub.matches(&AuditAction::UserDeleted));
        assert!(sub.matches(&AuditAction::RealmDeleted));
    }
}
