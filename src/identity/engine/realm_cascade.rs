use std::sync::Arc;

use tokio::runtime::Handle;

use super::{control, EmbeddedIdentityEngine};
use crate::core::RealmId;
use crate::identity::keys;
use crate::identity::types::Realm;

impl EmbeddedIdentityEngine {
    pub(super) fn spawn_realm_cascade(
        &self,
        handle: &Handle,
        realm_id: &RealmId,
        existing_realm: Option<&Realm>,
        cascade_count: usize,
        now_micros: i64,
    ) {
        let chunk_size = self.config.cascade_chunk_size;
        let slug_cooldown_secs = self.config.slug_cooldown_secs;
        let storage = Arc::clone(&self.storage);
        let audit = Arc::clone(&self.audit);
        let realm_id_bg = realm_id.clone();
        let signing_keys = self.realm_signing_keys.clone();
        let retiring_keys = self.realm_retiring_keys.clone();
        let rsa_id_token_keys = self.realm_id_token_rsa_keys.clone();
        let rsa_id_token_retiring_keys = self.realm_id_token_rsa_retiring_keys.clone();
        let control = Arc::clone(&self.control);
        let existing_realm_bg = existing_realm.cloned();

        handle.spawn(async move {
            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                cascade_count,
                "delete_realm: backgrounding large cascade"
            );

            let sys = keys::system_realm_id();
            if let Err(e) = Self::run_realm_cascade(
                &storage,
                &realm_id_bg,
                existing_realm_bg.as_ref(),
                chunk_size,
                now_micros,
                slug_cooldown_secs,
            ) {
                tracing::warn!(
                    realm_id = %realm_id_bg.as_uuid(),
                    error = %e,
                    "delete_realm background: cascade failed; \
                     retry delete_realm to converge"
                );
            }

            let audit_event = crate::audit::CreateAuditEvent {
                realm_id: sys.clone(),
                actor: "system".to_string(),
                action: crate::audit::AuditAction::RealmDeleted,
                resource_type: "realm".to_string(),
                resource_id: realm_id_bg.as_uuid().to_string(),
                metadata: None,
            };
            let _ = audit.append(&audit_event);
            audit.forget_realm(&realm_id_bg);

            signing_keys.remove(&realm_id_bg);
            retiring_keys.remove(&realm_id_bg);
            rsa_id_token_keys.remove(&realm_id_bg);
            rsa_id_token_retiring_keys.remove(&realm_id_bg);
            control.apply(
                Some(control::ControlOp::ForgetRealmStatus(realm_id_bg.clone())),
                None,
            );

            tracing::info!(
                realm_id = %realm_id_bg.as_uuid(),
                "delete_realm: background cascade complete"
            );
        });
    }
}
