use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::audit::AuditEngine;
use crate::core::Clock;
use crate::identity::credentials;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::session_version::SessionVersionStore;
use crate::identity::tokens::SigningKey;
use crate::identity::types::{Realm, RealmStatus};
use crate::identity::webauthn::WebAuthnChallengeStore;
use crate::storage::{Precondition, StorageEngine};

use super::{
    control, failed_sign_ins, orphan_audit, scim_paging, EmbeddedIdentityEngine, IdentityConfig,
    ShardedEpochMap, REALM_EPOCH_WINDOWS,
};

impl EmbeddedIdentityEngine {
    pub fn new(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let rbac: Arc<dyn crate::rbac::RbacEngine> = Arc::new(
            crate::rbac::EmbeddedRbacEngine::new(Arc::clone(&storage), Arc::clone(&clock)),
        );
        Self::with_rbac(storage, clock, config, rbac, audit)
    }

    pub fn with_rbac(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let dummy_hash = credentials::compute_dummy_hash(&config.credential);
        let kek = config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        Self::enroll_store_in_key_encryption(&storage, kek)?;
        let signing_key = Arc::new(Self::load_or_persist_global_signing_key(&storage, kek)?);
        let mut engine =
            Self::assemble(storage, clock, config, rbac, audit, dummy_hash, signing_key);
        engine.purge_legacy_oidc_rsa_keys();
        engine.seed_system_realm_if_absent()?;
        engine.restore_attempt_trackers_from_wal()?;
        engine.control.reload()?;
        engine.control_worker = engine.control.start();
        Ok(engine)
    }

    pub(super) fn assemble(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        dummy_hash: String,
        signing_key: Arc<SigningKey>,
    ) -> Self {
        let sv_store = Arc::new(SessionVersionStore::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let caches = control::ControlCaches::new(config.token.claims_cache_max);
        let control =
            control::ControlPlane::new(Arc::clone(&storage), Arc::clone(&clock), caches.clone());
        Self {
            storage,
            clock,
            config,
            rbac,
            audit,
            dummy_hash,
            dummy_hashes: Mutex::new(std::collections::HashMap::new()),
            orphan_audit: orphan_audit::OrphanAuditLimiter::new(),
            failed_sign_ins: failed_sign_ins::FailedSignInBudget::new(),
            network_refusals: failed_sign_ins::FailedSignInBudget::new(),
            scim_page_memo: scim_paging::PositionMemo::new(),
            signing_key,
            realm_signing_keys: Arc::new(ShardedEpochMap::new()),
            realm_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_key_epoch: Arc::new(ShardedEpochMap::new()),
            control: Arc::clone(&control),
            control_worker: Vec::new(),
            epoch_sync_after: AtomicI64::new(0),
            realm_epoch_due: (0..REALM_EPOCH_WINDOWS)
                .map(|_| AtomicI64::new(0))
                .collect(),
            realm_status_cache: Arc::clone(&caches.realm_status),
            // INVARIANT: guard released in scoped block before I/O in get_or_create_saml_signing_key.
            realm_saml_keys: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            mfa_attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; no .await in scope.
            mfa_dek_cache: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            magic_link_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            password_reset_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_email_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_ip_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            ip_login_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            webauthn_challenges: WebAuthnChallengeStore::new(),
            session_limit_locks: Mutex::new(HashMap::new()),
            jti_locks: Mutex::new(HashMap::new()),
            token_redemption_locks: Mutex::new(HashMap::new()),
            approval_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
            txn_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
            code_exchange_locks: Mutex::new(HashMap::new()),
            session_row_locks: Mutex::new(HashMap::new()),
            grant_family_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
            otp_redemption_locks: Mutex::new(HashMap::new()),
            // INVARIANT: guard held for entire sync realm lifecycle op; released when method returns.
            realm_ops_lock: Mutex::new(()),
            // INVARIANT: guard held for entire sync org write op; released when method returns.
            org_write_lock: Mutex::new(()),
            search_merge_lock: Mutex::new(std::collections::HashMap::new()),
            hibp: Arc::new(crate::identity::hibp::HibpClient::new()),
            pre_token_client: Arc::new(
                crate::identity::pre_token_webhook::PreTokenWebhookClient::new(),
            ),
            approval_client: Arc::new(
                crate::identity::approval_notifier::ApprovalWebhookClient::new(),
            ),
            sv_store,
            session_cache: Arc::clone(&caches.sessions),
            session_cache_gen: Arc::clone(&caches.session_gen),
            token_claims_cache: Arc::clone(&caches.claims),
            token_claims_cache_gen: Arc::clone(&caches.claims_gen),
            dpop_nonce_cache: Mutex::new(HashMap::new()),
            blocked_dpop_jkt_cache: Arc::clone(&caches.blocked_jkt),
            revoked_jti_cache: Arc::clone(&caches.revoked_jti),
            // INVARIANT: guard released before method returns; no .await in scope.
            agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor::new(
                crate::abuse::agent_monitor::AgentRateConfig::default(),
            ),
        }
    }

    pub fn with_signing_key(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        signing_key: Arc<SigningKey>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Self {
        let dummy_hash = credentials::compute_dummy_hash(&config.credential);
        let sv_store = Arc::new(SessionVersionStore::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let caches = control::ControlCaches::new(config.token.claims_cache_max);
        let control =
            control::ControlPlane::new(Arc::clone(&storage), Arc::clone(&clock), caches.clone());
        let mut engine = Self {
            storage,
            clock,
            config,
            rbac,
            audit,
            dummy_hash,
            dummy_hashes: Mutex::new(std::collections::HashMap::new()),
            orphan_audit: orphan_audit::OrphanAuditLimiter::new(),
            failed_sign_ins: failed_sign_ins::FailedSignInBudget::new(),
            network_refusals: failed_sign_ins::FailedSignInBudget::new(),
            scim_page_memo: scim_paging::PositionMemo::new(),
            signing_key,
            realm_signing_keys: Arc::new(ShardedEpochMap::new()),
            realm_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_key_epoch: Arc::new(ShardedEpochMap::new()),
            control: Arc::clone(&control),
            control_worker: Vec::new(),
            epoch_sync_after: AtomicI64::new(0),
            realm_epoch_due: (0..REALM_EPOCH_WINDOWS)
                .map(|_| AtomicI64::new(0))
                .collect(),
            realm_status_cache: Arc::clone(&caches.realm_status),
            // INVARIANT: guard released in scoped block before I/O in get_or_create_saml_signing_key.
            realm_saml_keys: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            mfa_attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; no .await in scope.
            mfa_dek_cache: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            magic_link_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            password_reset_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_email_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_ip_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            ip_login_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            webauthn_challenges: WebAuthnChallengeStore::new(),
            session_limit_locks: Mutex::new(HashMap::new()),
            jti_locks: Mutex::new(HashMap::new()),
            token_redemption_locks: Mutex::new(HashMap::new()),
            approval_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
            txn_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
            code_exchange_locks: Mutex::new(HashMap::new()),
            session_row_locks: Mutex::new(HashMap::new()),
            grant_family_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
            otp_redemption_locks: Mutex::new(HashMap::new()),
            // INVARIANT: guard held for entire sync realm lifecycle op; released when method returns.
            realm_ops_lock: Mutex::new(()),
            // INVARIANT: guard held for entire sync org write op; released when method returns.
            org_write_lock: Mutex::new(()),
            search_merge_lock: Mutex::new(std::collections::HashMap::new()),
            hibp: Arc::new(crate::identity::hibp::HibpClient::new()),
            pre_token_client: Arc::new(
                crate::identity::pre_token_webhook::PreTokenWebhookClient::new(),
            ),
            approval_client: Arc::new(
                crate::identity::approval_notifier::ApprovalWebhookClient::new(),
            ),
            sv_store,
            session_cache: Arc::clone(&caches.sessions),
            session_cache_gen: Arc::clone(&caches.session_gen),
            token_claims_cache: Arc::clone(&caches.claims),
            token_claims_cache_gen: Arc::clone(&caches.claims_gen),
            dpop_nonce_cache: Mutex::new(HashMap::new()),
            blocked_dpop_jkt_cache: Arc::clone(&caches.blocked_jkt),
            revoked_jti_cache: Arc::clone(&caches.revoked_jti),
            // INVARIANT: guard released before method returns; no .await in scope.
            agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor::new(
                crate::abuse::agent_monitor::AgentRateConfig::default(),
            ),
        };
        engine.purge_legacy_oidc_rsa_keys();
        if let Err(e) = engine.seed_system_realm_if_absent() {
            tracing::warn!(error = %e, "with_signing_key: seed_system_realm_if_absent failed");
        }
        if let Err(e) = engine.restore_attempt_trackers_from_wal() {
            tracing::warn!(error = %e, "with_signing_key: restore_attempt_trackers_from_wal failed");
        }
        if let Err(e) = engine.control.reload() {
            tracing::warn!(error = %e, "with_signing_key: loading the control caches failed");
            engine.control.request_full_reload();
        }
        engine.control_worker = engine.control.start();
        engine
    }

    #[must_use]
    pub fn with_hibp_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::hibp::HibpTransport>,
    ) -> Self {
        self.hibp = Arc::new(crate::identity::hibp::HibpClient::with_transport(transport));
        self
    }

    #[must_use]
    pub fn with_pre_token_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::pre_token_webhook::PreTokenWebhookTransport>,
    ) -> Self {
        self.pre_token_client = Arc::new(
            crate::identity::pre_token_webhook::PreTokenWebhookClient::with_transport(transport),
        );
        self
    }

    #[must_use]
    pub fn with_approval_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::approval_notifier::ApprovalWebhookTransport>,
    ) -> Self {
        self.approval_client = Arc::new(
            crate::identity::approval_notifier::ApprovalWebhookClient::with_transport(transport),
        );
        self
    }

    pub(super) fn seed_system_realm_if_absent(&self) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&sys_realm);

        if self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Ok(());
        }

        let now = self.clock.now();
        let realm = Realm::new(
            sys_realm.clone(),
            keys::SYSTEM_REALM_NAME.to_string(),
            RealmStatus::Active,
            crate::identity::types::RealmConfig::default(),
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let realm_signing_key = SigningKey::generate()?;
        let key_storage_key = keys::encode_realm_signing_key(&sys_realm);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let created = self
            .storage
            .write_batch_if(
                &sys_realm,
                &[Precondition::absent(realm_key.clone())],
                &[(realm_key, realm_bytes), (key_storage_key, key_stored)],
                &[],
            )
            .map_err(Self::storage_err)?;
        if !created {
            return Ok(());
        }

        self.realm_signing_keys
            .insert(&sys_realm, Arc::new(realm_signing_key));

        Ok(())
    }
}
