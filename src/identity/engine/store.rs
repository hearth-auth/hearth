use std::sync::Arc;

use crate::audit::{AuditEngine, AuditMetadata};
use crate::core::{LockUnpoisoned, RealmId, Timestamp};
use crate::identity::cleanup::{
    record, sweep_password_links, sweep_rate_trackers, CleanupStats, Tally, EXPIRY_MARGIN_MICROS,
};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::PasswordLinkPurpose;
use crate::identity::prelude::*;
use crate::storage::StorageEngine;

use super::{
    audit_metadata, control, failure_count_is_forgotten, forget_failure_counts, parse_blob,
    prune_rate_tracker, AttemptTracker, EmbeddedIdentityEngine, RateTrackerLastFailure,
    RecentFailures,
};

impl EmbeddedIdentityEngine {
    pub(super) fn walk_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        each: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), IdentityError> {
        let end = keys::prefix_end(prefix);
        self.storage
            .visit_entries(realm_id, prefix, &end, each)
            .map_err(Self::storage_err)
    }

    pub(super) fn open_read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let signing_key = Arc::new(Self::load_or_persist_global_signing_key(&storage, kek)?);
        let engine = Self::assemble(
            storage,
            Arc::clone(&self.clock),
            self.config.clone(),
            rbac,
            audit,
            self.dummy_hash.clone(),
            signing_key,
        );
        engine.control.reload()?;
        Ok(engine)
    }

    pub(super) fn storage_err(e: crate::storage::StorageError) -> IdentityError {
        IdentityError::Storage(Box::new(e))
    }

    #[inline]
    pub(super) fn require_serving_reads(&self) -> Result<(), IdentityError> {
        self.storage.serves_reads().map_err(Self::storage_err)
    }
}

impl EmbeddedIdentityEngine {
    fn prune_in_memory_rate_trackers(&self, now: i64) -> u64 {
        let mut pruned = 0;
        pruned += prune_rate_tracker(
            &mut self.magic_link_rate_trackers.lock_unpoisoned(),
            |t| t.last_failure_micros,
            now - Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
        );
        pruned += prune_rate_tracker(
            &mut self.password_reset_rate_trackers.lock_unpoisoned(),
            |t| t.last_failure_micros,
            now - Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
        );
        pruned += prune_rate_tracker(
            &mut self.registration_email_rate_trackers.lock_unpoisoned(),
            |t| t.last_failure_micros,
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        pruned += prune_rate_tracker(
            &mut self.registration_ip_rate_trackers.lock_unpoisoned(),
            |t| t.last_failure_micros,
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        pruned += prune_rate_tracker(
            &mut self.ip_login_rate_trackers.lock_unpoisoned(),
            RecentFailures::last_micros,
            now - self.config.rate_limit.ip_window_micros * 2,
        );
        pruned
    }

    fn sweep_rate_tracker_rows(
        &self,
        realm_id: &RealmId,
        now: i64,
        only: &[&'static str],
        stats: &mut CleanupStats,
    ) {
        let rl_sweep_specs: &[(&[u8], i64)] = &[
            (
                &keys::ip_login_tracker_scan_prefix(),
                self.config.rate_limit.ip_window_micros * 2,
            ),
            (
                &keys::mfa_tracker_scan_prefix(),
                Self::MFA_LOCKOUT_MICROS * 2,
            ),
            (
                &keys::magic_link_rl_scan_prefix(),
                Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::password_reset_rl_scan_prefix(),
                Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::registration_email_rl_scan_prefix(),
                Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
            ),
        ];
        let mut tally = Tally::new(&self.config.cleanup, only);
        for (prefix, cutoff_age) in rl_sweep_specs {
            let over = |value: &[u8]| {
                serde_json::from_slice(value).is_ok_and(|row: RateTrackerLastFailure| {
                    now - row.last_failure_micros >= *cutoff_age
                })
            };
            record(
                realm_id,
                &mut stats.rate_trackers_pruned,
                &mut tally,
                "rate tracker",
                |limit| sweep_rate_trackers(realm_id, self.storage.as_ref(), prefix, over, limit),
            );
        }
        stats.errors += tally.errors;
        stats.unfinished.append(&mut tally.unfinished);
    }

    pub(super) fn sweep_password_links_and_keys(
        &self,
        realm_id: &RealmId,
        now: Timestamp,
        only: &[&'static str],
        stats: &mut CleanupStats,
    ) {
        let mut tally = Tally::new(&self.config.cleanup, only);
        record(
            realm_id,
            &mut stats.password_links_deleted,
            &mut tally,
            "password link",
            |limit| {
                let reset = self.password_link_ttl_micros(realm_id, PasswordLinkPurpose::Reset)?;
                let setup = self.password_link_ttl_micros(realm_id, PasswordLinkPurpose::Setup)?;
                let storage = self.storage.as_ref();
                sweep_password_links(realm_id, storage, now, reset, setup, limit)
                    .map_err(Self::storage_err)
            },
        );
        record(
            realm_id,
            &mut stats.retired_keys_deleted,
            &mut tally,
            "retired signing key",
            |_| self.sweep_retiring_keys(realm_id, now.as_unix_secs()),
        );
        stats.errors += tally.errors;
        stats.unfinished.append(&mut tally.unfinished);
    }

    fn forget_attempt_failures(&self, realm_id: &RealmId, now: i64, stats: &mut CleanupStats) {
        let Ok((max_attempts, _)) = self.effective_rate_limit(realm_id) else {
            stats.errors += 1;
            return;
        };
        stats.rate_trackers_pruned += forget_failure_counts(
            &mut self.attempt_trackers.lock_unpoisoned(),
            &format!("{}:", realm_id.as_uuid()),
            max_attempts,
            now,
        );
        let prefix = keys::attempt_tracker_scan_prefix();
        match self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
        {
            Ok(entries) => {
                for entry in entries {
                    let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value) else {
                        continue;
                    };
                    let tracker = AttemptTracker {
                        failed_count,
                        last_failure_micros,
                    };
                    if !failure_count_is_forgotten(&tracker, max_attempts, now) {
                        continue;
                    }
                    if self
                        .storage
                        .delete_node_local(realm_id, &entry.key)
                        .is_err()
                    {
                        stats.errors += 1;
                    }
                }
            }
            Err(_) => stats.errors += 1,
        }
    }

    fn audit_cleanup(&self, realm_id: &RealmId, stats: &CleanupStats) -> Result<(), IdentityError> {
        let metadata = Some(AuditMetadata::of(&audit_metadata::CleanupCounts {
            auth_codes_deleted: stats.auth_codes_deleted,
            device_codes_deleted: stats.device_codes_deleted,
            pending_tickets_deleted: stats.pending_tickets_deleted,
            grant_families_deleted: stats.grant_families_deleted,
            rate_trackers_pruned: stats.rate_trackers_pruned,
            sessions_evicted: stats.sessions_evicted,
            sessions_deleted: stats.sessions_deleted,
            errors: stats.errors,
        }));
        let ctx = crate::audit::context::AuditContext {
            actor: crate::audit::context::Actor::System,
            metadata,
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            crate::audit::AuditAction::Cleanup,
            "system",
            &realm_id.to_string(),
        )?;
        Ok(())
    }
}

impl EngineControl for EmbeddedIdentityEngine {
    fn sweep_expired_kinds(
        &self,
        realm_id: &RealmId,
        only: &[&'static str],
    ) -> Result<CleanupStats, IdentityError> {
        let now = self.clock.now().as_micros();
        let shared_now = Timestamp::from_micros(now - EXPIRY_MARGIN_MICROS);
        let mut stats = CleanupStats::default();
        if self.storage.accepts_writes() {
            stats = crate::identity::cleanup::sweep_expired(
                realm_id,
                self.storage.as_ref(),
                self.clock.as_ref(),
                &self.config.cleanup,
                only,
            );
            if stats.revoked_jtis_deleted > 0 {
                let of_realm = control::revoked_jti_cache_key(realm_id, "");
                let now_secs = shared_now.as_micros() / 1_000_000;
                self.revoked_jti_cache
                    .retain(|key, &exp| exp > now_secs || !key.starts_with(&of_realm));
            }
            self.sweep_password_links_and_keys(realm_id, shared_now, only, &mut stats);
        }
        if only.is_empty() && self.storage.accepts_writes() {
            self.forget_old_mfa_guesses(realm_id, now, &mut stats);
            match self.sweep_expired_sessions(realm_id) {
                Ok(n) => stats.sessions_evicted += n,
                Err(e) => {
                    stats.errors += 1;
                    tracing::warn!(
                        realm = %realm_id,
                        error = %e,
                        "cleanup: expired-session sweep failed"
                    );
                }
            }
        }
        self.sweep_rate_tracker_rows(realm_id, now, only, &mut stats);
        if only.is_empty() {
            stats.rate_trackers_pruned += self.prune_in_memory_rate_trackers(now);
            self.forget_attempt_failures(realm_id, now, &mut stats);
            self.agent_rate_monitor
                .prune_idle(std::time::Instant::now());
        }

        if stats.total_deleted() > 0 {
            self.audit_cleanup(realm_id, &stats)?;
        }

        Ok(stats)
    }

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError> {
        if !self.storage.accepts_writes() {
            return Ok(0);
        }
        self.merge_search_outbox(realm_id, max_entries)
    }

    fn is_storage_healthy(&self) -> bool {
        let probe_realm = keys::system_realm_id();
        self.storage.get(&probe_realm, b"health:probe").is_ok()
    }

    fn is_write_fenced(&self) -> bool {
        self.storage.is_write_fenced()
    }

    fn is_disk_full(&self) -> bool {
        self.storage.is_disk_full()
    }

    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, IdentityError> {
        self.storage
            .read_snapshot()
            .map_err(|e| IdentityError::Storage(Box::new(e)))
    }

    fn read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Option<Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(Some(Arc::new(EmbeddedIdentityEngine::open_read_view(
            self, storage, rbac, audit,
        )?)))
    }
}
