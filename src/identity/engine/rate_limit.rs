use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::Realm;

use super::{audit_metadata, AuditGap, EmbeddedIdentityEngine};

#[derive(Debug, Clone)]
pub(super) struct AttemptTracker {
    pub(super) failed_count: u32,
    pub(super) last_failure_micros: i64,
}

pub(super) fn remaining_lockout(
    tracker: &AttemptTracker,
    max_attempts: u32,
    lockout_micros: i64,
    now_micros: i64,
) -> Option<std::time::Duration> {
    if tracker.failed_count < max_attempts {
        return None;
    }
    let left =
        lockout_micros.saturating_sub(now_micros.saturating_sub(tracker.last_failure_micros));
    u64::try_from(left)
        .ok()
        .filter(|&micros| micros > 0)
        .map(std::time::Duration::from_micros)
}

pub(super) const FAILURE_MEMORY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

#[derive(Serialize, Deserialize)]
pub(super) struct RateTrackerBlob {
    pub(super) failed_count: u64,
    pub(super) last_failure_micros: i64,
}

#[derive(Deserialize)]
pub(super) struct RateTrackerLastFailure {
    pub(super) last_failure_micros: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PasswordResetWatermark {
    #[serde(default)]
    pub(super) at_micros: i64,
}

pub(super) fn parse_blob(value: &[u8]) -> Option<(u32, i64)> {
    let blob = serde_json::from_slice::<RateTrackerBlob>(value).ok()?;
    Some((blob.failed_count as u32, blob.last_failure_micros))
}

pub(super) fn failure_count_is_forgotten(
    tracker: &AttemptTracker,
    max_attempts: u32,
    now_micros: i64,
) -> bool {
    tracker.failed_count < max_attempts
        && now_micros.saturating_sub(tracker.last_failure_micros) >= FAILURE_MEMORY_MICROS
}

pub(super) fn forget_failure_counts(
    map: &mut HashMap<String, AttemptTracker>,
    prefix: &str,
    max_attempts: u32,
    now_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|key, t| {
        !(key.starts_with(prefix) && failure_count_is_forgotten(t, max_attempts, now_micros))
    });
    before.saturating_sub(map.len() as u64)
}

pub(super) fn prune_rate_tracker(
    map: &mut HashMap<String, AttemptTracker>,
    cutoff_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|_, t| t.last_failure_micros >= cutoff_micros);
    before.saturating_sub(map.len() as u64)
}

impl EmbeddedIdentityEngine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn restore_attempt_trackers_from_wal(&self) -> Result<(), IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_prefix = keys::realm_id_scan_prefix();
        let realm_end = keys::prefix_end(&realm_prefix);
        let realm_entries = self
            .storage
            .scan(&sys_realm, &realm_prefix, &realm_end)
            .map_err(Self::storage_err)?;

        let now = self.clock.now().as_micros();

        for realm_entry in &realm_entries {
            let realm: Realm = match serde_json::from_slice(&realm_entry.value) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            let realm_id = realm.id();

            {
                let prefix = keys::attempt_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
                let mut map = self.attempt_trackers.lock().expect("tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= max_attempts
                            && now - last_failure_micros >= lockout_micros
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(uuid_str) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) else {
                            continue;
                        };
                        let user_id = UserId::new(uuid);
                        let mem_key = Self::tracker_key(realm_id, &user_id);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::ip_login_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let window = self.config.rate_limit.ip_window_micros;
                let max_count = self.config.rate_limit.ip_max_attempts;
                let mut map = self
                    .ip_login_rate_trackers
                    .lock()
                    .expect("ip login tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= max_count && now - last_failure_micros >= window {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(ip) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::ip_login_tracker_key(realm_id, ip);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::mfa_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::MFA_MAX_ATTEMPTS
                            && now - last_failure_micros >= Self::MFA_LOCKOUT_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(uuid_str) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) else {
                            continue;
                        };
                        let user_id = UserId::new(uuid);
                        let mem_key = Self::mfa_tracker_key(realm_id, &user_id);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::magic_link_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .magic_link_rate_trackers
                    .lock()
                    .expect("magic link tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::MAGIC_LINK_MAX_REQUESTS
                            && now - last_failure_micros >= Self::MAGIC_LINK_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::magic_link_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::password_reset_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .password_reset_rate_trackers
                    .lock()
                    .expect("password reset tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::PASSWORD_RESET_MAX_REQUESTS
                            && now - last_failure_micros >= Self::PASSWORD_RESET_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::password_reset_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::registration_email_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .registration_email_rate_trackers
                    .lock()
                    .expect("registration email tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::REGISTRATION_EMAIL_MAX_REQUESTS
                            && now - last_failure_micros >= Self::REGISTRATION_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key =
                            Self::registration_email_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn tracker_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    pub(super) fn check_rate_limit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let key = Self::tracker_key(realm_id, user_id);
        let trackers = self.attempt_trackers.lock().expect("tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < lockout_micros {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub(super) fn record_failed_attempt(&self, realm_id: &RealmId, user_id: &UserId) -> u32 {
        let key = Self::tracker_key(realm_id, user_id);
        let now = self.clock.now().as_micros();
        let mut trackers = self.attempt_trackers.lock().expect("tracker lock");
        let tracker = trackers.entry(key).or_insert(AttemptTracker {
            failed_count: 0,
            last_failure_micros: now,
        });
        tracker.failed_count += 1;
        tracker.last_failure_micros = now;
        let count = tracker.failed_count;
        let last = tracker.last_failure_micros;
        drop(trackers);

        let wal_key = keys::encode_attempt_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(count),
            last_failure_micros: last,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        count
    }

    pub(super) fn clear_attempts(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::tracker_key(realm_id, user_id);
        let mut trackers = self.attempt_trackers.lock().expect("tracker lock");
        trackers.remove(&key);
        drop(trackers);

        let wal_key = keys::encode_attempt_tracker(user_id);
        if let Err(e) = self.storage.delete_node_local(realm_id, &wal_key) {
            tracing::warn!(error = %e, "failed to clear persisted rate-limit tracker");
        }
    }

    pub(super) fn effective_rate_limit(&self, realm_id: &RealmId) -> (u32, i64) {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            let max = realm
                .config()
                .max_failed_logins
                .unwrap_or(self.config.rate_limit.max_failed_attempts);
            let dur = realm
                .config()
                .lockout_duration_micros
                .unwrap_or(self.config.rate_limit.lockout_duration_micros);
            return (max, dur);
        }
        (
            self.config.rate_limit.max_failed_attempts,
            self.config.rate_limit.lockout_duration_micros,
        )
    }

    pub(super) fn ip_login_tracker_key(realm_id: &RealmId, ip: &str) -> String {
        format!(
            "login-ip:{}:{}",
            realm_id.as_uuid(),
            crate::core::rate_limit_key_str(ip)
        )
    }

    pub fn ip_login_retry_after_micros(&self, realm_id: &RealmId, ip: &str) -> i64 {
        if ip.is_empty() {
            return 0;
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let trackers = self
            .ip_login_rate_trackers
            .lock()
            .expect("ip login tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= self.config.rate_limit.ip_max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                let remaining = self.config.rate_limit.ip_window_micros - elapsed;
                if remaining > 0 {
                    return remaining;
                }
            }
        }
        0
    }

    pub(super) fn enforce_ip_login_limit(
        &self,
        realm_id: &RealmId,
        ip: &str,
    ) -> Result<(), IdentityError> {
        if ip.is_empty() {
            return Ok(());
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let trackers = self
            .ip_login_rate_trackers
            .lock()
            .expect("ip login tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= self.config.rate_limit.ip_max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < self.config.rate_limit.ip_window_micros {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub(super) fn track_ip_login_failure(&self, realm_id: &RealmId, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };

        let wal_key = keys::encode_ip_login_tracker(ip);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        if new_count == self.config.rate_limit.ip_max_attempts {
            let ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::IpAttempts {
                    ip,
                    attempt_count: new_count,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::IpLoginLimitExceeded,
                "ip",
                ip,
            )
            .unwrap_or_else(AuditGap::already_failing);
        }
    }
}

impl EmbeddedIdentityEngine {
    pub(super) const MFA_MAX_ATTEMPTS: u32 = 5;
    pub(super) const MFA_LOCKOUT_MICROS: i64 = 5 * 60 * 1_000_000;
    pub(super) const OTP_LOCK_MAP_PRUNE_THRESHOLD: usize = 1024;

    pub(super) const MAGIC_LINK_MAX_REQUESTS: u32 = 3;
    pub(super) const MAGIC_LINK_RATE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;

    pub(super) const PASSWORD_RESET_MAX_REQUESTS: u32 = 3;
    pub(super) const PASSWORD_RESET_RATE_WINDOW_MICROS: i64 = 15 * 60 * 1_000_000;

    pub(super) const REGISTRATION_EMAIL_MAX_REQUESTS: u32 = 3;
    pub(super) const REGISTRATION_IP_MAX_REQUESTS: u32 = 10;
    pub(super) const REGISTRATION_RATE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;
}
