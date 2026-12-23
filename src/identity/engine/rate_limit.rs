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

impl AttemptTracker {
    fn from_row(value: &[u8], max_attempts: u32, window_micros: i64, now: i64) -> Option<Self> {
        let (failed_count, last_failure_micros) = parse_blob(value)?;
        let served = now.saturating_sub(last_failure_micros) >= window_micros;
        (failed_count < max_attempts || !served).then_some(Self {
            failed_count,
            last_failure_micros,
        })
    }

    pub(super) fn count_failure(&mut self, max_attempts: u32, lockout_micros: i64, now: i64) {
        let served = now.saturating_sub(self.last_failure_micros) >= lockout_micros;
        if served && self.failed_count >= max_attempts {
            self.failed_count = 0;
        }
        self.failed_count = self.failed_count.saturating_add(1);
        self.last_failure_micros = now;
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct RecentFailures(pub(super) Vec<i64>);

impl RecentFailures {
    pub(super) fn from_row(value: &[u8], max_attempts: u32) -> Option<Self> {
        let blob = serde_json::from_slice::<RateTrackerBlob>(value).ok()?;
        if blob.recent_micros.is_empty() {
            let count = usize::try_from(blob.failed_count.min(u64::from(max_attempts))).ok()?;
            return Some(Self(vec![blob.last_failure_micros; count]));
        }
        Some(Self(blob.recent_micros))
    }

    pub(super) fn last_micros(&self) -> i64 {
        self.0.last().copied().unwrap_or(i64::MIN)
    }

    fn within(&self, window_micros: i64, now: i64) -> &[i64] {
        let old = self
            .0
            .partition_point(|&at| now.saturating_sub(at) >= window_micros);
        &self.0[old..]
    }

    fn record(&mut self, max_attempts: u32, window_micros: i64, now: i64) -> u32 {
        let mut recent = self.within(window_micros, now).to_vec();
        recent.push(now);
        let count = u32::try_from(recent.len()).unwrap_or(u32::MAX);
        let kept = usize::try_from(max_attempts.max(1)).unwrap_or(usize::MAX);
        recent.drain(..recent.len().saturating_sub(kept));
        self.0 = recent;
        count
    }

    pub(super) fn blocked_for_micros(
        &self,
        max_attempts: u32,
        window_micros: i64,
        now: i64,
    ) -> Option<i64> {
        let recent = self.within(window_micros, now);
        let max = usize::try_from(max_attempts).unwrap_or(usize::MAX);
        if recent.len() < max {
            return None;
        }
        let ends = recent.first()?.saturating_add(window_micros);
        Some(ends.saturating_sub(now))
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) recent_micros: Vec<i64>,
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
    Some((
        u32::try_from(blob.failed_count).unwrap_or(u32::MAX),
        blob.last_failure_micros,
    ))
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

pub(super) fn prune_rate_tracker<T>(
    map: &mut HashMap<String, T>,
    last_micros: impl Fn(&T) -> i64,
    cutoff_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|_, t| last_micros(t) >= cutoff_micros);
    before.saturating_sub(map.len() as u64)
}

impl EmbeddedIdentityEngine {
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
            self.restore_realm_attempt_trackers(realm.id(), now);
        }
        Ok(())
    }

    fn restore_realm_attempt_trackers(&self, realm_id: &RealmId, now: i64) {
        let user_key = |key: fn(&RealmId, &UserId) -> String| {
            move |suffix: &str| {
                let uuid = uuid::Uuid::parse_str(suffix).ok()?;
                Some(key(realm_id, &UserId::new(uuid)))
            }
        };

        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        self.restore_tracker_rows(
            realm_id,
            &keys::attempt_tracker_scan_prefix(),
            &mut self.attempt_trackers.lock().expect("tracker lock"),
            |row| AttemptTracker::from_row(row, max_attempts, lockout_micros, now),
            user_key(Self::tracker_key),
        );

        let rate_limit = &self.config.rate_limit;
        self.restore_tracker_rows(
            realm_id,
            &keys::ip_login_tracker_scan_prefix(),
            &mut self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock"),
            |row| RecentFailures::from_row(row, rate_limit.ip_max_attempts),
            |ip| Some(Self::ip_login_tracker_key(realm_id, ip)),
        );

        self.restore_tracker_rows(
            realm_id,
            &keys::mfa_tracker_scan_prefix(),
            &mut self.mfa_attempt_trackers.lock().expect("mfa tracker lock"),
            |row| {
                let (max, window) = (Self::MFA_MAX_ATTEMPTS, Self::MFA_LOCKOUT_MICROS);
                AttemptTracker::from_row(row, max, window, now)
            },
            user_key(Self::mfa_tracker_key),
        );

        self.restore_tracker_rows(
            realm_id,
            &keys::magic_link_rl_scan_prefix(),
            &mut self
                .magic_link_rate_trackers
                .lock()
                .expect("magic link tracker lock"),
            |row| {
                AttemptTracker::from_row(
                    row,
                    Self::MAGIC_LINK_MAX_REQUESTS,
                    Self::MAGIC_LINK_RATE_WINDOW_MICROS,
                    now,
                )
            },
            |email_hash| Some(Self::magic_link_tracker_key_hashed(realm_id, email_hash)),
        );

        self.restore_tracker_rows(
            realm_id,
            &keys::password_reset_rl_scan_prefix(),
            &mut self
                .password_reset_rate_trackers
                .lock()
                .expect("password reset tracker lock"),
            |row| {
                AttemptTracker::from_row(
                    row,
                    Self::PASSWORD_RESET_MAX_REQUESTS,
                    Self::PASSWORD_RESET_RATE_WINDOW_MICROS,
                    now,
                )
            },
            |email_hash| {
                Some(Self::password_reset_tracker_key_hashed(
                    realm_id, email_hash,
                ))
            },
        );

        self.restore_tracker_rows(
            realm_id,
            &keys::registration_email_rl_scan_prefix(),
            &mut self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock"),
            |row| {
                AttemptTracker::from_row(
                    row,
                    Self::REGISTRATION_EMAIL_MAX_REQUESTS,
                    Self::REGISTRATION_RATE_WINDOW_MICROS,
                    now,
                )
            },
            |email_hash| {
                Some(Self::registration_email_tracker_key_hashed(
                    realm_id, email_hash,
                ))
            },
        );
    }

    fn restore_tracker_rows<T>(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        map: &mut HashMap<String, T>,
        parse: impl Fn(&[u8]) -> Option<T>,
        mem_key: impl Fn(&str) -> Option<String>,
    ) {
        let end = keys::prefix_end(prefix);
        let Ok(entries) = self.storage.scan(realm_id, prefix, &end) else {
            return;
        };
        for entry in entries {
            let Some(tracker) = parse(&entry.value) else {
                continue;
            };
            if entry.key.len() <= prefix.len() {
                continue;
            }
            let Ok(suffix) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                continue;
            };
            let Some(mem_key) = mem_key(suffix) else {
                continue;
            };
            map.insert(mem_key, tracker);
        }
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
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let key = Self::tracker_key(realm_id, user_id);
        let now = self.clock.now().as_micros();
        let mut trackers = self.attempt_trackers.lock().expect("tracker lock");
        let tracker = trackers.entry(key).or_insert(AttemptTracker {
            failed_count: 0,
            last_failure_micros: now,
        });
        tracker.count_failure(max_attempts, lockout_micros, now);
        let count = tracker.failed_count;
        drop(trackers);

        let wal_key = keys::encode_attempt_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(count),
            last_failure_micros: now,
            recent_micros: Vec::new(),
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
        let limit = &self.config.rate_limit;
        let now = self.clock.now().as_micros();
        trackers
            .get(&key)
            .and_then(|t| t.blocked_for_micros(limit.ip_max_attempts, limit.ip_window_micros, now))
            .unwrap_or(0)
    }

    pub(super) fn enforce_ip_login_limit(
        &self,
        realm_id: &RealmId,
        ip: &str,
    ) -> Result<(), IdentityError> {
        if self.ip_login_retry_after_micros(realm_id, ip) > 0 {
            return Err(IdentityError::RateLimited);
        }
        Ok(())
    }

    pub(super) fn track_ip_login_failure(&self, realm_id: &RealmId, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let now = self.clock.now().as_micros();
        let limit = &self.config.rate_limit;
        let (new_count, recent_micros) = {
            let mut trackers = self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock");
            let failures = trackers.entry(key).or_default();
            let count = failures.record(limit.ip_max_attempts, limit.ip_window_micros, now);
            (count, failures.0.clone())
        };

        let wal_key = keys::encode_ip_login_tracker(ip);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
            recent_micros,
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
