use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::types::RegistrationPolicy;
use crate::identity::{keys, IdentityEngine};

use super::{AttemptTracker, EmbeddedIdentityEngine, RateTrackerBlob};

impl EmbeddedIdentityEngine {
    pub(super) fn registration_email_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::registration_email_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    pub(super) fn registration_email_tracker_key_hashed(
        realm_id: &RealmId,
        email_hash: &str,
    ) -> String {
        format!("reg-email:{}:{email_hash}", realm_id.as_uuid())
    }

    pub(super) fn check_registration_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        {
            let trackers = self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock");
            if let Some(tracker) = trackers.get(&email_key) {
                if tracker.failed_count >= Self::REGISTRATION_EMAIL_MAX_REQUESTS
                    && now - tracker.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS
                {
                    return Err(IdentityError::RateLimited);
                }
            }
        }

        if let Some(ip) = client_ip {
            let ip_key = crate::core::rate_limit_key_str(ip);
            let trackers = self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock");
            if let Some(tracker) = trackers.get(&ip_key) {
                if tracker.failed_count >= Self::REGISTRATION_IP_MAX_REQUESTS
                    && now - tracker.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS
                {
                    return Err(IdentityError::RateLimited);
                }
            }
        }

        Ok(())
    }

    pub(super) fn record_registration_attempt(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        let new_count = {
            let mut trackers = self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock");
            let tracker = trackers.entry(email_key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_registration_email_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        if let Some(ip) = client_ip {
            let ip_key = crate::core::rate_limit_key_str(ip);
            let mut trackers = self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock");
            let tracker = trackers.entry(ip_key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
        }
    }

    pub(super) fn require_jit_registration_allowed(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();
        match &policy {
            RegistrationPolicy::Open => Ok(()),
            RegistrationPolicy::Disabled => Err(IdentityError::RegistrationDisabled),
            RegistrationPolicy::InviteOnly => Err(IdentityError::RegistrationRequiresInvitation),
            RegistrationPolicy::DomainRestricted(allowed) => {
                let at = email
                    .rfind('@')
                    .ok_or_else(|| IdentityError::InvalidInput {
                        reason: "email must contain '@'".to_string(),
                    })?;
                let domain = &email[at + 1..];
                if allowed.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                    Ok(())
                } else {
                    Err(IdentityError::RegistrationDomainNotAllowed {
                        domain: domain.to_string(),
                    })
                }
            }
        }
    }
}
