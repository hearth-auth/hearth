use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ExpiringMap, RealmId, UserId};
use crate::identity::types::SessionContext;

use super::{AuditGap, EmbeddedIdentityEngine};

const WINDOW: Duration = Duration::from_secs(600);
pub(super) const RECORDED_PER_WINDOW: u32 = 600;
const REALM_CAPACITY: usize = 10_000;

#[derive(Default)]
struct Window {
    ends_at: i64,
    recorded: u32,
    not_recorded: u64,
}

pub(super) struct FailedSignInBudget {
    realms: Mutex<ExpiringMap<RealmId, Window, i64>>,
}

impl FailedSignInBudget {
    pub(super) fn new() -> Self {
        Self {
            realms: Mutex::new(ExpiringMap::new(REALM_CAPACITY, WINDOW)),
        }
    }

    fn admit(&self, realm_id: &RealmId, now: i64) -> Option<u64> {
        let window_micros = i64::try_from(WINDOW.as_micros()).unwrap_or(i64::MAX);
        let mut realms = self.realms.lock().unwrap_or_else(PoisonError::into_inner);
        let (admitted, exhausted) =
            realms.upsert(realm_id.clone(), now, Window::default, |window| {
                if now >= window.ends_at || window.ends_at - now > window_micros {
                    window.ends_at = now.saturating_add(window_micros);
                    window.recorded = 0;
                }
                let kept_until = window.ends_at.saturating_add(window_micros * 6);
                if window.recorded >= RECORDED_PER_WINDOW {
                    window.not_recorded += 1;
                    return ((None, window.not_recorded == 1), kept_until);
                }
                window.recorded += 1;
                let left_out = std::mem::take(&mut window.not_recorded);
                ((Some(left_out), false), kept_until)
            });
        drop(realms);
        if exhausted {
            tracing::warn!(
                realm = %realm_id,
                limit = RECORDED_PER_WINDOW,
                window_secs = WINDOW.as_secs(),
                "too many failed sign-ins; further ones are counted, not recorded, until the \
                 window ends"
            );
        }
        admitted
    }
}

#[derive(serde::Serialize)]
struct FailedSignIn<'a> {
    method: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_recorded: Option<u64>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn admit_failed_sign_in(&self, realm_id: &RealmId) -> Option<Option<u64>> {
        self.failed_sign_ins
            .admit(realm_id, self.clock.now().as_micros())
            .map(|left_out| (left_out > 0).then_some(left_out))
    }

    pub(super) fn audit_failed_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        method: &str,
        reason: &str,
        ip: Option<&str>,
    ) {
        let Some(not_recorded) = self.admit_failed_sign_in(realm_id) else {
            return;
        };
        let ctx = AuditContext {
            actor: Actor::Anonymous,
            metadata: Some(AuditMetadata::of(&FailedSignIn {
                method,
                reason,
                ip,
                not_recorded,
            })),
        };
        let user = user_id.map(|u| u.as_uuid().to_string());
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::LoginFailed,
            "credential",
            user.as_deref().unwrap_or("unknown"),
        )
        .unwrap_or_else(AuditGap::already_failing);
    }

    pub(super) fn audit_network_refusal(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) {
        self.audit_failed_sign_in(
            realm_id,
            Some(user_id),
            context.sign_in.label().unwrap_or("session"),
            "network_policy",
            context.ip_address.as_deref(),
        );
    }
}
