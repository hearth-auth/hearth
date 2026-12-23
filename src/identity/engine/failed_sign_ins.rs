use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata, CreateAuditEvent};
use crate::core::{ExpiringMap, RealmId, UserId};
use crate::identity::types::SessionContext;
use crate::identity::IdentityError;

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

pub(super) struct SignInBudget {
    what: &'static str,
    realms: Mutex<ExpiringMap<RealmId, Window, i64>>,
}

impl SignInBudget {
    pub(super) fn new(what: &'static str) -> Self {
        Self {
            what,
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
                "too many {}; further ones are counted, not recorded, until the window ends",
                self.what
            );
        }
        admitted
    }
}

#[derive(Clone, Copy)]
pub(super) enum Account<'a> {
    Unknown,
    Claimed(&'a UserId),
    Known(&'a UserId),
}

#[derive(Clone, Copy)]
pub(super) enum Step<'a> {
    First(&'a str),
    Second(&'a str),
}

#[derive(serde::Serialize)]
struct FailedSignIn<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    factor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'static str>,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_recorded: Option<u64>,
}

#[derive(serde::Serialize)]
struct NotRecorded {
    not_recorded: u64,
}

impl IdentityError {
    pub(crate) fn is_refusal(&self) -> bool {
        !matches!(
            self,
            Self::Storage(_)
                | Self::Serialization { .. }
                | Self::Internal { .. }
                | Self::AuditFailure { .. }
        )
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn audit_if_refused(
        &self,
        realm_id: &RealmId,
        account: Account<'_>,
        step: Step<'_>,
        error: &IdentityError,
    ) {
        if error.is_refusal() {
            self.audit_failed_sign_in(realm_id, account, step, "rejected", None);
        }
    }

    pub(super) fn admit_failed_sign_in(&self, realm_id: &RealmId) -> Option<Option<u64>> {
        self.failed_sign_ins
            .admit(realm_id, self.clock.now().as_micros())
            .map(|left_out| (left_out > 0).then_some(left_out))
    }

    pub(super) fn audit_provider_sign_in(&self, event: &CreateAuditEvent) {
        let budget = match event.action {
            AuditAction::SamlLoginInitiated | AuditAction::FederationLoginStarted => {
                &self.begun_sign_ins
            }
            _ => &self.failed_sign_ins,
        };
        let Some(not_recorded) = budget.admit(&event.realm_id, self.clock.now().as_micros()) else {
            return;
        };
        let mut event = event.clone();
        if not_recorded > 0 {
            let left_out = NotRecorded { not_recorded };
            event.metadata = Some(match event.metadata.take() {
                Some(details) => details.with(&left_out),
                None => AuditMetadata::of(&left_out),
            });
        }
        crate::audit::record::record(self.audit.as_ref(), &event);
    }

    pub(super) fn audit_failed_sign_in(
        &self,
        realm_id: &RealmId,
        account: Account<'_>,
        step: Step<'_>,
        reason: &str,
        ip: Option<&str>,
    ) {
        let Some(not_recorded) = self.admit_failed_sign_in(realm_id) else {
            return;
        };
        let (method, factor) = match step {
            Step::First(method) => (Some(method), None),
            Step::Second(factor) => (None, Some(factor)),
        };
        let user = match account {
            Account::Unknown => None,
            Account::Claimed(user) | Account::Known(user) => Some(user.as_uuid().to_string()),
        };
        let ctx = AuditContext {
            actor: Actor::Anonymous,
            metadata: Some(AuditMetadata::of(&FailedSignIn {
                method,
                stage: factor.map(|_| "mfa"),
                factor,
                account: matches!(account, Account::Claimed(_)).then_some("claimed"),
                reason,
                ip,
                not_recorded,
            })),
        };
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
            Account::Known(user_id),
            Step::First(context.sign_in.label().unwrap_or("session")),
            "network_policy",
            context.ip_address.as_deref(),
        );
    }
}
