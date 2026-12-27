use crate::core::LockUnpoisoned;
use std::sync::Mutex;
use std::time::Duration;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata, CreateAuditEvent};
use crate::core::{ExpiringMap, RealmId, SessionId, UserId};
use crate::identity::prelude::*;
use crate::identity::types::Session;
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
        let mut realms = self.realms.lock_unpoisoned();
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
    Unnamed,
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
    session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_recorded: Option<u64>,
}

#[derive(Clone, Copy)]
struct Refusal<'a> {
    reason: &'a str,
    session: Option<&'a SessionId>,
    ip: Option<&'a str>,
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
        crate::metrics::metrics().count_sign_in(realm_id, "failure");
        self.failed_sign_ins
            .admit(realm_id, self.clock.now().as_micros())
            .map(|left_out| (left_out > 0).then_some(left_out))
    }

    pub(super) fn audit_provider_sign_in(&self, event: &CreateAuditEvent) {
        let admitted = match event.action {
            AuditAction::SamlLoginInitiated | AuditAction::FederationLoginStarted => self
                .begun_sign_ins
                .admit(&event.realm_id, self.clock.now().as_micros())
                .map(|left_out| (left_out > 0).then_some(left_out)),
            _ => self.admit_failed_sign_in(&event.realm_id),
        };
        let Some(not_recorded) = admitted else {
            return;
        };
        let mut event = event.clone();
        if let Some(not_recorded) = not_recorded {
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
        if let Some(not_recorded) = self.admit_failed_sign_in(realm_id) {
            let refusal = Refusal {
                reason,
                session: None,
                ip,
                not_recorded,
            };
            self.record_failed_sign_in(realm_id, account, step, refusal);
        }
    }

    pub(super) fn audit_network_refusal(
        &self,
        realm_id: &RealmId,
        account: Account<'_>,
        step: Step<'_>,
        session: Option<&SessionId>,
        address: Option<&str>,
    ) {
        if session.is_none() {
            crate::metrics::metrics().count_sign_in(realm_id, "failure");
        }
        let now = self.clock.now().as_micros();
        if let Some(left_out) = self.network_refusals.admit(realm_id, now) {
            let refusal = Refusal {
                reason: "network_policy",
                session,
                ip: address,
                not_recorded: (left_out > 0).then_some(left_out),
            };
            self.record_failed_sign_in(realm_id, account, step, refusal);
        }
    }

    fn record_failed_sign_in(
        &self,
        realm_id: &RealmId,
        account: Account<'_>,
        step: Step<'_>,
        refusal: Refusal<'_>,
    ) {
        let Refusal {
            reason,
            session,
            ip,
            not_recorded,
        } = refusal;
        let (method, factor) = match step {
            Step::Unnamed => (None, None),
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
                session: session.map(|id| id.as_uuid().to_string()),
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

    pub(super) fn network_list_refuses(
        &self,
        realm_id: &RealmId,
        address: Option<&str>,
    ) -> Result<bool, IdentityError> {
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(false);
        };
        let address = address.and_then(|text| text.parse().ok());
        Ok(realm
            .config()
            .cidr_policy
            .as_ref()
            .is_some_and(|policy| crate::abuse::runtime::cidr_policy_denies(policy, address)))
    }

    pub(super) fn end_session_on_refused_network(
        &self,
        realm_id: &RealmId,
        session: &Session,
        address: Option<&str>,
    ) -> Result<(), IdentityError> {
        if session.is_revoked() || !self.network_list_refuses(realm_id, address)? {
            return Ok(());
        }
        let method = session.sign_in().label().unwrap_or("session");
        self.audit_network_refusal(
            realm_id,
            Account::Known(session.user_id()),
            Step::First(method),
            Some(session.id()),
            address,
        );
        self.end_refused_session(realm_id, session.id());
        Err(IdentityError::Unauthorized)
    }
}
