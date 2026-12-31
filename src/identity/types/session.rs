use serde::{Deserialize, Serialize};

use crate::core::{IdpId, RealmId, SessionId, Timestamp, UserId};
use crate::identity::types::RealmConfig;

const SECOND: i64 = 1_000_000;
const USE_RECORDED_EVERY: i64 = 60 * SECOND;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionOrigin {
    #[default]
    SignIn,
    App {
        browser: Option<SessionId>,
    },
    OperatorToken,
    SignInAgain {
        browser: SessionId,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionLimits {
    ttl: Option<i64>,
    idle: Option<i64>,
    absolute: Option<i64>,
}

impl SessionLimits {
    pub(crate) fn of(config: &RealmConfig) -> Self {
        let micros = |secs: Option<u32>| secs.map(|s| i64::from(s) * SECOND);
        Self {
            ttl: config.session_ttl_micros.filter(|ttl| *ttl > 0),
            idle: micros(config.idle_timeout_secs),
            absolute: micros(config.absolute_timeout_secs),
        }
    }

    pub(crate) fn ttl_or(self, default: i64) -> i64 {
        self.ttl.unwrap_or(default)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MfaProof {
    #[default]
    None,
    Proved,
    ProvedWebAuthn,
    PasskeyPossession,
    EmailOtp,
}

impl MfaProof {
    pub fn satisfies_mfa_required(self) -> bool {
        matches!(self, Self::Proved | Self::ProvedWebAuthn)
    }

    pub fn satisfies_webauthn_required(self) -> bool {
        matches!(self, Self::ProvedWebAuthn)
    }

    #[must_use]
    pub fn with_proved_second_factor(self) -> Self {
        match self {
            Self::ProvedWebAuthn => Self::ProvedWebAuthn,
            Self::None | Self::Proved | Self::PasskeyPossession | Self::EmailOtp => Self::Proved,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredSignInMethod", into = "StoredSignInMethod")]
pub enum SignInMethod {
    #[default]
    Unknown,
    Password,
    Passkey,
    Inbox,
    Federated,
    FederatedBy(ProviderSignIn),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderSignIn {
    connector: uuid::Uuid,
    until: Option<Timestamp>,
    authenticated_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum StoredSignInMethod {
    Unknown,
    Password,
    Passkey,
    Inbox,
    Federated,
    FederatedBy {
        connector: uuid::Uuid,
        until: Option<Timestamp>,
    },
    FederatedAt {
        connector: uuid::Uuid,
        until: Option<Timestamp>,
        authenticated_at: Timestamp,
    },
}

impl From<StoredSignInMethod> for SignInMethod {
    fn from(stored: StoredSignInMethod) -> Self {
        let by = |connector, until, authenticated_at| {
            Self::FederatedBy(ProviderSignIn {
                connector,
                until,
                authenticated_at,
            })
        };
        match stored {
            StoredSignInMethod::Unknown => Self::Unknown,
            StoredSignInMethod::Password => Self::Password,
            StoredSignInMethod::Passkey => Self::Passkey,
            StoredSignInMethod::Inbox => Self::Inbox,
            StoredSignInMethod::Federated => Self::Federated,
            StoredSignInMethod::FederatedBy { connector, until } => by(connector, until, None),
            StoredSignInMethod::FederatedAt {
                connector,
                until,
                authenticated_at,
            } => by(connector, until, Some(authenticated_at)),
        }
    }
}

impl From<SignInMethod> for StoredSignInMethod {
    fn from(method: SignInMethod) -> Self {
        match method {
            SignInMethod::Unknown => Self::Unknown,
            SignInMethod::Password => Self::Password,
            SignInMethod::Passkey => Self::Passkey,
            SignInMethod::Inbox => Self::Inbox,
            SignInMethod::Federated => Self::Federated,
            SignInMethod::FederatedBy(ProviderSignIn {
                connector,
                until,
                authenticated_at,
            }) => match authenticated_at {
                None => Self::FederatedBy { connector, until },
                Some(authenticated_at) => Self::FederatedAt {
                    connector,
                    until,
                    authenticated_at,
                },
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthTime {
    #[default]
    AtSignIn,
    AtProvider(Timestamp),
    Unknown,
}

impl AuthTime {
    #[must_use]
    pub fn known(self, signed_in_at: Option<Timestamp>) -> Option<Timestamp> {
        match self {
            Self::AtSignIn => signed_in_at,
            Self::AtProvider(at) => Some(at),
            Self::Unknown => None,
        }
    }
}

impl ProviderSignIn {
    #[must_use]
    pub fn new(connector: &IdpId, until: Option<Timestamp>) -> Self {
        Self {
            connector: *connector.as_uuid(),
            until,
            authenticated_at: None,
        }
    }

    #[must_use]
    pub fn authenticated(self, authenticated_at: Option<Timestamp>) -> Self {
        Self {
            authenticated_at,
            ..self
        }
    }

    #[must_use]
    pub fn authenticated_at(&self) -> Option<Timestamp> {
        self.authenticated_at
    }

    #[must_use]
    pub fn connector(&self) -> IdpId {
        IdpId::new(self.connector)
    }

    #[must_use]
    pub fn until(&self) -> Option<Timestamp> {
        self.until
    }
}

impl SignInMethod {
    #[must_use]
    pub fn auth_time(self) -> AuthTime {
        match self {
            Self::FederatedBy(provider) => provider
                .authenticated_at
                .map_or(AuthTime::Unknown, AuthTime::AtProvider),
            Self::Federated => AuthTime::Unknown,
            Self::Unknown | Self::Password | Self::Passkey | Self::Inbox => AuthTime::AtSignIn,
        }
    }

    #[must_use]
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Password => Some("password"),
            Self::Passkey => Some("passkey"),
            Self::Inbox => Some("email"),
            Self::Federated | Self::FederatedBy(_) => Some("federation"),
        }
    }

    #[must_use]
    pub fn amr_values(self, proof: MfaProof) -> Vec<String> {
        let mut values: Vec<&str> = Vec::new();
        match self {
            Self::Password => values.push("pwd"),
            Self::Passkey => values.extend(["hwk", "user"]),
            Self::Unknown | Self::Inbox | Self::Federated | Self::FederatedBy(_) => {}
        }
        match proof {
            MfaProof::Proved => values.push("otp"),
            MfaProof::ProvedWebAuthn | MfaProof::PasskeyPossession => {
                values.extend(["hwk", "user"]);
            }
            MfaProof::None | MfaProof::EmailOtp => {}
        }
        if proof.satisfies_mfa_required() {
            values.push("mfa");
        }
        values.sort_unstable();
        values.dedup();
        values.into_iter().map(str::to_string).collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SessionContext {
    pub limit_address: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent_raw: Option<String>,
    pub device_label: Option<String>,
    pub mfa_proof: MfaProof,
    pub sign_in: SignInMethod,
    pub replaces: Option<(SessionId, RealmId)>,
}

impl SessionContext {
    #[must_use]
    pub fn second_factor_label(&self) -> Option<&'static str> {
        if self.sign_in == SignInMethod::Passkey {
            return None;
        }
        match self.mfa_proof {
            MfaProof::None => None,
            MfaProof::Proved => Some("verified"),
            MfaProof::ProvedWebAuthn | MfaProof::PasskeyPossession => Some("passkey"),
            MfaProof::EmailOtp => Some("email_code"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    id: SessionId,
    user_id: UserId,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_refreshed_at: Timestamp,
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_agent_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) idle_deadline: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) absolute_deadline: Option<Timestamp>,
    #[serde(default)]
    mfa_proof: MfaProof,
    #[serde(default)]
    sign_in: SignInMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_in_at: Option<Timestamp>,
    #[serde(default)]
    origin: SessionOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<Timestamp>,
    #[serde(default)]
    app_auth_time: AuthTime,
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        user_id: UserId,
        created_at: Timestamp,
        expires_at: Timestamp,
        context: &SessionContext,
        limits: SessionLimits,
        origin: SessionOrigin,
    ) -> Self {
        let idle_deadline = limits.idle.map(|idle| created_at.add_micros(idle));
        let absolute_deadline = limits
            .absolute
            .map(|absolute| created_at.add_micros(absolute));
        Self {
            id,
            user_id,
            created_at,
            expires_at,
            last_refreshed_at: created_at,
            revoked: false,
            ip_address: context.ip_address.clone(),
            user_agent_raw: context.user_agent_raw.clone(),
            device_label: context.device_label.clone(),
            idle_deadline,
            absolute_deadline,
            mfa_proof: context.mfa_proof,
            sign_in: context.sign_in,
            signed_in_at: Some(created_at),
            origin,
            last_used_at: None,
            app_auth_time: AuthTime::AtSignIn,
        }
    }

    fn last_used_at(&self) -> Timestamp {
        self.last_used_at.unwrap_or(self.last_refreshed_at)
    }

    pub(crate) fn is_app(&self) -> bool {
        matches!(self.origin, SessionOrigin::App { .. })
    }

    pub(crate) fn is_sign_in(&self) -> bool {
        matches!(
            self.origin,
            SessionOrigin::SignIn | SessionOrigin::SignInAgain { .. }
        )
    }

    pub(crate) fn browser(&self) -> &SessionId {
        match &self.origin {
            SessionOrigin::App {
                browser: Some(browser),
                ..
            }
            | SessionOrigin::SignInAgain { browser } => browser,
            _ => &self.id,
        }
    }

    fn provider_ends_it_at(&self) -> Option<Timestamp> {
        match self.sign_in {
            SignInMethod::FederatedBy(provider) => provider.until,
            _ => None,
        }
    }

    fn limited_since(&self) -> Timestamp {
        self.signed_in_at.unwrap_or(self.created_at)
    }

    #[must_use]
    pub(crate) fn with_sign_in_time(mut self, signed_in_at: Option<Timestamp>) -> Self {
        let counted_from = self.limited_since();
        self.signed_in_at = signed_in_at;
        let shift = self.limited_since().as_micros() - counted_from.as_micros();
        self.absolute_deadline = self
            .absolute_deadline
            .map(|deadline| deadline.add_micros(shift));
        self
    }

    #[must_use]
    pub(crate) fn with_auth_time(mut self, auth_time: AuthTime) -> Self {
        self.app_auth_time = auth_time;
        self
    }

    pub fn auth_time(&self) -> AuthTime {
        match self.sign_in.auth_time() {
            AuthTime::AtSignIn => self.app_auth_time,
            of_provider => of_provider,
        }
    }

    pub fn signed_in_at(&self) -> Option<Timestamp> {
        self.signed_in_at
    }

    pub fn mfa_proof(&self) -> MfaProof {
        self.mfa_proof
    }

    pub(crate) fn record_mailed_code(&mut self) {
        if self.mfa_proof == MfaProof::None {
            self.mfa_proof = MfaProof::EmailOtp;
        }
    }

    pub fn sign_in(&self) -> SignInMethod {
        self.sign_in
    }

    pub fn id(&self) -> &SessionId {
        &self.id
    }

    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    pub(crate) fn remaining_secs(&self, now: Timestamp, limits: SessionLimits) -> i64 {
        let absolute = limits
            .absolute
            .filter(|_| self.origin != SessionOrigin::OperatorToken)
            .map(|limit| self.limited_since().add_micros(limit));
        let ends_at = [
            self.idle_deadline,
            self.absolute_deadline,
            absolute,
            self.provider_ends_it_at(),
        ]
        .into_iter()
        .flatten()
        .fold(self.expires_at, Timestamp::min);
        (ends_at.as_micros().saturating_sub(now.as_micros()) / 1_000_000).max(1)
    }

    pub fn last_refreshed_at(&self) -> Timestamp {
        self.last_refreshed_at
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub(crate) fn is_valid(&self, now: Timestamp) -> bool {
        !self.revoked && now < self.expires_at
    }

    pub(crate) fn revoke(&mut self) {
        self.revoked = true;
    }

    pub(crate) fn is_live(&self, now: Timestamp, limits: SessionLimits) -> bool {
        self.is_valid(now)
            && self.limit_reached(now, limits).is_none()
            && !self.lifetime_was_lowered_past(now, limits)
    }

    fn lifetime_was_lowered_past(&self, now: Timestamp, limits: SessionLimits) -> bool {
        self.origin != SessionOrigin::OperatorToken
            && limits
                .ttl
                .is_some_and(|ttl| now >= self.last_refreshed_at.add_micros(ttl))
    }

    pub(crate) fn refresh(&mut self, now: Timestamp, limits: SessionLimits, default_ttl: i64) {
        self.record_use(now, limits);
        self.expires_at = now.add_micros(limits.ttl_or(default_ttl));
        self.last_refreshed_at = now;
    }

    pub(crate) fn record_use(&mut self, now: Timestamp, limits: SessionLimits) {
        let window = limits.idle.or_else(|| self.idle_window());
        self.idle_deadline = window.map(|idle| now.add_micros(idle));
        self.last_used_at = Some(now);
    }

    pub(crate) fn use_is_worth_recording(&self, now: Timestamp) -> bool {
        let every = self
            .idle_window()
            .map_or(USE_RECORDED_EVERY, |idle| USE_RECORDED_EVERY.min(idle / 10));
        now >= self.last_used_at().add_micros(every)
    }

    fn idle_window(&self) -> Option<i64> {
        self.idle_deadline
            .map(|deadline| deadline.as_micros() - self.last_used_at().as_micros())
    }

    pub(crate) fn limit_reached(
        &self,
        now: Timestamp,
        limits: SessionLimits,
    ) -> Option<&'static str> {
        let past = |own: Option<Timestamp>, since: Timestamp, limit: Option<i64>| {
            own.is_some_and(|deadline| now >= deadline)
                || limit.is_some_and(|limit| {
                    self.origin != SessionOrigin::OperatorToken && now >= since.add_micros(limit)
                })
        };
        if past(self.idle_deadline, self.last_used_at(), limits.idle) {
            return Some("idle_timeout");
        }
        if past(
            self.absolute_deadline,
            self.limited_since(),
            limits.absolute,
        ) || self.provider_ends_it_at().is_some_and(|end| now >= end)
        {
            return Some("absolute_timeout");
        }
        None
    }

    pub fn ip_address(&self) -> Option<&str> {
        self.ip_address.as_deref()
    }

    pub fn user_agent_raw(&self) -> Option<&str> {
        self.user_agent_raw.as_deref()
    }

    #[must_use]
    pub fn is_of_a_token_made_on_the_server(&self) -> bool {
        let made_by = crate::identity::OperatorTokenIssuer::HostCli.issued_via();
        self.origin == SessionOrigin::OperatorToken && self.user_agent_raw() == Some(made_by)
    }

    pub fn device_label(&self) -> Option<&str> {
        self.device_label.as_deref()
    }

    pub(crate) fn to_storage_record(&self) -> SessionStorageRecord {
        SessionStorageRecord {
            id: self.id.clone(),
            user_id: self.user_id.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            last_refreshed_at: self.last_refreshed_at,
            revoked: self.revoked,
            ip_address: self.ip_address.clone(),
            user_agent_raw: self.user_agent_raw.clone(),
            device_label: self.device_label.clone(),
            idle_deadline: self.idle_deadline,
            absolute_deadline: self.absolute_deadline,
            mfa_proof: self.mfa_proof,
            sign_in: self.sign_in,
            signed_in_at: self.signed_in_at,
            origin: self.origin.clone(),
            last_used_at: self.last_used_at,
            app_auth_time: self.app_auth_time,
        }
    }

    pub(crate) fn from_storage_record(r: SessionStorageRecord) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_refreshed_at: r.last_refreshed_at,
            revoked: r.revoked,
            ip_address: r.ip_address,
            user_agent_raw: r.user_agent_raw,
            device_label: r.device_label,
            idle_deadline: r.idle_deadline,
            absolute_deadline: r.absolute_deadline,
            mfa_proof: r.mfa_proof,
            sign_in: r.sign_in,
            signed_in_at: r.signed_in_at,
            origin: r.origin,
            last_used_at: r.last_used_at,
            app_auth_time: r.app_auth_time,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SessionStorageRecord {
    pub(crate) id: SessionId,
    pub(crate) user_id: UserId,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) last_refreshed_at: Timestamp,
    pub(crate) revoked: bool,
    pub(crate) ip_address: Option<String>,
    pub(crate) user_agent_raw: Option<String>,
    pub(crate) device_label: Option<String>,
    pub(crate) idle_deadline: Option<Timestamp>,
    pub(crate) absolute_deadline: Option<Timestamp>,
    pub(crate) mfa_proof: MfaProof,
    pub(crate) sign_in: SignInMethod,
    pub(crate) signed_in_at: Option<Timestamp>,
    pub(crate) origin: SessionOrigin,
    pub(crate) last_used_at: Option<Timestamp>,
    pub(crate) app_auth_time: AuthTime,
}

const NO_AUTH_TIME: u8 = 0;

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct PreOriginSessionStorageRecord {
    id: SessionId,
    user_id: UserId,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_refreshed_at: Timestamp,
    revoked: bool,
    ip_address: Option<String>,
    user_agent_raw: Option<String>,
    device_label: Option<String>,
    idle_deadline: Option<Timestamp>,
    absolute_deadline: Option<Timestamp>,
    mfa_proof: MfaProof,
    sign_in: SignInMethod,
    signed_in_at: Option<Timestamp>,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct PreSignInTimeSessionStorageRecord {
    id: SessionId,
    user_id: UserId,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_refreshed_at: Timestamp,
    revoked: bool,
    ip_address: Option<String>,
    user_agent_raw: Option<String>,
    device_label: Option<String>,
    idle_deadline: Option<Timestamp>,
    absolute_deadline: Option<Timestamp>,
    mfa_proof: MfaProof,
    sign_in: SignInMethod,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct PreSignInSessionStorageRecord {
    id: SessionId,
    user_id: UserId,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_refreshed_at: Timestamp,
    revoked: bool,
    ip_address: Option<String>,
    user_agent_raw: Option<String>,
    device_label: Option<String>,
    idle_deadline: Option<Timestamp>,
    absolute_deadline: Option<Timestamp>,
    mfa_proof: MfaProof,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct LegacySessionStorageRecord {
    id: SessionId,
    user_id: UserId,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_refreshed_at: Timestamp,
    revoked: bool,
    ip_address: Option<String>,
    user_agent_raw: Option<String>,
    device_label: Option<String>,
    idle_deadline: Option<Timestamp>,
    absolute_deadline: Option<Timestamp>,
}

pub(crate) fn decode_session_record(bytes: &[u8]) -> Result<SessionStorageRecord, String> {
    let current_err = match crate::codec::decode::<SessionStorageRecord>(bytes) {
        Ok(record) => return Ok(record),
        Err(e) => e,
    };
    if let Ok(record) =
        crate::codec::decode::<SessionStorageRecord>(&[bytes, &[NO_AUTH_TIME]].concat())
    {
        return Ok(record);
    }
    if let Ok(r) = crate::codec::decode::<PreOriginSessionStorageRecord>(bytes) {
        return Ok(SessionStorageRecord {
            id: r.id,
            user_id: r.user_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_refreshed_at: r.last_refreshed_at,
            revoked: r.revoked,
            ip_address: r.ip_address,
            user_agent_raw: r.user_agent_raw,
            device_label: r.device_label,
            idle_deadline: r.idle_deadline,
            absolute_deadline: r.absolute_deadline,
            mfa_proof: r.mfa_proof,
            sign_in: r.sign_in,
            signed_in_at: r.signed_in_at,
            origin: SessionOrigin::SignIn,
            last_used_at: None,
            app_auth_time: AuthTime::AtSignIn,
        });
    }
    if let Ok(r) = crate::codec::decode::<PreSignInTimeSessionStorageRecord>(bytes) {
        return Ok(SessionStorageRecord {
            id: r.id,
            user_id: r.user_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_refreshed_at: r.last_refreshed_at,
            revoked: r.revoked,
            ip_address: r.ip_address,
            user_agent_raw: r.user_agent_raw,
            device_label: r.device_label,
            idle_deadline: r.idle_deadline,
            absolute_deadline: r.absolute_deadline,
            mfa_proof: r.mfa_proof,
            sign_in: r.sign_in,
            signed_in_at: None,
            origin: SessionOrigin::SignIn,
            last_used_at: None,
            app_auth_time: AuthTime::AtSignIn,
        });
    }
    if let Ok(r) = crate::codec::decode::<PreSignInSessionStorageRecord>(bytes) {
        return Ok(SessionStorageRecord {
            id: r.id,
            user_id: r.user_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_refreshed_at: r.last_refreshed_at,
            revoked: r.revoked,
            ip_address: r.ip_address,
            user_agent_raw: r.user_agent_raw,
            device_label: r.device_label,
            idle_deadline: r.idle_deadline,
            absolute_deadline: r.absolute_deadline,
            mfa_proof: r.mfa_proof,
            sign_in: SignInMethod::Unknown,
            signed_in_at: None,
            origin: SessionOrigin::SignIn,
            last_used_at: None,
            app_auth_time: AuthTime::AtSignIn,
        });
    }
    crate::codec::decode::<LegacySessionStorageRecord>(bytes)
        .map(|r| SessionStorageRecord {
            id: r.id,
            user_id: r.user_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_refreshed_at: r.last_refreshed_at,
            revoked: r.revoked,
            ip_address: r.ip_address,
            user_agent_raw: r.user_agent_raw,
            device_label: r.device_label,
            idle_deadline: r.idle_deadline,
            absolute_deadline: r.absolute_deadline,
            mfa_proof: MfaProof::None,
            sign_in: SignInMethod::Unknown,
            signed_in_at: None,
            origin: SessionOrigin::SignIn,
            last_used_at: None,
            app_auth_time: AuthTime::AtSignIn,
        })
        .map_err(|_| current_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{SessionId, UserId};
    use proptest::prelude::*;
    use uuid::Uuid;

    fn arb_uuid() -> impl Strategy<Value = Uuid> {
        any::<[u8; 16]>().prop_map(Uuid::from_bytes)
    }

    fn arb_timestamp() -> impl Strategy<Value = Timestamp> {
        any::<i64>().prop_map(Timestamp::from_micros)
    }

    fn arb_mfa_proof() -> impl Strategy<Value = MfaProof> {
        prop_oneof![
            Just(MfaProof::None),
            Just(MfaProof::Proved),
            Just(MfaProof::ProvedWebAuthn),
            Just(MfaProof::PasskeyPossession),
        ]
    }

    fn arb_sign_in() -> impl Strategy<Value = SignInMethod> {
        prop_oneof![
            Just(SignInMethod::Unknown),
            Just(SignInMethod::Password),
            Just(SignInMethod::Passkey),
            Just(SignInMethod::Inbox),
            Just(SignInMethod::Federated),
        ]
    }

    fn arb_origin() -> impl Strategy<Value = SessionOrigin> {
        prop_oneof![
            Just(SessionOrigin::SignIn),
            Just(SessionOrigin::OperatorToken),
            proptest::option::of(arb_uuid()).prop_map(|browser| SessionOrigin::App {
                browser: browser.map(SessionId::new),
            }),
        ]
    }

    fn arb_session_storage_record() -> impl Strategy<Value = SessionStorageRecord> {
        (
            (
                arb_uuid(),
                arb_uuid(),
                arb_timestamp(),
                arb_timestamp(),
                arb_timestamp(),
                any::<bool>(),
                proptest::option::of(".*"),
                proptest::option::of(".*"),
                proptest::option::of(".*"),
                proptest::option::of(arb_timestamp()),
                proptest::option::of(arb_timestamp()),
            ),
            arb_mfa_proof(),
            arb_sign_in(),
            proptest::option::of(arb_timestamp()),
            arb_origin(),
            proptest::option::of(arb_timestamp()),
        )
            .prop_map(
                |(
                    (
                        session_uuid,
                        user_uuid,
                        created_at,
                        expires_at,
                        last_refreshed_at,
                        revoked,
                        ip_address,
                        user_agent_raw,
                        device_label,
                        idle_deadline,
                        absolute_deadline,
                    ),
                    mfa_proof,
                    sign_in,
                    signed_in_at,
                    origin,
                    last_used_at,
                )| SessionStorageRecord {
                    id: SessionId::new(session_uuid),
                    user_id: UserId::new(user_uuid),
                    created_at,
                    expires_at,
                    last_refreshed_at,
                    revoked,
                    ip_address,
                    user_agent_raw,
                    device_label,
                    idle_deadline,
                    absolute_deadline,
                    mfa_proof,
                    sign_in,
                    signed_in_at,
                    origin,
                    last_used_at,
                    app_auth_time: AuthTime::default(),
                },
            )
    }

    proptest! {
        #[test]
        fn session_storage_record_roundtrip(rec in arb_session_storage_record()) {
            let bytes = crate::codec::encode(&rec).expect("encode");
            let decoded: SessionStorageRecord = crate::codec::decode(&bytes).expect("decode");
            prop_assert_eq!(rec, decoded);
        }

        #[test]
        fn session_record_decoder_reads_the_current_layout(rec in arb_session_storage_record()) {
            let bytes = crate::codec::encode(&rec).expect("encode");
            let decoded = decode_session_record(&bytes).expect("decode");
            prop_assert_eq!(rec, decoded);
        }
    }

    fn started_at(start: i64, idle: Option<i64>) -> Session {
        let start = Timestamp::from_micros(start);
        Session::new(
            SessionId::new(Uuid::new_v4()),
            UserId::new(Uuid::new_v4()),
            start,
            start.add_micros(1_000 * SECOND),
            &SessionContext::default(),
            SessionLimits {
                idle,
                ..SessionLimits::default()
            },
            SessionOrigin::SignIn,
        )
    }

    #[test]
    fn a_use_is_recorded_each_minute_or_ten_times_in_a_shorter_idle_window() {
        let start = 7 * SECOND;
        for (idle, every) in [
            (None, 60 * SECOND),
            (Some(3_600 * SECOND), 60 * SECOND),
            (Some(300 * SECOND), 30 * SECOND),
        ] {
            let mut session = started_at(start, idle);
            for used_at in [start, start + every] {
                let due = Timestamp::from_micros(used_at + every);
                assert!(
                    !session.use_is_worth_recording(due.add_micros(-1)),
                    "idle {idle:?}: too early at {used_at}"
                );
                assert!(
                    session.use_is_worth_recording(due),
                    "idle {idle:?}: due at {used_at}"
                );
                session.record_use(due, SessionLimits::default());
                assert_eq!(
                    session.idle_deadline,
                    idle.map(|idle| due.add_micros(idle)),
                    "a use moves the end of the idle window"
                );
            }
        }
    }

    #[test]
    fn a_session_tells_when_its_user_signed_in() {
        let session = started_at(5, None);
        assert_eq!(session.signed_in_at(), Some(Timestamp::from_micros(5)));
        let earlier = Some(Timestamp::from_micros(3));
        let session = session.with_sign_in_time(earlier);
        assert_eq!(session.signed_in_at(), earlier);
    }

    #[test]
    fn a_record_from_before_the_provider_told_its_time_is_still_read() {
        #[derive(Serialize)]
        enum Before {
            _Unknown,
            _Password,
            _Passkey,
            _Inbox,
            _Federated,
            FederatedBy(Uuid, Option<Timestamp>),
        }
        let connector = IdpId::generate();
        let until = Some(Timestamp::from_micros(9));
        let provider = ProviderSignIn::new(&connector, until);
        let old = crate::codec::encode(&Before::FederatedBy(*connector.as_uuid(), until));
        assert_eq!(
            crate::codec::decode::<SignInMethod>(&old.expect("encode")).expect("decode"),
            SignInMethod::FederatedBy(provider)
        );

        for at in [None, Some(Timestamp::from_micros(4))] {
            let context = SessionContext {
                sign_in: SignInMethod::FederatedBy(provider.authenticated(at)),
                ..SessionContext::default()
            };
            let session = Session::new(
                SessionId::new(Uuid::new_v4()),
                UserId::new(Uuid::new_v4()),
                Timestamp::from_micros(5),
                Timestamp::from_micros(50),
                &context,
                SessionLimits::default(),
                SessionOrigin::SignIn,
            );
            let record = session.to_storage_record();
            let bytes = crate::codec::encode(&record).expect("encode");
            let (last, before) = bytes.split_last().expect("bytes");
            assert_eq!(*last, NO_AUTH_TIME);
            assert_eq!(decode_session_record(before), Ok(record), "{at:?}");
            assert_eq!(session.auth_time().known(session.signed_in_at()), at);
        }
    }

    #[test]
    fn a_pre_upgrade_session_record_decodes_as_unproved() {
        let legacy = LegacySessionStorageRecord {
            id: SessionId::new(Uuid::new_v4()),
            user_id: UserId::new(Uuid::new_v4()),
            created_at: Timestamp::from_micros(1),
            expires_at: Timestamp::from_micros(2),
            last_refreshed_at: Timestamp::from_micros(1),
            revoked: false,
            ip_address: Some("192.0.2.1".to_string()),
            user_agent_raw: None,
            device_label: None,
            idle_deadline: None,
            absolute_deadline: Some(Timestamp::from_micros(3)),
        };
        let bytes = crate::codec::encode(&legacy).expect("encode legacy");
        let decoded = decode_session_record(&bytes).expect("a legacy record must decode");
        assert_eq!(decoded.id, legacy.id);
        assert_eq!(decoded.ip_address.as_deref(), Some("192.0.2.1"));
        assert_eq!(decoded.absolute_deadline, Some(Timestamp::from_micros(3)));
        assert_eq!(decoded.mfa_proof, MfaProof::None);
        assert_eq!(decoded.sign_in, SignInMethod::Unknown);
    }

    #[test]
    fn a_session_record_without_a_sign_in_method_keeps_its_proof() {
        let old = PreSignInSessionStorageRecord {
            id: SessionId::new(Uuid::new_v4()),
            user_id: UserId::new(Uuid::new_v4()),
            created_at: Timestamp::from_micros(1),
            expires_at: Timestamp::from_micros(2),
            last_refreshed_at: Timestamp::from_micros(1),
            revoked: false,
            ip_address: None,
            user_agent_raw: None,
            device_label: Some("Firefox, Linux".to_string()),
            idle_deadline: Some(Timestamp::from_micros(4)),
            absolute_deadline: None,
            mfa_proof: MfaProof::ProvedWebAuthn,
        };
        let bytes = crate::codec::encode(&old).expect("encode");
        let decoded = decode_session_record(&bytes).expect("the old record must decode");
        assert_eq!(decoded.id, old.id);
        assert_eq!(decoded.device_label.as_deref(), Some("Firefox, Linux"));
        assert_eq!(decoded.idle_deadline, Some(Timestamp::from_micros(4)));
        assert_eq!(decoded.mfa_proof, MfaProof::ProvedWebAuthn);
        assert_eq!(decoded.sign_in, SignInMethod::Unknown);
    }

    #[test]
    fn a_session_record_without_a_sign_in_time_has_none() {
        let old = PreSignInTimeSessionStorageRecord {
            id: SessionId::new(Uuid::new_v4()),
            user_id: UserId::new(Uuid::new_v4()),
            created_at: Timestamp::from_micros(1),
            expires_at: Timestamp::from_micros(2),
            last_refreshed_at: Timestamp::from_micros(1),
            revoked: false,
            ip_address: None,
            user_agent_raw: None,
            device_label: None,
            idle_deadline: None,
            absolute_deadline: None,
            mfa_proof: MfaProof::Proved,
            sign_in: SignInMethod::Password,
        };
        let bytes = crate::codec::encode(&old).expect("encode");
        let decoded = decode_session_record(&bytes).expect("the old record must decode");
        assert_eq!(decoded.sign_in, SignInMethod::Password);
        assert_eq!(decoded.mfa_proof, MfaProof::Proved);
        assert_eq!(decoded.signed_in_at, None);
    }

    #[test]
    fn amr_values_name_each_proved_method_once() {
        for (sign_in, proof, amr) in [
            (SignInMethod::Password, MfaProof::None, vec!["pwd"]),
            (
                SignInMethod::Password,
                MfaProof::Proved,
                vec!["mfa", "otp", "pwd"],
            ),
            (
                SignInMethod::Password,
                MfaProof::ProvedWebAuthn,
                vec!["hwk", "mfa", "pwd", "user"],
            ),
            (SignInMethod::Password, MfaProof::EmailOtp, vec!["pwd"]),
            (
                SignInMethod::Passkey,
                MfaProof::ProvedWebAuthn,
                vec!["hwk", "mfa", "user"],
            ),
            (
                SignInMethod::Passkey,
                MfaProof::PasskeyPossession,
                vec!["hwk", "user"],
            ),
            (
                SignInMethod::Passkey,
                MfaProof::Proved,
                vec!["hwk", "mfa", "otp", "user"],
            ),
            (SignInMethod::Inbox, MfaProof::None, vec![]),
            (SignInMethod::Inbox, MfaProof::Proved, vec!["mfa", "otp"]),
            (SignInMethod::Federated, MfaProof::None, vec![]),
            (SignInMethod::Unknown, MfaProof::None, vec![]),
        ] {
            assert_eq!(sign_in.amr_values(proof), amr, "{sign_in:?} + {proof:?}");
        }
    }

    #[test]
    fn a_session_reports_the_proof_it_was_opened_with() {
        let ctx = SessionContext {
            mfa_proof: MfaProof::ProvedWebAuthn,
            ..SessionContext::default()
        };
        let session = Session::new(
            SessionId::new(Uuid::new_v4()),
            UserId::new(Uuid::new_v4()),
            Timestamp::from_micros(1),
            Timestamp::from_micros(2),
            &ctx,
            SessionLimits::default(),
            SessionOrigin::SignIn,
        );
        assert_eq!(session.mfa_proof(), MfaProof::ProvedWebAuthn);
        let round = Session::from_storage_record(
            decode_session_record(
                &crate::codec::encode(&session.to_storage_record()).expect("encode"),
            )
            .expect("decode"),
        );
        assert_eq!(round.mfa_proof(), MfaProof::ProvedWebAuthn);
    }

    #[test]
    fn a_proved_second_factor_raises_a_weaker_proof_and_keeps_a_passkey() {
        for (before, after) in [
            (MfaProof::None, MfaProof::Proved),
            (MfaProof::PasskeyPossession, MfaProof::Proved),
            (MfaProof::Proved, MfaProof::Proved),
            (MfaProof::ProvedWebAuthn, MfaProof::ProvedWebAuthn),
        ] {
            assert_eq!(before.with_proved_second_factor(), after, "from {before:?}");
        }
    }

    fn timed_session() -> Session {
        Session::new(
            SessionId::new(Uuid::new_v4()),
            UserId::new(Uuid::new_v4()),
            Timestamp::from_micros(1_000_000_000),
            Timestamp::from_micros(2_000_000_000),
            &SessionContext::default(),
            SessionLimits {
                ttl: None,
                idle: Some(100 * SECOND),
                absolute: Some(500 * SECOND),
            },
            SessionOrigin::SignIn,
        )
    }

    #[test]
    fn a_session_is_valid_until_its_expiry_instant() {
        let session = timed_session();
        assert!(session.is_valid(Timestamp::from_micros(1_999_999_999)));
        assert!(!session.is_valid(Timestamp::from_micros(2_000_000_000)));
    }

    #[test]
    fn only_a_user_verified_passkey_satisfies_webauthn_required() {
        for (proof, satisfies) in [
            (MfaProof::None, false),
            (MfaProof::Proved, false),
            (MfaProof::ProvedWebAuthn, true),
            (MfaProof::PasskeyPossession, false),
            (MfaProof::EmailOtp, false),
        ] {
            assert_eq!(proof.satisfies_webauthn_required(), satisfies, "{proof:?}");
        }
    }

    #[test]
    fn policy_expiry_reason_names_the_deadline_reached() {
        let mut session = timed_session();
        assert_eq!(
            session.limit_reached(
                Timestamp::from_micros(1_099_999_999),
                SessionLimits::default()
            ),
            None
        );
        assert_eq!(
            session.limit_reached(
                Timestamp::from_micros(1_100_000_000),
                SessionLimits::default()
            ),
            Some("idle_timeout")
        );

        session.refresh(
            Timestamp::from_micros(1_450_000_000),
            SessionLimits::default(),
            1_000_000_000,
        );
        assert_eq!(
            session.limit_reached(
                Timestamp::from_micros(1_499_999_999),
                SessionLimits::default()
            ),
            None
        );
        assert_eq!(
            session.limit_reached(
                Timestamp::from_micros(1_500_000_000),
                SessionLimits::default()
            ),
            Some("absolute_timeout")
        );
    }

    #[test]
    fn an_operator_token_keeps_its_own_lifetime() {
        let now = Timestamp::from_micros(SECOND);
        let session = Session::new(
            SessionId::new(Uuid::new_v4()),
            UserId::new(Uuid::new_v4()),
            now,
            now.add_micros(100 * SECOND),
            &SessionContext::default(),
            SessionLimits::default(),
            SessionOrigin::OperatorToken,
        );
        let limits = SessionLimits {
            ttl: Some(SECOND),
            idle: Some(SECOND),
            absolute: Some(SECOND),
        };
        assert!(session.is_live(now.add_micros(99 * SECOND), limits));
        assert!(!session.is_live(now.add_micros(100 * SECOND), limits));
    }

    #[test]
    fn the_absolute_limit_of_an_app_counts_from_the_sign_in() {
        let limits = SessionLimits {
            absolute: Some(5 * SECOND),
            ..SessionLimits::default()
        };
        let at = |second: i64| Timestamp::from_micros(second * SECOND);
        let app = Session::new(
            SessionId::new(Uuid::new_v4()),
            UserId::new(Uuid::new_v4()),
            at(10),
            at(100),
            &SessionContext::default(),
            limits,
            SessionOrigin::App { browser: None },
        );
        assert_eq!(app.absolute_deadline, Some(at(15)));
        let app = app.with_sign_in_time(Some(at(7)));
        for limits in [limits, SessionLimits::default()] {
            assert!(app.is_live(at(11), limits));
            assert!(!app.is_live(at(12), limits));
        }
        let unknown = app.with_sign_in_time(None);
        assert_eq!(unknown.absolute_deadline, Some(at(15)));
    }

    #[test]
    fn a_session_record_from_before_the_origin_counts_as_a_sign_in() {
        let old = PreOriginSessionStorageRecord {
            id: SessionId::new(Uuid::new_v4()),
            user_id: UserId::new(Uuid::new_v4()),
            created_at: Timestamp::from_micros(1),
            expires_at: Timestamp::from_micros(9),
            last_refreshed_at: Timestamp::from_micros(4),
            revoked: false,
            ip_address: None,
            user_agent_raw: None,
            device_label: None,
            idle_deadline: Some(Timestamp::from_micros(7)),
            absolute_deadline: None,
            mfa_proof: MfaProof::Proved,
            sign_in: SignInMethod::Passkey,
            signed_in_at: Some(Timestamp::from_micros(1)),
        };
        let bytes = crate::codec::encode(&old).expect("encode");
        let decoded = decode_session_record(&bytes).expect("an older record must decode");
        assert_eq!(decoded.signed_in_at, Some(Timestamp::from_micros(1)));
        assert_eq!(decoded.sign_in, SignInMethod::Passkey);
        assert_eq!(decoded.origin, SessionOrigin::SignIn);
        assert_eq!(
            Session::from_storage_record(decoded).last_used_at(),
            Timestamp::from_micros(4)
        );
    }
}
