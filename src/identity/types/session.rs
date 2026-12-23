use serde::{Deserialize, Serialize};

use crate::core::{IdpId, SessionId, Timestamp, UserId};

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
pub enum SignInMethod {
    #[default]
    Unknown,
    Password,
    Passkey,
    Inbox,
    Federated,
    FederatedBy(ProviderSignIn),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSignIn {
    connector: uuid::Uuid,
    until: Option<Timestamp>,
}

impl ProviderSignIn {
    #[must_use]
    pub fn new(connector: &IdpId, until: Option<Timestamp>) -> Self {
        Self {
            connector: *connector.as_uuid(),
            until,
        }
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
}

impl Session {
    pub(crate) fn new(
        id: SessionId,
        user_id: UserId,
        created_at: Timestamp,
        expires_at: Timestamp,
        context: &SessionContext,
        idle_timeout_secs: Option<u32>,
        absolute_timeout_secs: Option<u32>,
    ) -> Self {
        let idle_deadline =
            idle_timeout_secs.map(|s| created_at.add_micros(i64::from(s) * 1_000_000));
        let absolute_deadline =
            absolute_timeout_secs.map(|s| created_at.add_micros(i64::from(s) * 1_000_000));
        let providers_end = match context.sign_in {
            SignInMethod::FederatedBy(provider) => provider.until,
            _ => None,
        };
        let absolute_deadline = [absolute_deadline, providers_end]
            .into_iter()
            .flatten()
            .min();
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
        }
    }

    #[must_use]
    pub(crate) fn with_sign_in_time(mut self, signed_in_at: Option<Timestamp>) -> Self {
        self.signed_in_at = signed_in_at;
        self
    }

    pub fn signed_in_at(&self) -> Option<Timestamp> {
        self.signed_in_at
    }

    pub fn mfa_proof(&self) -> MfaProof {
        self.mfa_proof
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

    pub(crate) fn remaining_secs(&self, now: Timestamp) -> i64 {
        let ends_at = [self.idle_deadline, self.absolute_deadline]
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

    pub(crate) fn refresh(&mut self, now: Timestamp, ttl_micros: i64) {
        let new_idle = self.idle_deadline.map(|deadline| {
            let window = deadline.as_micros() - self.last_refreshed_at.as_micros();
            now.add_micros(window)
        });
        self.expires_at = now.add_micros(ttl_micros);
        self.last_refreshed_at = now;
        if let Some(d) = new_idle {
            self.idle_deadline = Some(d);
        }
    }

    pub(crate) fn is_policy_expired(&self, now: Timestamp) -> bool {
        self.idle_deadline.is_some_and(|d| now >= d)
            || self.absolute_deadline.is_some_and(|d| now >= d)
    }

    pub(crate) fn policy_expiry_reason(&self, now: Timestamp) -> Option<&'static str> {
        if self.idle_deadline.is_some_and(|d| now >= d) {
            return Some("idle_timeout");
        }
        if self.absolute_deadline.is_some_and(|d| now >= d) {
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
            None,
            None,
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
            Some(100),
            Some(500),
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
            session.policy_expiry_reason(Timestamp::from_micros(1_099_999_999)),
            None
        );
        assert_eq!(
            session.policy_expiry_reason(Timestamp::from_micros(1_100_000_000)),
            Some("idle_timeout")
        );

        session.refresh(Timestamp::from_micros(1_450_000_000), 1_000_000_000);
        assert_eq!(
            session.policy_expiry_reason(Timestamp::from_micros(1_499_999_999)),
            None
        );
        assert_eq!(
            session.policy_expiry_reason(Timestamp::from_micros(1_500_000_000)),
            Some("absolute_timeout")
        );
    }
}
