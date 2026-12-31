use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::{Timestamp, UserId};
use crate::identity::credentials::CleartextPassword;
use crate::identity::error::IdentityError;

pub use crate::core::Page;

#[derive(Clone, Debug)]
pub struct BulkResult<T> {
    pub index: usize,
    pub result: Result<T, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationOrigin {
    SameBrowser,
    Elsewhere,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserStatus {
    Active,
    Disabled,
    PendingVerification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RequiredAction {
    VerifyEmail,
    UpdatePassword,
    EnrollMfa,
    EnrollEmailOtp,
    CompleteProfile,
}

impl RequiredAction {
    #[must_use]
    pub fn priority(self) -> u8 {
        match self {
            Self::VerifyEmail => 1,
            Self::UpdatePassword => 2,
            Self::EnrollMfa => 3,
            Self::EnrollEmailOtp => 4,
            Self::CompleteProfile => 5,
        }
    }

    #[must_use]
    pub fn as_path_segment(self) -> &'static str {
        match self {
            Self::VerifyEmail => "VERIFY_EMAIL",
            Self::UpdatePassword => "UPDATE_PASSWORD",
            Self::EnrollMfa => "enroll-mfa",
            Self::EnrollEmailOtp => "ENROLL_EMAIL_OTP",
            Self::CompleteProfile => "COMPLETE_PROFILE",
        }
    }

    pub fn from_path_segment(s: &str) -> Option<Self> {
        match s {
            "VERIFY_EMAIL" => Some(Self::VerifyEmail),
            "UPDATE_PASSWORD" => Some(Self::UpdatePassword),
            "enroll-mfa" => Some(Self::EnrollMfa),
            "ENROLL_EMAIL_OTP" => Some(Self::EnrollEmailOtp),
            "COMPLETE_PROFILE" => Some(Self::CompleteProfile),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    id: UserId,
    email: String,
    display_name: String,
    first_name: String,
    last_name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, String>,
    status: UserStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_actions: Vec<RequiredAction>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    email_verified: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    email_otp_enabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    email_codes_off: bool,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl User {
    pub(crate) fn new(
        id: UserId,
        email: String,
        display_name: String,
        first_name: String,
        last_name: String,
        status: UserStatus,
        required_actions: Vec<RequiredAction>,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            email,
            display_name,
            first_name,
            last_name,
            attributes: BTreeMap::new(),
            status,
            required_actions,
            email_verified: false,
            email_otp_enabled: false,
            email_codes_off: false,
            created_at,
            updated_at,
        }
    }

    pub fn id(&self) -> &UserId {
        &self.id
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn first_name(&self) -> &str {
        &self.first_name
    }

    pub fn last_name(&self) -> &str {
        &self.last_name
    }

    pub fn status(&self) -> UserStatus {
        self.status
    }

    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    pub(crate) fn set_email(&mut self, email: String) {
        self.email = email;
    }

    pub(crate) fn set_display_name(&mut self, display_name: String) {
        self.display_name = display_name;
    }

    pub(crate) fn set_first_name(&mut self, first_name: String) {
        self.first_name = first_name;
    }

    pub(crate) fn set_last_name(&mut self, last_name: String) {
        self.last_name = last_name;
    }

    pub(crate) fn set_attributes(&mut self, attributes: BTreeMap<String, String>) {
        self.attributes = attributes;
    }

    pub(crate) fn set_status(&mut self, status: UserStatus) {
        self.status = status;
    }

    pub fn required_actions(&self) -> &[RequiredAction] {
        &self.required_actions
    }

    pub(crate) fn set_required_actions(&mut self, actions: Vec<RequiredAction>) {
        self.required_actions = actions;
    }

    pub fn email_verified(&self) -> bool {
        self.email_verified
    }

    pub(crate) fn set_email_verified(&mut self, verified: bool) {
        self.email_verified = verified;
    }

    pub fn email_otp_enabled(&self) -> bool {
        self.email_otp_enabled
    }

    pub(crate) fn set_email_otp_enabled(&mut self, enabled: bool) {
        self.email_otp_enabled = enabled;
    }

    pub fn email_codes_off(&self) -> bool {
        self.email_codes_off
    }

    pub(crate) fn set_email_codes_off(&mut self, off: bool) {
        self.email_codes_off = off;
    }

    pub(crate) fn set_updated_at(&mut self, ts: Timestamp) {
        self.updated_at = ts;
    }

    pub(crate) fn to_storage_record(&self) -> UserStorageRecord {
        UserStorageRecord {
            id: self.id.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            first_name: self.first_name.clone(),
            last_name: self.last_name.clone(),
            attributes: self.attributes.clone(),
            status: self.status,
            required_actions: self.required_actions.clone(),
            email_verified: self.email_verified,
            email_otp_enabled: self.email_otp_enabled,
            created_at: self.created_at,
            updated_at: self.updated_at,
            email_codes_off: self.email_codes_off,
        }
    }

    pub(crate) fn from_storage_record(r: UserStorageRecord) -> Self {
        Self {
            id: r.id,
            email: r.email,
            display_name: r.display_name,
            first_name: r.first_name,
            last_name: r.last_name,
            attributes: r.attributes,
            status: r.status,
            required_actions: r.required_actions,
            email_verified: r.email_verified,
            email_otp_enabled: r.email_otp_enabled,
            email_codes_off: r.email_codes_off,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct UserStorageRecord {
    pub(crate) id: UserId,
    pub(crate) email: String,
    pub(crate) display_name: String,
    pub(crate) first_name: String,
    pub(crate) last_name: String,
    pub(crate) attributes: BTreeMap<String, String>,
    pub(crate) status: UserStatus,
    pub(crate) required_actions: Vec<RequiredAction>,
    pub(crate) email_verified: bool,
    pub(crate) email_otp_enabled: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) updated_at: Timestamp,
    pub(crate) email_codes_off: bool,
}

const EMAIL_CODES_NOT_OFF: u8 = 0;

pub(crate) fn decode_user_record(bytes: &[u8]) -> Result<UserStorageRecord, String> {
    crate::codec::decode(bytes).or_else(|e| {
        let before_the_last_field = [bytes, &[EMAIL_CODES_NOT_OFF]].concat();
        crate::codec::decode(&before_the_last_field).map_err(|_| e)
    })
}

pub type BeforeUserWrite<'a> = dyn Fn(&UserId) -> Result<(), IdentityError> + 'a;

pub struct DeclaredUser<'a> {
    pub user: CreateUserRequest,
    pub password: &'a CleartextPassword,
    pub email_verified: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CreateUserRequest {
    pub email: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct RegisterUserRequest {
    pub email: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub password: CleartextPassword,
    pub client_ip: Option<String>,
    pub invitation_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationMail {
    VerificationLink,
    AccountExists,
    Nothing,
}

#[derive(Debug)]
pub struct RegisterUserResponse {
    pub user_id: UserId,
    pub verification_token: Option<String>,
    pub mail: RegistrationMail,
}

#[derive(Clone, Debug)]
pub struct PendingEmailChange {
    pub user: User,
    pub new_email: String,
}

#[derive(Clone, Debug)]
pub struct ChangedEmail {
    pub user: User,
    pub old_email: String,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateUserRequest {
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub status: Option<UserStatus>,
    pub attributes: Option<BTreeMap<String, String>>,
    pub add_required_actions: Vec<RequiredAction>,
    pub remove_required_actions: Vec<RequiredAction>,
    pub email_otp_enabled: Option<bool>,
    pub email_codes_off: Option<bool>,
}

impl UpdateUserRequest {
    #[must_use]
    pub fn actions_by_an_administrator(
        add: Vec<RequiredAction>,
        remove: Vec<RequiredAction>,
    ) -> Self {
        Self {
            email_codes_off: add
                .contains(&RequiredAction::EnrollEmailOtp)
                .then_some(false),
            add_required_actions: add,
            remove_required_actions: remove,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Timestamp;
    use proptest::prelude::*;
    use uuid::Uuid;

    fn arb_uuid() -> impl Strategy<Value = Uuid> {
        any::<[u8; 16]>().prop_map(Uuid::from_bytes)
    }

    fn arb_timestamp() -> impl Strategy<Value = Timestamp> {
        any::<i64>().prop_map(Timestamp::from_micros)
    }

    fn arb_user_status() -> impl Strategy<Value = UserStatus> {
        prop_oneof![
            Just(UserStatus::Active),
            Just(UserStatus::Disabled),
            Just(UserStatus::PendingVerification),
        ]
    }

    fn arb_required_action() -> impl Strategy<Value = RequiredAction> {
        prop_oneof![
            Just(RequiredAction::VerifyEmail),
            Just(RequiredAction::UpdatePassword),
            Just(RequiredAction::EnrollMfa),
            Just(RequiredAction::EnrollEmailOtp),
            Just(RequiredAction::CompleteProfile),
        ]
    }

    fn arb_user_storage_record() -> impl Strategy<Value = UserStorageRecord> {
        (
            (
                arb_uuid(),
                ".*",
                ".*",
                ".*",
                ".*",
                proptest::collection::btree_map(".*", ".*", 0..4),
                arb_user_status(),
            ),
            (
                proptest::collection::vec(arb_required_action(), 0..3),
                any::<bool>(),
                any::<bool>(),
                any::<bool>(),
                arb_timestamp(),
                arb_timestamp(),
            ),
        )
            .prop_map(
                |(
                    (uuid, email, display_name, first_name, last_name, attributes, status),
                    (
                        required_actions,
                        email_verified,
                        email_otp_enabled,
                        email_codes_off,
                        created_at,
                        updated_at,
                    ),
                )| UserStorageRecord {
                    id: UserId::new(uuid),
                    email,
                    display_name,
                    first_name,
                    last_name,
                    attributes,
                    status,
                    required_actions,
                    email_verified,
                    email_otp_enabled,
                    created_at,
                    updated_at,
                    email_codes_off,
                },
            )
    }

    proptest! {
        #[test]
        fn user_storage_record_roundtrip(rec in arb_user_storage_record()) {
            let bytes = crate::codec::encode(&rec).expect("encode");
            prop_assert_eq!(&rec, &decode_user_record(&bytes).expect("decode"));

            let mut before = rec;
            before.email_codes_off = false;
            let mut bytes = crate::codec::encode(&before).expect("encode");
            bytes.pop();
            prop_assert_eq!(&before, &decode_user_record(&bytes).expect("an earlier release"));
            bytes.pop();
            prop_assert!(decode_user_record(&bytes).is_err(), "a cut record");
        }
    }
}
