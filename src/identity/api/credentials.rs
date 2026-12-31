use crate::audit::CreateAuditEvent;
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::{CleartextPassword, IdentityError};

pub trait CredentialEngine: Send + Sync {
    fn check_new_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError>;

    fn verify_password_from_known_device(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        known_since: Timestamp,
    ) -> Result<bool, IdentityError>;

    fn password_has_expired(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError>;

    fn dummy_verify_password(&self, password: &CleartextPassword);

    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword);

    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration>;

    fn check_ip_login_rate_limit(&self, realm_id: &RealmId, ip: &str) -> Result<(), IdentityError>;

    fn record_ip_login_attempt(&self, realm_id: &RealmId, ip: &str);

    fn record_failed_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        method: &str,
        reason: &str,
    );

    fn record_provider_sign_in(&self, event: &CreateAuditEvent);

    fn ip_login_retry_after_secs(&self, realm_id: &RealmId, ip: &str) -> u64;

    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError>;

    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        access_generation: uuid::Uuid,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<uuid::Uuid, IdentityError>;
}
