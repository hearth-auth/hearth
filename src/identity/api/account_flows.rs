use crate::core::{RealmId, UserId};
use crate::identity::{
    ChangedEmail, CleartextPassword, IdentityError, MagicLinkResponse, MagicLinkSignIn,
    PasswordEmail, PasswordEmailKind, PendingEmailChange, RegisterUserRequest,
    RegisterUserResponse, User, VerificationOrigin,
};

pub trait AccountFlowEngine: Send + Sync {
    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError> {
        self.request_magic_link_to(realm_id, email, None)
    }

    fn request_magic_link_to(
        &self,
        realm_id: &RealmId,
        email: &str,
        return_to: Option<&str>,
    ) -> Result<MagicLinkResponse, IdentityError>;

    fn magic_link_user(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<UserId>, IdentityError>;

    fn redeem_magic_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<MagicLinkSignIn, IdentityError>;

    fn validate_magic_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<UserId, IdentityError> {
        self.redeem_magic_link(realm_id, token)
            .map(|sign_in| sign_in.user_id)
    }

    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError>;

    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError>;

    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError>;

    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<PasswordEmail, IdentityError>;

    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<PasswordEmailKind>, IdentityError>;

    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError>;

    fn request_verification_link(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        asked: bool,
    ) -> Result<Option<String>, IdentityError>;

    fn verification_mail_not_sent(&self, realm_id: &RealmId, email: &str);

    fn issue_provider_verification_token(
        &self,
        realm_id: &RealmId,
        user: &User,
        identity: &crate::identity::federation::ExternalIdentity,
    ) -> Result<String, IdentityError>;

    fn admit_provider_mail(
        &self,
        realm_id: &RealmId,
        email: &str,
        vouched: bool,
    ) -> Result<(), IdentityError>;

    fn verify_email_token(&self, realm_id: &RealmId, token: &str) -> Result<UserId, IdentityError> {
        self.verify_email_token_from(realm_id, token, VerificationOrigin::Elsewhere)
    }

    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: VerificationOrigin,
    ) -> Result<UserId, IdentityError>;

    fn verification_asks_for_password(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<bool, IdentityError>;

    fn verify_email_with_password(
        &self,
        realm_id: &RealmId,
        token: &str,
        password: &CleartextPassword,
    ) -> Result<UserId, IdentityError>;

    fn verify_email_with_new_password(
        &self,
        realm_id: &RealmId,
        token: &str,
        password: &CleartextPassword,
    ) -> Result<UserId, IdentityError>;

    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
        access_generation: uuid::Uuid,
    ) -> Result<String, IdentityError>;

    fn pending_email_change(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<PendingEmailChange, IdentityError>;

    fn confirm_email_change(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<ChangedEmail, IdentityError>;
}
