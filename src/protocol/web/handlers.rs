use super::{
    account, auth, handlers_common, required_action, second_factor, security, templates, WebState,
};

pub(super) use dashboard::append_cookie;
pub(crate) use dashboard::is_admin;
pub use dashboard::{dashboard, logout_submit, LogoutForm};
pub use device::{
    device_approve_form, device_approve_form_scoped, device_approve_submit, DeviceApproveForm,
    DeviceApproveParams, DeviceApproveTemplate, DevicePendingView,
};
pub use invitation::{
    accept_invitation_page, accept_invitation_page_scoped, accept_invitation_submit,
    accept_invitation_submit_scoped,
};
pub(crate) use login::kdf_shed_html_response;
pub use login::{admin_login_submit, login_submit, login_submit_scoped, LoginForm};
pub use login_page::{admin_login_form, login_form, login_form_scoped, LoginQuery};
pub use magic_link::{
    magic_link_page, magic_link_page_scoped, magic_link_redeem, magic_link_redeem_scoped,
    magic_link_request, magic_link_request_scoped, MagicLinkRequestForm,
};
pub(super) use mfa::{challenge_error, old_code_page, verify_code, CodeCheck, OldCode};
pub use mfa::{
    mfa_challenge_form, mfa_challenge_submit, mfa_enroll_required_form, mfa_enroll_required_submit,
    mfa_recovery_form, MfaChallengeForm, MfaEnrollRequiredForm, MfaEnrollRequiredQuery,
};
pub(super) use mfa_otp::OtpFactor;
pub use mfa_otp::{
    mfa_otp_challenge_form, mfa_otp_challenge_submit, MfaOtpChallengeForm, MfaOtpChallengeQuery,
};
pub use passkey_login::{
    passkey_login_begin, passkey_login_begin_admin, passkey_login_begin_scoped,
    passkey_login_complete, passkey_login_complete_admin, passkey_login_complete_scoped,
    PasskeyLoginCompleteBody,
};
pub use password_reset::{
    admin_forgot_password_form, admin_forgot_password_sent, admin_forgot_password_submit,
    admin_reset_password_form, admin_reset_password_submit, forgot_password_form,
    forgot_password_form_scoped, forgot_password_sent, forgot_password_sent_scoped,
    forgot_password_submit, forgot_password_submit_scoped, reset_password_form,
    reset_password_form_scoped, reset_password_submit, reset_password_submit_scoped,
    ForgotPasswordForm, ResetPasswordFormData,
};
pub(super) use realm_resolution::{
    internal_error_response, resolve_for_source, PreAuthRealm, RealmSource,
};
pub use register::{
    register_form, register_form_scoped, register_sent, register_sent_scoped, register_submit,
    register_submit_scoped, RegisterForm,
};
pub(super) use register::{send_address_not_accepted_off_path, send_verification_email_off_path};
pub use setup::{setup_form, setup_sent, setup_submit, SetupForm};
pub use verify_email::{
    admin_verify_email, admin_verify_email_submit, verify_email, verify_email_scoped,
    verify_email_submit, verify_email_submit_scoped, LinkConfirmForm,
};
pub(super) use verify_email::{link_refused, render_link_confirm, LinkConfirmCopy};
pub use verify_email_password::VerifyEmailForm;

mod dashboard;
mod device;
mod invitation;
mod login;
mod login_page;
mod magic_link;
mod mfa;
mod mfa_otp;
mod passkey_login;
mod password_reset;
mod realm_resolution;
mod register;
mod setup;
mod verify_email;
mod verify_email_password;
