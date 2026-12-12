use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::abuse::device_approval::{DeviceApprovalDecision, DeviceApprovalGuard};
use crate::abuse::runtime::PreAuthVerdict;
use crate::core::{FormSecret, RealmId};
use crate::identity::onboarding::OnboardingError;
use crate::identity::{
    admin_gate, gate, AuthenticationOptions, CleartextPassword, CompleteAuthenticationParams,
    IdentityError, KdfGateError, MfaProof, SessionContext,
};
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::auth::{
    clear_mfa_pending_cookie, cookie_value_from_headers, issue_auth_cookies,
    issue_mfa_pending_cookie, parse_mfa_pending_cookie, revoke_prior_session_cookie,
    sanitize_return_to, IssuedCookies, MFA_PENDING_COOKIE,
};
use super::link_token;
use super::realm_resolver::{self, Resolved};
use super::templates::{render, render_status, Flash};
use super::WebState;
use crate::identity::Realm;

#[derive(Template)]
#[template(path = "ui/setup.html")]
struct SetupTemplate {
    link_binding: String,
    error: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl SetupTemplate {
    fn new(
        link_binding: String,
        error: Option<String>,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            link_binding,
            error,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/setup_sent.html")]
#[allow(clippy::struct_excessive_bools)]
struct SetupSentTemplate {
    show_log_fallback: bool,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl SetupSentTemplate {
    fn new(show_log_fallback: bool, product_name: String, logo_url: String) -> Self {
        Self {
            show_log_fallback,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub(super) struct FederationButton {
    pub(super) begin_url: String,
    pub(super) display_name: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
#[allow(clippy::struct_excessive_bools, dead_code)]
struct LoginTemplate {
    error: Option<String>,
    return_to: Option<String>,
    email: String,
    form_action: String,
    forgot_url: String,
    register_url: String,
    show_register: bool,
    passkey_begin_url: String,
    passkey_complete_url: String,
    locale: String,
    heading_text: &'static str,
    email_label: &'static str,
    password_label: &'static str,
    submit_label: &'static str,
    or_continue_with_label: &'static str,
    or_label: &'static str,
    sign_in_with_label: &'static str,
    forgot_password_label: &'static str,
    create_account_label: &'static str,
    passkey_sign_in_label: &'static str,
    passkey_authenticating_label: &'static str,
    passkey_unavailable_error: &'static str,
    passkey_cancelled_error: &'static str,
    passkey_failed_error: &'static str,
    show_totp: bool,
    totp_action: String,
    recovery_code_url: String,
    resend_verification_url: Option<String>,
    new_magic_link_url: Option<String>,
    reload_url: Option<String>,
    federation_buttons: Vec<FederationButton>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    captcha_widget_html: String,
}

impl LoginTemplate {
    fn new(
        error: Option<String>,
        return_to: Option<String>,
        action_prefix: &str,
        show_register: bool,
        locale: &str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        let text = login_locale_text(locale);
        Self {
            error,
            return_to,
            email: String::new(),
            form_action: format!("{action_prefix}/login"),
            forgot_url: with_locale_query(&format!("{action_prefix}/forgot-password"), locale),
            register_url: with_locale_query(&format!("{action_prefix}/register"), locale),
            show_register,
            passkey_begin_url: format!("{action_prefix}/login/passkey-begin"),
            passkey_complete_url: format!("{action_prefix}/login/passkey-complete"),
            locale: locale.to_string(),
            heading_text: text.heading_text,
            email_label: text.email_label,
            password_label: text.password_label,
            submit_label: text.submit_label,
            or_continue_with_label: text.or_continue_with_label,
            or_label: text.or_label,
            sign_in_with_label: text.sign_in_with_label,
            forgot_password_label: text.forgot_password_label,
            create_account_label: text.create_account_label,
            passkey_sign_in_label: text.passkey_sign_in_label,
            passkey_authenticating_label: text.passkey_authenticating_label,
            passkey_unavailable_error: text.passkey_unavailable_error,
            passkey_cancelled_error: text.passkey_cancelled_error,
            passkey_failed_error: text.passkey_failed_error,
            show_totp: false,
            totp_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            resend_verification_url: None,
            new_magic_link_url: None,
            reload_url: None,
            federation_buttons: Vec::new(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
            captcha_widget_html: String::new(),
        }
    }
}

#[derive(Template)]
#[template(path = "ui/verify_email_ok.html")]
struct VerifyOkTemplate {
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl VerifyOkTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/dashboard.html")]
struct DashboardTemplate {
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    config_warnings: Vec<crate::config::EnvVarWarning>,
    orphaned_realms: Vec<crate::identity::reconcile::OrphanRecord>,
    user_count: usize,
    realm_count: usize,
    app_count: usize,
    org_count: usize,
    greeting_name: String,
}

#[derive(Template)]
#[template(path = "ui/verify_email_invalid.html")]
struct VerifyInvalidTemplate {
    heading: &'static str,
    message: &'static str,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl VerifyInvalidTemplate {
    fn new(
        heading: &'static str,
        message: &'static str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            heading,
            message,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/mfa_enroll_required.html")]
struct MfaEnrollRequiredTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl MfaEnrollRequiredTemplate {
    fn new(
        error: Option<String>,
        secret_base32: String,
        provisioning_uri: String,
        qr_svg: String,
        recovery_codes: Vec<String>,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            error,
            secret_base32,
            provisioning_uri,
            qr_svg,
            recovery_codes,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/mfa_challenge.html")]
struct MfaChallengeTemplate {
    error: Option<String>,
    form_action: String,
    recovery_code_url: String,
    return_to: Option<String>,
    reload_url: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl MfaChallengeTemplate {
    fn new(
        error: Option<String>,
        product_name: String,
        logo_url: String,
        return_to: Option<String>,
    ) -> Self {
        Self {
            error,
            form_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            return_to,
            reload_url: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/mfa_otp_challenge.html")]
struct MfaOtpChallengeTemplate {
    error: Option<String>,
    prompt: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl MfaOtpChallengeTemplate {
    fn new(error: Option<String>, prompt: String, product_name: String, logo_url: String) -> Self {
        Self {
            error,
            prompt,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum OtpFactor {
    Email,
}

impl OtpFactor {
    fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email_otp",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "email_otp" => Some(Self::Email),
            _ => None,
        }
    }
}

pub(super) fn otp_factor_for(
    state: &Arc<WebState>,
    realm: &crate::identity::Realm,
    user: &crate::identity::User,
    first: super::auth::FirstFactor,
) -> Option<OtpFactor> {
    let methods = realm.config().mfa_methods.clone();
    let offers = |name: &str| methods.as_ref().is_none_or(|m| m.iter().any(|x| x == name));
    let holds_email = offers("email_otp") && user.email_otp_enabled() && first.allows_email_otp();
    let email_deliverable = state.email.is_some();
    if holds_email && email_deliverable {
        return Some(OtpFactor::Email);
    }
    if holds_email {
        return Some(OtpFactor::Email);
    }
    None
}

fn issue_login_otp(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user: &crate::identity::User,
    factor: OtpFactor,
) -> Result<(String, String), IdentityError> {
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match factor {
        OtpFactor::Email => {
            let email_service = state.email.as_ref().ok_or(IdentityError::MfaNotEnabled)?;
            let key = super::required_action::email_otp_hmac_key_bytes(state);
            let nonce = state.identity.issue_email_otp(
                realm_id,
                user.email(),
                &key,
                email_service,
                None,
                now_ts,
            )?;
            Ok((
                nonce,
                "We sent a 6-digit code to your email address.".to_string(),
            ))
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct MfaOtpChallengeQuery {
    #[serde(default)]
    pub resend: Option<String>,
}

fn otp_sent_prompt(factor: OtpFactor) -> String {
    match factor {
        OtpFactor::Email => "Enter the 6-digit code we sent to your email address.".to_string(),
    }
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_otp_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<MfaOtpChallengeQuery>,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return Redirect::to("/ui/login").into_response();
    };

    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id),
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(factor) = otp_factor_for(&state, &realm, &user, pending.first_factor) else {
        return Redirect::to("/ui/login").into_response();
    };

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) =
        match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
            Some(existing) => (existing.to_string(), None),
            None => {
                let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
                (val, Some(cookie))
            }
        };

    let outstanding = query.resend.is_none()
        && cookie_value_from_headers(&headers, super::auth::MFA_OTP_COOKIE)
            .and_then(|raw| super::auth::parse_mfa_otp_cookie(&state.cookie_secret, &pending, raw))
            .is_some_and(|c| OtpFactor::parse(&c.factor) == Some(factor));
    if outstanding {
        let mut tmpl = MfaOtpChallengeTemplate::new(
            None,
            otp_sent_prompt(factor),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        let mut resp = render(&tmpl);
        if let Some(cookie) = fresh_cookie {
            append_cookie(&mut resp, &cookie);
        }
        return resp;
    }

    let issued = {
        let state = Arc::clone(&state);
        let realm_id = pending.realm_id.clone();
        let user = user.clone();
        tokio::task::spawn_blocking(move || issue_login_otp(&state, &realm_id, &user, factor))
            .await
            .unwrap_or_else(|e| {
                Err(IdentityError::Internal {
                    reason: format!("OTP issuance task failed: {e}"),
                })
            })
    };
    let (nonce, prompt) = match issued {
        Ok(v) => v,
        Err(IdentityError::RateLimited) => {
            let mut tmpl = MfaOtpChallengeTemplate::new(
                Some(
                    "Too many codes were requested. Wait a few minutes, then ask for a new one."
                        .to_string(),
                ),
                String::new(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.csrf = Some(csrf_value);
            let mut resp = render_status(&tmpl, StatusCode::TOO_MANY_REQUESTS);
            if let Some(cookie) = fresh_cookie {
                append_cookie(&mut resp, &cookie);
            }
            return resp;
        }
        Err(e) => {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                factor = factor.as_str(),
                "mfa-otp-challenge: issue failed"
            );
            let tmpl = MfaOtpChallengeTemplate::new(
                Some("We could not send a code right now. Please try again.".to_string()),
                String::new(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            let mut resp = render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR);
            append_cookie(&mut resp, &super::auth::clear_mfa_otp_cookie(secure));
            return resp;
        }
    };

    let mut tmpl = MfaOtpChallengeTemplate::new(
        None,
        prompt,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.csrf = Some(csrf_value);
    let mut resp = render(&tmpl);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    append_cookie(
        &mut resp,
        &super::auth::issue_mfa_otp_cookie(
            &state.cookie_secret,
            &pending,
            factor.as_str(),
            &nonce,
            secure,
        ),
    );
    resp
}

#[derive(Debug, Deserialize)]
pub struct MfaOtpChallengeForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_otp_challenge_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaOtpChallengeForm>,
) -> Response {
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };

    let Some(challenge) = cookie_value_from_headers(&headers, super::auth::MFA_OTP_COOKIE)
        .and_then(|raw| super::auth::parse_mfa_otp_cookie(&state.cookie_secret, &pending, raw))
    else {
        return Redirect::to("/ui/mfa-otp-challenge").into_response();
    };
    let Some(factor) = OtpFactor::parse(&challenge.factor) else {
        return Redirect::to("/ui/mfa-otp-challenge").into_response();
    };

    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id),
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };
    if otp_factor_for(&state, &realm, &user, pending.first_factor) != Some(factor) {
        return Redirect::to("/ui/mfa-otp-challenge").into_response();
    }

    let otp_err = |msg: &str, status: StatusCode| {
        let tmpl = MfaOtpChallengeTemplate::new(
            Some(msg.to_string()),
            String::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        render_status(&tmpl, status)
    };

    let csrf_ok = match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        return otp_err(
            "Your session has expired. Please reload the page and try again.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }

    if state
        .identity
        .check_second_factor_budget(&pending.realm_id, &pending.user_id)
        .is_err()
    {
        return otp_err(
            "Too many failed attempts. Please wait a few minutes and try again.",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let verified = verify_login_otp(
        &state,
        &pending.realm_id,
        &user,
        factor,
        &challenge.otp_nonce,
        form.code.trim(),
        now_ts,
    );
    if let Err(e) = verified {
        tracing::debug!(error = %e, "mfa-otp-challenge: verification failed");
        state
            .identity
            .record_second_factor_failure(&pending.realm_id, &pending.user_id);
        return otp_err("Invalid code. Please try again.", StatusCode::UNAUTHORIZED);
    }
    state
        .identity
        .clear_second_factor_failures(&pending.realm_id, &pending.user_id);

    let exp_secs = now_ts.saturating_add(super::auth::MFA_PENDING_TTL_SECS);
    match state
        .identity
        .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
    {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
        }
    }

    let now_ra = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: pending.first_factor.proof_after_email_otp(),
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.first_factor,
        &headers,
        now_ra,
    ) {
        state.set_current_realm(pending.realm_id.clone());
        let mut ra_response = ra_response;
        append_cookie(
            &mut ra_response,
            &super::auth::clear_mfa_otp_cookie(state.is_secure_request(&headers)),
        );
        return ra_response;
    }

    finish_otp_login(&state, &headers, &pending, session_ctx)
}

fn verify_login_otp(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user: &crate::identity::User,
    factor: OtpFactor,
    otp_nonce: &str,
    code: &str,
    now_ts: u64,
) -> Result<(), IdentityError> {
    match factor {
        OtpFactor::Email => state.identity.verify_email_otp(
            realm_id,
            otp_nonce,
            user.email(),
            code,
            &super::required_action::email_otp_hmac_key_bytes(state),
            now_ts,
        ),
    }
}

fn finish_otp_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
    session_ctx: SessionContext,
) -> Response {
    revoke_prior_session_cookie(state.identity.as_ref(), headers, &state.cookie_secret);

    let session_ctx = SessionContext {
        mfa_proof: pending.first_factor.proof_after_email_otp(),
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .create_session(&pending.realm_id, &pending.user_id, &session_ctx)
    {
        Ok(session) => {
            let secure = state.is_secure_request(headers);
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(
                &state.cookie_secret,
                &pending.realm_id,
                session.id(),
                secure,
            );
            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(&mut response, &super::auth::clear_mfa_otp_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(state.identity.as_ref(), &pending.realm_id),
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "mfa-otp-challenge: create_session failed");
            internal_error_response()
        }
    }
}

pub async fn setup_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let Some(token) = link_token::read(&headers) else {
        return not_found_response("Setup page is not available.");
    };

    match state.onboarding.verify_setup_token(&token) {
        Ok(()) => {}
        Err(OnboardingError::InvalidSetupToken | OnboardingError::AlreadyConfigured) => {
            return link_token::mark_spent(not_found_response("Setup page is not available."));
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to verify setup token");
            return internal_error_response();
        }
    }

    let tmpl = SetupTemplate::new(
        link_token::link_binding(&state.cookie_secret, &token),
        None,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct SetupForm {
    #[serde(default)]
    pub link_binding: String,
    pub admin_email: String,
    pub admin_display_name: String,
    pub admin_password: FormSecret,
}

pub async fn setup_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let Some(token) = link_token::read(&headers) else {
        return not_found_response("Setup page is not available.");
    };
    if !link_token::binding_matches(&state.cookie_secret, &token, &form.link_binding) {
        return not_found_response("Setup page is not available.");
    }
    match state.onboarding.verify_setup_token(&token) {
        Ok(()) => {}
        Err(OnboardingError::InvalidSetupToken | OnboardingError::AlreadyConfigured) => {
            return link_token::mark_spent(not_found_response("Setup page is not available."));
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to verify setup token on submit");
            return internal_error_response();
        }
    }

    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let binding = form.link_binding.clone();
    let setup_err = |msg: String, status: StatusCode| {
        let tmpl = SetupTemplate::new(
            binding.clone(),
            Some(msg),
            product_name.clone(),
            logo_url.clone(),
        );
        render_status(&tmpl, status)
    };

    if let Err(msg) = validate_setup_form(&form) {
        return setup_err(msg, StatusCode::BAD_REQUEST);
    }

    let password = CleartextPassword::new(form.admin_password.as_bytes().to_vec());

    let base_url = derive_base_url(
        state
            .config
            .as_ref()
            .and_then(|c| c.onboarding.base_url.as_deref()),
        &state.fallback_base_url(),
        &headers,
    );
    match state.onboarding.complete_setup(
        form.admin_email.trim(),
        form.admin_display_name.trim(),
        &password,
        &base_url,
    ) {
        Ok(outcome) => {
            state.set_current_realm(outcome.realm_id.clone());
            link_token::mark_spent(Redirect::to("/ui/setup/sent").into_response())
        }
        Err(OnboardingError::AlreadyConfigured) => {
            link_token::mark_spent(not_found_response("Setup page is not available."))
        }
        Err(OnboardingError::Identity(
            IdentityError::DuplicateEmail | IdentityError::EmailReserved,
        )) => setup_err(
            "An account with that email already exists in this system.".to_string(),
            StatusCode::CONFLICT,
        ),
        Err(OnboardingError::Identity(IdentityError::RealmNotFound)) => setup_err(
            "No realm is configured. Add a realm to hearth.yaml and restart.".to_string(),
            StatusCode::CONFLICT,
        ),
        Err(OnboardingError::Identity(IdentityError::InvalidInput { reason })) => {
            setup_err(format!("Invalid input: {reason}"), StatusCode::BAD_REQUEST)
        }
        Err(OnboardingError::Email(e)) => {
            tracing::error!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "setup: failed to send verification email"
            );
            setup_err(
                "The account was created but the verification email could not be sent. \
                Check the server logs for the verification link, or retry after fixing the email \
                transport."
                    .to_string(),
                StatusCode::BAD_GATEWAY,
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "setup: unexpected failure");
            internal_error_response()
        }
    }
}

pub async fn setup_sent(State(state): State<Arc<WebState>>) -> Response {
    let tmpl = SetupSentTemplate::new(
        state.email_is_log_transport,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

#[derive(Template)]
#[template(path = "ui/link_confirm.html")]
struct LinkConfirmTemplate {
    heading: &'static str,
    message: &'static str,
    button_label: &'static str,
    form_action: String,
    link_binding: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct LinkConfirmCopy {
    pub heading: &'static str,
    pub message: &'static str,
    pub button_label: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct LinkConfirmForm {
    #[serde(default)]
    pub link_binding: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub(super) fn render_link_confirm(
    state: &WebState,
    headers: &HeaderMap,
    token: &str,
    copy: LinkConfirmCopy,
    form_action: String,
    realm_theme_url: Option<String>,
    issue_csrf: bool,
) -> Response {
    let (csrf, fresh_cookie) = if issue_csrf {
        match super::auth::csrf_cookie_value_from_headers(headers) {
            Some(existing) => (Some(existing.to_string()), None),
            None => {
                let (value, cookie) =
                    super::auth::fresh_csrf_cookie(state.is_secure_request(headers));
                (Some(value), Some(cookie))
            }
        }
    } else {
        (None, None)
    };
    let mut resp = render(&LinkConfirmTemplate {
        heading: copy.heading,
        message: copy.message,
        button_label: copy.button_label,
        form_action,
        link_binding: link_token::link_binding(&state.cookie_secret, token),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf,
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url,
        inline_theme_css: state.inline_theme_css(),
    });
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

const VERIFY_EMAIL_COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Confirm your email address",
    message: "Confirm that this address is yours to activate your account.",
    button_label: "Verify email",
};

pub async fn verify_email(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Path(None))
}

pub async fn verify_email_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Path(Some(realm_name)))
}

pub async fn admin_verify_email(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Admin)
}

pub async fn verify_email_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Path(None))
}

pub async fn verify_email_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Path(Some(realm_name)))
}

pub async fn admin_verify_email_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Admin)
}

fn verify_link_invalid(state: &WebState) -> Response {
    let tmpl = VerifyInvalidTemplate::new(
        "Invalid link",
        "This verification link is missing or malformed.",
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render_status(&tmpl, StatusCode::BAD_REQUEST)
}

fn verify_email_page_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let Some(token) = link_token::read(headers) else {
        return verify_link_invalid(state);
    };
    let (realm, action_prefix) = match resolve_for_source(state, source, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    render_link_confirm(
        state,
        headers,
        &token,
        VERIFY_EMAIL_COPY,
        format!("{action_prefix}/verify-email"),
        state.realm_theme_url_for(realm.id()),
        true,
    )
}

fn verify_email_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &LinkConfirmForm,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(state, source, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    let Some(token) =
        link_token::confirmed_token(state, headers, &form.link_binding, &form.csrf, true)
    else {
        return verify_link_invalid(state);
    };
    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let origin = link_token::verification_origin(&state.cookie_secret, headers, &token);

    link_token::mark_spent(
        match state
            .identity
            .verify_email_token_from(realm.id(), &token, origin)
        {
            Ok(_) => {
                let login_url = format!("{action_prefix}/login");
                let mut tmpl = VerifyOkTemplate::new(login_url, product_name, logo_url);
                tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
                tmpl.inline_theme_css = state.inline_theme_css();
                let mut response = render(&tmpl);
                append_cookie(
                    &mut response,
                    &link_token::clear_federated_origin_cookie(state.is_secure_request(headers)),
                );
                response
            }
            Err(IdentityError::VerificationTokenInvalid) => {
                let tmpl = VerifyInvalidTemplate::new(
                "Link expired or already used",
                "This verification link is no longer valid. Request a new verification email from \
                the sign-in page once it becomes available.",
                product_name,
                logo_url,
            );
                render_status(&tmpl, StatusCode::GONE)
            }
            Err(e) => {
                tracing::error!(error = %e, "verify-email: unexpected failure");
                internal_error_response()
            }
        },
    )
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
    pub locale: Option<String>,
}

pub async fn login_form(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(state, headers, query, RealmSource::Path(None), peer_addr)
}

pub async fn login_form_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(
        state,
        headers,
        query,
        RealmSource::Path(Some(realm_name)),
        peer_addr,
    )
}

pub async fn admin_login_form(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    login_form_impl(state, headers, query, RealmSource::Admin, peer_addr)
}

#[allow(clippy::needless_pass_by_value)]
fn login_form_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    query: LoginQuery,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Response {
    let return_to = query.return_to.as_deref().and_then(sanitize_return_to);
    let locale = resolve_login_locale(
        query.locale.as_deref(),
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let (realm, action_prefix) = match resolve_for_source(&state, source, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    let product_name = state.product_name_for(realm.id());
    let show_register = registration_enabled(&realm);
    let mut tmpl = LoginTemplate::new(
        None,
        return_to,
        &action_prefix,
        show_register,
        locale,
        product_name,
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl.federation_buttons = federation_buttons_for(&state, realm.id(), &action_prefix);

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(existing) => (existing.to_string(), None),
        None => {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        }
    };
    tmpl.csrf = Some(csrf_value);

    let provider = state.abuse_guards.captcha_provider().filter(|_| {
        let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
        state
            .abuse_guards
            .challenge_pending(guard_ip_of(&session_ctx))
    });
    if let Some(provider) = provider {
        tmpl.captcha_widget_html = provider.widget_html().to_string();
    }

    let mut resp = render(&tmpl);
    if let Some(provider) = provider {
        super::security::allow_captcha_origins(&mut resp, provider.csp_origins());
    }
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

pub(super) fn federation_buttons_for(
    state: &WebState,
    realm_id: &crate::core::RealmId,
    action_prefix: &str,
) -> Vec<FederationButton> {
    let idps = match state.identity.list_idps(realm_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "list_idps for login page failed");
            return Vec::new();
        }
    };
    idps.into_iter()
        .map(|cfg| FederationButton {
            begin_url: format!(
                "{action_prefix}/federation/begin?idp={}",
                form_urlencoded::byte_serialize(cfg.name.as_bytes()).collect::<String>()
            ),
            display_name: cfg.display_name,
        })
        .collect()
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: FormSecret,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub captcha_token: String,
}

impl std::fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginForm")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("return_to", &self.return_to)
            .field("locale", &self.locale)
            .field("csrf", &"<redacted>")
            .field("captcha_token", &"<redacted>")
            .finish()
    }
}

#[allow(dead_code)]
pub(crate) fn kdf_shed_response(retry_after: std::time::Duration) -> Response {
    let secs = retry_after.as_secs().max(1);
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        "Server is busy verifying credentials. Please retry shortly.\n",
    )
        .into_response();
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    resp
}

pub(crate) fn kdf_shed_html_response(
    state: &super::WebState,
    headers: &HeaderMap,
    retry_after: std::time::Duration,
    email: Option<String>,
    return_to: Option<String>,
    form_action: Option<String>,
) -> Response {
    let secs = retry_after.as_secs().max(1);
    let secure = state.is_secure_request(headers);
    let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
    let tmpl = super::handlers_common::KdfShedTemplate {
        retry_after_secs: secs,
        email: email.unwrap_or_default(),
        return_to,
        form_action,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf: Some(csrf_value),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    let mut resp = super::templates::render_status(&tmpl, StatusCode::SERVICE_UNAVAILABLE);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    if let Ok(v) = HeaderValue::from_str(&csrf_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

pub async fn login_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(state, headers, form, RealmSource::Path(None), peer_addr).await
}

pub async fn login_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(
        state,
        headers,
        form,
        RealmSource::Path(Some(realm_name)),
        peer_addr,
    )
    .await
}

pub async fn admin_login_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_gated(state, headers, form, RealmSource::Admin, peer_addr).await
}

struct LoginRenderCtx {
    action_prefix: String,
    return_to: Option<String>,
    show_register: bool,
    locale: &'static str,
    product_name: String,
    logo_url: String,
    realm_theme: Option<String>,
    inline_theme_css: Option<String>,
}

impl LoginRenderCtx {
    fn error_page(&self, message: &str, status: StatusCode, email: Option<&str>) -> Response {
        let mut tmpl = LoginTemplate::new(
            Some(message.to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        if let Some(email) = email {
            tmpl.email = email.to_string();
        }
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        render_status(&tmpl, status)
    }

    fn generic_error(&self, submitted_email: &str) -> Response {
        self.error_page(
            "Sign-in failed. Check your credentials and try again.",
            StatusCode::UNAUTHORIZED,
            Some(submitted_email),
        )
    }

    fn challenge_page(
        &self,
        submitted_email: &str,
        guards: &crate::abuse::runtime::AbuseGuards,
        headers: &HeaderMap,
    ) -> Response {
        let Some(provider) = guards.captcha_provider() else {
            return self.generic_error(submitted_email);
        };
        let mut tmpl = LoginTemplate::new(
            Some("Complete the check below, then sign in again.".to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        tmpl.email = submitted_email.to_string();
        tmpl.csrf = super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string);
        tmpl.captcha_widget_html = provider.widget_html().to_string();
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        let mut resp = render_status(&tmpl, StatusCode::UNAUTHORIZED);
        super::security::allow_captcha_origins(&mut resp, provider.csp_origins());
        resp
    }

    fn csrf_error(&self, submitted_email: &str, secure: bool) -> Response {
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = LoginTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            self.return_to.clone(),
            &self.action_prefix,
            self.show_register,
            self.locale,
            self.product_name.clone(),
            self.logo_url.clone(),
        );
        tmpl.email = submitted_email.to_string();
        tmpl.csrf = Some(csrf_value);
        tmpl.reload_url = Some(match &self.return_to {
            Some(rt) => format!(
                "{}/login?return_to={}",
                self.action_prefix,
                form_urlencoded::byte_serialize(rt.as_bytes()).collect::<String>()
            ),
            None => format!("{}/login", self.action_prefix),
        });
        tmpl.realm_theme_url.clone_from(&self.realm_theme);
        tmpl.inline_theme_css.clone_from(&self.inline_theme_css);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        resp
    }
}

struct PreparedLogin {
    realm: Realm,
    render_ctx: LoginRenderCtx,
    session_ctx: SessionContext,
    client_ip: String,
    email: String,
    is_admin: bool,
    guard_ip: Option<std::net::IpAddr>,
    captcha_pending: bool,
}

async fn login_submit_gated(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: LoginForm,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Response {
    let prepared = match login_prepare(&state, &headers, &form, source, peer_addr) {
        Ok(prepared) => prepared,
        Err(response) => return response,
    };
    if prepared.captcha_pending
        && !crate::protocol::abuse_challenge::verify_captcha(
            &state.abuse_guards,
            prepared.guard_ip,
            &form.captcha_token,
        )
        .await
    {
        return prepared
            .render_ctx
            .challenge_page(&prepared.email, &state.abuse_guards, &headers);
    }

    let is_admin = prepared.is_admin;
    let shed_email = prepared.email.clone();
    let shed_return_to = form.return_to.clone();
    let shed_state = state.clone();
    let shed_headers = headers.clone();
    let run = move || login_finish(state, headers, form, prepared);
    let gated = if is_admin {
        admin_gate().run(run).await
    } else {
        gate().run(run).await
    };
    let form_action = if is_admin {
        "/ui/admin/login"
    } else {
        "/ui/login"
    };
    match gated {
        Ok(response) => response,
        Err(KdfGateError::Overloaded { retry_after }) => kdf_shed_html_response(
            &shed_state,
            &shed_headers,
            retry_after,
            Some(shed_email),
            shed_return_to,
            Some(form_action.to_string()),
        ),
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn login_prepare(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &LoginForm,
    source: RealmSource,
    peer_addr: SocketAddr,
) -> Result<PreparedLogin, Response> {
    let is_admin = matches!(source, RealmSource::Admin);
    let email = form.email.trim().to_string();
    let return_to = form.return_to.as_deref().and_then(sanitize_return_to);
    let locale = resolve_login_locale(
        form.locale.as_deref(),
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let session_ctx = build_session_context(headers, peer_addr, &state.trusted_proxies);

    let (realm, action_prefix) = match resolve_for_source(state, source, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return Err(resp),
    };

    let render_ctx = LoginRenderCtx {
        action_prefix,
        return_to,
        show_register: registration_enabled(&realm),
        locale,
        product_name: state.product_name_for(realm.id()),
        logo_url: state.logo_url.clone(),
        realm_theme: state.realm_theme_url_for(realm.id()),
        inline_theme_css: state.inline_theme_css(),
    };

    let client_ip = session_ctx.ip_address.clone().unwrap_or_default();

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(headers);
        return Err(render_ctx.csrf_error(&email, secure));
    }

    if let Some(origin_val) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let expected = state.public_origin_str(headers);
        if origin_val != expected {
            tracing::warn!(
                origin = origin_val,
                expected = %expected,
                "login: CSRF origin mismatch"
            );
            return Err(render_ctx.generic_error(&email));
        }
    }

    if let Some(ref methods) = realm.config().allowed_auth_methods {
        if !methods.iter().any(|m| m == "password") {
            tracing::warn!(realm = %realm.id(), "login: password auth blocked by realm policy");
            return Err(render_ctx.generic_error(&email));
        }
    }

    if state
        .identity
        .check_ip_login_rate_limit(realm.id(), &client_ip)
        .is_err()
    {
        tracing::warn!(ip = %client_ip, "login: IP rate limit exceeded");
        return Err(render_ctx.generic_error(&email));
    }

    let guard_ip = guard_ip_of(&session_ctx);
    let mut captcha_pending = false;
    match state
        .abuse_guards
        .pre_auth_login(guard_ip, &email, realm.config().cidr_policy.as_ref())
    {
        PreAuthVerdict::Allow => {}
        PreAuthVerdict::Deny { reason } => {
            tracing::warn!(ip = %client_ip, guard = reason, "login: refused by abuse guard");
            return Err(render_ctx.generic_error(&email));
        }
        PreAuthVerdict::Challenge(challenge) => {
            crate::protocol::abuse_challenge::audit_challenge(
                &state.abuse_guards,
                state.audit.as_ref(),
                &crate::protocol::abuse_challenge::ChallengedAttempt {
                    realm_id: realm.id(),
                    ip: guard_ip,
                    username: Some(&email),
                    surface: crate::protocol::abuse_challenge::Surface::Ui,
                },
                &challenge,
            );
            if state.abuse_guards.captcha_provider().is_none() || form.captcha_token.is_empty() {
                return Err(render_ctx.challenge_page(&email, &state.abuse_guards, headers));
            }
            captcha_pending = true;
        }
    }

    Ok(PreparedLogin {
        realm,
        render_ctx,
        session_ctx,
        client_ip,
        email,
        is_admin,
        guard_ip,
        captcha_pending,
    })
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
fn login_finish(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: LoginForm,
    prepared: PreparedLogin,
) -> Response {
    let PreparedLogin {
        realm,
        render_ctx,
        session_ctx,
        client_ip,
        email,
        is_admin: _,
        guard_ip,
        captcha_pending: _,
    } = prepared;
    let return_to = render_ctx.return_to.clone();
    let session_ctx = SessionContext {
        sign_in: crate::identity::SignInMethod::Password,
        ..session_ctx
    };

    let Ok(Some(user)) = state.identity.get_user_by_email(realm.id(), &email) else {
        state.identity.dummy_verify_password_for_realm(
            realm.id(),
            &CleartextPassword::new(form.password.as_bytes().to_vec()),
        );
        state
            .identity
            .record_ip_login_attempt(realm.id(), &client_ip);
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &crate::audit::CreateAuditEvent {
                realm_id: realm.id().clone(),
                actor: "anonymous".to_string(),
                action: crate::audit::AuditAction::LoginFailed,
                resource_type: "credential".to_string(),
                resource_id: "unknown".to_string(),
                metadata: Some(serde_json::json!({
                    "reason": "unknown_account",
                    "ip": client_ip,
                })),
            },
        );
        state.abuse_guards.record_login_failure(guard_ip);
        return render_ctx.generic_error(&email);
    };

    let password = CleartextPassword::new(form.password.as_bytes().to_vec());
    match state
        .identity
        .verify_password(realm.id(), user.id(), &password)
    {
        Ok(true) => state.abuse_guards.record_login_success(guard_ip),
        Ok(false) => {
            state
                .identity
                .record_ip_login_attempt(realm.id(), &client_ip);
            state.abuse_guards.record_login_failure(guard_ip);
            return render_ctx.generic_error(&email);
        }
        Err(e) => {
            tracing::warn!(error = %e, "login: password verification failed");
            state
                .identity
                .record_ip_login_attempt(realm.id(), &client_ip);
            state.abuse_guards.record_login_failure(guard_ip);
            return render_ctx.generic_error(&email);
        }
    }

    if user.status() == crate::identity::UserStatus::PendingVerification {
        return render_ctx.error_page(
            "Your email is not verified yet. Check your inbox (or the server \
             logs) for the verification link and click it before signing in.",
            StatusCode::FORBIDDEN,
            Some(&email),
        );
    }
    let secure = state.is_secure_request(&headers);
    let step = match super::second_factor::second_factor_step(
        &state,
        &realm,
        &user,
        super::auth::FirstFactor::Password,
    ) {
        Ok(step) => step,
        Err(e) => {
            tracing::warn!(error = %e, "login: second-factor lookup failed");
            return render_ctx.generic_error(&email);
        }
    };
    match step {
        Some(super::second_factor::SecondFactorStep::Totp) => {
            let cookie = issue_mfa_pending_cookie(
                &state.cookie_secret,
                realm.id(),
                user.id(),
                return_to.as_deref(),
                secure,
            );
            state.set_current_realm(realm.id().clone());
            let mut tmpl = LoginTemplate::new(
                None,
                return_to.clone(),
                &render_ctx.action_prefix,
                render_ctx.show_register,
                render_ctx.locale,
                render_ctx.product_name.clone(),
                render_ctx.logo_url.clone(),
            );
            tmpl.show_totp = true;
            tmpl.email = email.clone();
            tmpl.realm_theme_url.clone_from(&render_ctx.realm_theme);
            tmpl.inline_theme_css
                .clone_from(&render_ctx.inline_theme_css);
            let fresh_csrf = match super::auth::csrf_cookie_value_from_headers(&headers) {
                Some(existing) => {
                    tmpl.csrf = Some(existing.to_string());
                    None
                }
                None => {
                    let (value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
                    tmpl.csrf = Some(value);
                    Some(csrf_cookie)
                }
            };
            let mut response = render(&tmpl);
            append_cookie(&mut response, &cookie);
            if let Some(csrf_cookie) = fresh_csrf {
                append_cookie(&mut response, &csrf_cookie);
            }
            return response;
        }
        Some(other) => {
            return super::second_factor::redirect_to_second_factor(
                &state,
                realm.id(),
                user.id(),
                other,
                super::auth::FirstFactor::Password,
                return_to.as_deref(),
                secure,
            );
        }
        None => {}
    }

    let now = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        realm.id(),
        user.id(),
        return_to.as_deref(),
        &session_ctx,
        super::auth::FirstFactor::Password,
        &headers,
        now,
    ) {
        state.set_current_realm(realm.id().clone());
        return ra_response;
    }

    revoke_prior_session_cookie(state.identity.as_ref(), &headers, &state.cookie_secret);

    match state
        .identity
        .create_session(realm.id(), user.id(), &session_ctx)
    {
        Ok(session) => {
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);

            state.set_current_realm(realm.id().clone());

            let location = return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(state.identity.as_ref(), realm.id()),
                    secure,
                ),
            );
            response
        }
        Err(IdentityError::UserNotVerified) => render_ctx.error_page(
            "Your email is not verified yet. Check your inbox (or the server \
             logs) for the verification link and click it before signing in.",
            StatusCode::FORBIDDEN,
            Some(&email),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "login: create_session failed");
            render_ctx.generic_error(&email)
        }
    }
}

pub async fn passkey_login_begin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    passkey_login_begin_impl(state, headers, None)
}

pub async fn passkey_login_begin_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    passkey_login_begin_impl(state, headers, Some(realm_name))
}

pub async fn passkey_login_begin_admin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let realm = match resolve_admin_realm(&state) {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "System realm unavailable").into_response();
        }
    };
    passkey_login_begin_with_realm(state, headers, realm)
}

#[allow(clippy::needless_pass_by_value)]
fn passkey_login_begin_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    path_realm: Option<String>,
) -> Response {
    let realm = match resolve_pre_auth_realm(&state, path_realm, false) {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "Realm not resolvable").into_response();
        }
    };
    passkey_login_begin_with_realm(state, headers, realm)
}

#[allow(clippy::needless_pass_by_value)]
fn passkey_login_begin_with_realm(
    state: Arc<WebState>,
    headers: HeaderMap,
    realm: Realm,
) -> Response {
    use base64::Engine as _;

    let origin = state.public_origin_str(&headers);
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();

    let options = AuthenticationOptions {
        rp_id: rp_id.clone(),
    };

    let challenge = match state
        .identity
        .start_webauthn_authentication(realm.id(), None, &options)
    {
        Ok(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c),
        Err(e) => {
            tracing::error!(error = %e, "passkey-login-begin: start failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Unavailable").into_response();
        }
    };

    let user_verification = realm
        .config()
        .webauthn_user_verification
        .as_deref()
        .unwrap_or("preferred");

    let body = serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "userVerification": user_verification,
        "timeout": 300_000,
    });
    axum::Json(body).into_response()
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginCompleteBody {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default)]
    pub user_handle: Option<String>,
    #[serde(default)]
    pub captcha_token: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

pub async fn passkey_login_complete(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    passkey_login_complete_impl(state, headers, body, None, peer_addr).await
}

pub async fn passkey_login_complete_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    passkey_login_complete_impl(state, headers, body, Some(realm_name), peer_addr).await
}

pub async fn passkey_login_complete_admin(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    let realm = match resolve_admin_realm(&state) {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "System realm unavailable").into_response();
        }
    };
    passkey_login_complete_with_realm(state, headers, body, realm, peer_addr).await
}

fn guard_ip_of(session_ctx: &SessionContext) -> Option<std::net::IpAddr> {
    session_ctx
        .ip_address
        .as_deref()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_complete_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    body: PasskeyLoginCompleteBody,
    path_realm: Option<String>,
    peer_addr: SocketAddr,
) -> Response {
    let realm = match resolve_pre_auth_realm(&state, path_realm, true) {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "Realm not resolvable").into_response();
        }
    };
    passkey_login_complete_with_realm(state, headers, body, realm, peer_addr).await
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_complete_with_realm(
    state: Arc<WebState>,
    headers: HeaderMap,
    body: PasskeyLoginCompleteBody,
    realm: Realm,
    peer_addr: SocketAddr,
) -> Response {
    use base64::Engine as _;
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);

    let guard_ip = guard_ip_of(&session_ctx);
    if let Err(response) = crate::protocol::abuse_challenge::gate_api_sign_in(
        &state.abuse_guards,
        state.audit.as_ref(),
        &crate::protocol::abuse_challenge::ChallengedAttempt {
            realm_id: realm.id(),
            ip: guard_ip,
            username: None,
            surface: crate::protocol::abuse_challenge::Surface::Ui,
        },
        state.abuse_guards.pre_auth_passkey(guard_ip),
        body.captcha_token.as_deref(),
    )
    .await
    {
        return response;
    }
    let failed = || {
        state.abuse_guards.record_login_failure(guard_ip);
        (StatusCode::UNAUTHORIZED, "Authentication failed").into_response()
    };

    let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let Ok(credential_id) = b64.decode(&body.credential_id) else {
        return (StatusCode::BAD_REQUEST, "Invalid credential_id").into_response();
    };
    let Ok(client_data_json) = b64.decode(&body.client_data_json) else {
        return (StatusCode::BAD_REQUEST, "Invalid client_data_json").into_response();
    };
    let Ok(authenticator_data) = b64.decode(&body.authenticator_data) else {
        return (StatusCode::BAD_REQUEST, "Invalid authenticator_data").into_response();
    };
    let Ok(signature) = b64.decode(&body.signature) else {
        return (StatusCode::BAD_REQUEST, "Invalid signature").into_response();
    };
    let user_handle_bytes = body.user_handle.as_deref().and_then(|h| b64.decode(h).ok());

    let origin = state.public_origin_str(&headers);

    let Some(ref uh_bytes) = user_handle_bytes else {
        tracing::warn!("passkey-login-complete: no user_handle in assertion");
        return failed();
    };
    let user_id_result = std::str::from_utf8(uh_bytes)
        .ok()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .or_else(|| uuid::Uuid::from_slice(uh_bytes).ok());
    let Some(uuid) = user_id_result else {
        tracing::warn!("passkey-login-complete: cannot parse user_handle as UUID");
        return failed();
    };
    let user_id = crate::core::UserId::new(uuid);

    let exists = state
        .identity
        .get_user(realm.id(), &user_id)
        .ok()
        .flatten()
        .is_some();
    if !exists {
        tracing::warn!(user_id = %user_id, "passkey-login-complete: user not in resolved realm");
        return failed();
    }

    passkey_complete_for_user(
        &state,
        &realm,
        &user_id,
        &credential_id,
        &client_data_json,
        &authenticator_data,
        &signature,
        user_handle_bytes.as_ref(),
        &origin,
        &session_ctx,
        &headers,
        state.is_secure_request(&headers),
        body.return_to
            .as_deref()
            .and_then(sanitize_return_to)
            .as_deref(),
    )
}

fn passkey_second_factor_gate(
    state: &Arc<WebState>,
    realm: &Realm,
    user_id: &crate::core::UserId,
    user_verified: bool,
    secure: bool,
    return_to: Option<&str>,
) -> Option<Response> {
    let require_mfa_after_passkey = realm.config().passkey_requires_mfa.unwrap_or(false);

    if user_verified && !require_mfa_after_passkey {
        return None;
    }

    let refuse = || (StatusCode::UNAUTHORIZED, "Authentication failed").into_response();
    let user = match state.identity.get_user(realm.id(), user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return Some(refuse()),
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: user lookup failed");
            return Some(refuse());
        }
    };
    let mfa_required = match state
        .identity
        .effective_mfa_requirement(realm.id(), user_id, None)
    {
        Ok(required) => required,
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: MFA-requirement lookup failed");
            return Some(refuse());
        }
    };
    let first = if user_verified {
        super::auth::FirstFactor::VerifiedPasskey
    } else {
        super::auth::FirstFactor::Passkey
    };
    let owed = match super::second_factor::non_passkey_factor_step(state, realm, &user, first) {
        Ok(Some(super::second_factor::SecondFactorStep::Otp(_)))
            if !user_verified && mfa_required =>
        {
            None
        }
        Ok(step) => step,
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: second-factor lookup failed");
            return Some(refuse());
        }
    };

    if let Some(step) = owed {
        let redirect = super::second_factor::redirect_to_second_factor(
            state,
            realm.id(),
            user_id,
            step,
            first,
            return_to,
            secure,
        );
        let mut response =
            axum::Json(serde_json::json!({ "redirect": step.path() })).into_response();
        for cookie in redirect
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            append_cookie(&mut response, cookie);
        }
        return Some(response);
    }

    if !user_verified && mfa_required {
        return Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "This sign-in needs your passkey to verify you with a PIN or \
                              biometric. Try again and complete the verification step."
                })),
            )
                .into_response(),
        );
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn passkey_complete_for_user(
    state: &Arc<WebState>,
    realm: &Realm,
    user_id: &crate::core::UserId,
    credential_id: &[u8],
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    user_handle_bytes: Option<&Vec<u8>>,
    origin: &str,
    session_ctx: &SessionContext,
    headers: &HeaderMap,
    secure: bool,
    return_to: Option<&str>,
) -> Response {
    let _ = user_id;

    if let Some(ref methods) = realm.config().allowed_auth_methods {
        if !methods.iter().any(|m| m == "passkey") {
            tracing::warn!(realm = %realm.id(), "passkey-login: blocked by realm policy");
            return (StatusCode::FORBIDDEN, "Authentication method not permitted").into_response();
        }
    }

    let params = CompleteAuthenticationParams {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle: user_handle_bytes.map(Vec::as_slice),
        origin,
    };

    let guard_ip = guard_ip_of(session_ctx);
    let auth_result = match state
        .identity
        .complete_webauthn_authentication(realm.id(), &params)
    {
        Ok(r) => {
            state.abuse_guards.record_login_success(guard_ip);
            r
        }
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login-complete: authentication failed");
            state.abuse_guards.record_login_failure(guard_ip);
            return (StatusCode::UNAUTHORIZED, "Authentication failed").into_response();
        }
    };

    let user_verified = auth_result.user_verified();

    let user = auth_result.user_id();
    if let Some(response) =
        passkey_second_factor_gate(state, realm, user, user_verified, secure, return_to)
    {
        return response;
    }

    let mfa_proof = if user_verified {
        crate::identity::MfaProof::ProvedWebAuthn
    } else {
        crate::identity::MfaProof::PasskeyPossession
    };

    let now = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    let mut session_ctx = session_ctx.clone();
    session_ctx.mfa_proof = mfa_proof;
    session_ctx.sign_in = crate::identity::SignInMethod::Passkey;
    if let Some(ra) = super::required_action::required_action_check_browser(
        state,
        realm.id(),
        auth_result.user_id(),
        return_to,
        &session_ctx,
        super::auth::FirstFactor::Passkey,
        headers,
        now,
    ) {
        state.set_current_realm(realm.id().clone());
        return super::second_factor::redirect_as_json(&ra);
    }

    revoke_prior_session_cookie(state.identity.as_ref(), headers, &state.cookie_secret);

    match state
        .identity
        .create_session(realm.id(), auth_result.user_id(), &session_ctx)
    {
        Ok(session) => {
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);

            state.set_current_realm(realm.id().clone());

            let mut response = axum::Json(serde_json::json!({
                "redirect": return_to.unwrap_or("/ui"),
            }))
            .into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(state.identity.as_ref(), realm.id()),
                    secure,
                ),
            );
            response
        }
        Err(IdentityError::UserNotVerified) => axum::Json(serde_json::json!({
            "error": "Email not verified. Check your inbox for the verification link."
        }))
        .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: create_session failed");
            (StatusCode::UNAUTHORIZED, "Authentication failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MfaChallengeForm {
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn mfa_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return Redirect::to("/ui/login").into_response();
    };

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(existing) => (existing.to_string(), None),
        None => {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        }
    };

    let mut tmpl = MfaChallengeTemplate::new(
        None,
        state.product_name.clone(),
        state.logo_url.clone(),
        pending.return_to,
    );
    tmpl.csrf = Some(csrf_value);

    let mut resp = render(&tmpl);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_challenge_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaChallengeForm>,
) -> Response {
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(&headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = MfaChallengeTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            state.product_name.clone(),
            state.logo_url.clone(),
            pending.return_to.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        tmpl.reload_url = Some(tmpl.form_action.clone());
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        return resp;
    }

    let code = form.code.trim();

    let is_totp = code.len() == 6 && code.chars().all(|c| c.is_ascii_digit());
    let verify_result = if is_totp {
        state
            .identity
            .verify_totp(&pending.realm_id, &pending.user_id, code)
    } else {
        let identity = Arc::clone(&state.identity);
        let realm_id = pending.realm_id.clone();
        let user_id = pending.user_id.clone();
        let candidate = code.to_string();
        match gate()
            .run(move || identity.verify_recovery_code(&realm_id, &user_id, &candidate))
            .await
        {
            Ok(result) => result,
            Err(KdfGateError::Overloaded { retry_after }) => {
                return kdf_shed_html_response(
                    &state,
                    &headers,
                    retry_after,
                    None,
                    pending.return_to.clone(),
                    Some("/ui/mfa-challenge".to_string()),
                );
            }
            Err(KdfGateError::Join(e)) => {
                tracing::warn!(error = %e, "mfa-challenge: recovery-code task failed");
                return internal_error_response();
            }
        }
    };

    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let return_to = pending.return_to.clone();
    let mfa_err = |msg: String, status: StatusCode| {
        let tmpl = MfaChallengeTemplate::new(
            Some(msg),
            product_name.clone(),
            logo_url.clone(),
            return_to.clone(),
        );
        render_status(&tmpl, status)
    };

    match verify_result {
        Ok(()) => {}
        Err(IdentityError::RateLimited) => {
            return mfa_err(
                "Too many failed attempts. Please wait a few minutes and try again.".to_string(),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(IdentityError::InvalidMfaCode | IdentityError::MfaNotEnabled) => {
            return mfa_err(
                "Invalid code. Please try again.".to_string(),
                StatusCode::UNAUTHORIZED,
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "mfa-challenge: verification failed");
            return mfa_err(
                "Invalid code. Please try again.".to_string(),
                StatusCode::UNAUTHORIZED,
            );
        }
    }

    {
        let nonce = &pending.nonce;
        let exp_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(super::auth::MFA_PENDING_TTL_SECS);
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, nonce, exp_secs)
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
            Err(e) => {
                tracing::warn!(error = %e, "mfa-challenge: nonce redemption failed");
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
        }
    }

    let now_ra = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: MfaProof::Proved,
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.first_factor,
        &headers,
        now_ra,
    ) {
        state.set_current_realm(pending.realm_id.clone());
        return ra_response;
    }

    revoke_prior_session_cookie(state.identity.as_ref(), &headers, &state.cookie_secret);

    let session_ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .create_session(&pending.realm_id, &pending.user_id, &session_ctx)
    {
        Ok(session) => {
            let secure = state.is_secure_request(&headers);
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(
                &state.cookie_secret,
                &pending.realm_id,
                session.id(),
                secure,
            );

            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(state.identity.as_ref(), &pending.realm_id),
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "mfa-challenge: create_session failed");
            internal_error_response()
        }
    }
}

fn mfa_expired_response(product_name: String, logo_url: String) -> Response {
    let tmpl = MfaChallengeTemplate::new(
        Some("Your session has expired. Please sign in again.".to_string()),
        product_name,
        logo_url,
        None,
    );
    render_status(&tmpl, StatusCode::UNAUTHORIZED)
}

fn forced_enrolment_refusal(
    state: &Arc<WebState>,
    pending: &super::auth::MfaPending,
) -> Option<Response> {
    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id),
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return Some(Redirect::to("/ui/login").into_response());
    };
    match super::second_factor::second_factor_step(state, &realm, &user, pending.first_factor) {
        Ok(Some(super::second_factor::SecondFactorStep::EnrolTotp)) => None,
        Ok(Some(step)) => Some(Redirect::to(step.path()).into_response()),
        Ok(None) => Some(Redirect::to("/ui/login").into_response()),
        Err(e) => {
            tracing::warn!(error = %e, "forced enrolment: factor lookup failed");
            Some(internal_error_response())
        }
    }
}

pub async fn mfa_enroll_required_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return Redirect::to("/ui/login").into_response();
    };
    if let Some(refusal) = forced_enrolment_refusal(&state, &pending) {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let identity = state.identity.clone();
    let enroll_result =
        tokio::task::spawn_blocking(move || identity.enroll_totp(&realm_id, &user_id)).await;

    let enroll_result = match enroll_result {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "forced enroll_totp spawn_blocking panicked");
            Err(IdentityError::Storage(Box::new(e)))
        }
    };

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_csrf_cookie) =
        match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
            Some(existing) => (existing.to_string(), None),
            None => {
                let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
                (val, Some(cookie))
            }
        };

    match enroll_result {
        Ok(enrollment) => {
            use super::account::generate_qr_svg;
            let qr_svg = generate_qr_svg(&enrollment.provisioning_uri);
            let mut tmpl = MfaEnrollRequiredTemplate::new(
                None,
                enrollment.secret_base32,
                enrollment.provisioning_uri,
                qr_svg,
                enrollment.recovery_codes.as_slice().to_vec(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.csrf = Some(csrf_value);
            let mut resp = render(&tmpl);
            if let Some(cookie) = fresh_csrf_cookie {
                append_cookie(&mut resp, &cookie);
            }
            resp
        }
        Err(IdentityError::MfaAlreadyEnabled) => Redirect::to("/ui/mfa-challenge").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "forced enroll_totp failed");
            let tmpl = MfaEnrollRequiredTemplate::new(
                Some("Unable to start MFA enrollment. Please try signing in again.".to_string()),
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollRequiredForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_enroll_required_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaEnrollRequiredForm>,
) -> Response {
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw) else {
        return Redirect::to("/ui/login").into_response();
    };

    let csrf_ok = match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(&headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = MfaEnrollRequiredTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        return resp;
    }

    if let Some(refusal) = forced_enrolment_refusal(&state, &pending) {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        identity.verify_totp_enrollment(&realm_id, &user_id, &code)
    })
    .await;

    let verify_result = match verify_result {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "forced verify_totp_enrollment panicked");
            Err(IdentityError::Storage(Box::new(e)))
        }
    };

    let err_status = |msg: &str, status: StatusCode| {
        let tmpl = MfaEnrollRequiredTemplate::new(
            Some(msg.to_string()),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        render_status(&tmpl, status)
    };
    let err_response = |msg: &str| err_status(msg, StatusCode::UNPROCESSABLE_ENTITY);

    match verify_result {
        Ok(()) => {}
        Err(IdentityError::RateLimited) => {
            return err_status(
                "Too many failed attempts. Please wait a few minutes and try again.",
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(IdentityError::InvalidMfaCode) => {
            return err_response("Invalid code. Please re-scan the QR code and try again.");
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/ui/mfa-enroll-required").into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "forced verify_totp_enrollment failed");
            return err_response("Unable to activate MFA right now. Please try again.");
        }
    }

    let secure = state.is_secure_request(&headers);

    {
        let exp_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(super::auth::MFA_PENDING_TTL_SECS);
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
            Err(e) => {
                tracing::warn!(error = %e, "forced enrol: nonce redemption failed");
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
        }
    }

    let now_ra = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: MfaProof::Proved,
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.first_factor,
        &headers,
        now_ra,
    ) {
        state.set_current_realm(pending.realm_id.clone());
        return ra_response;
    }

    revoke_prior_session_cookie(state.identity.as_ref(), &headers, &state.cookie_secret);

    let session_ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .create_session(&pending.realm_id, &pending.user_id, &session_ctx)
    {
        Ok(session) => {
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(
                &state.cookie_secret,
                &pending.realm_id,
                session.id(),
                secure,
            );

            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(state.identity.as_ref(), &pending.realm_id),
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "forced enrollment: create_session failed");
            internal_error_response()
        }
    }
}

pub async fn dashboard(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
) -> Response {
    let is_admin = is_admin(&state, &session);
    let config_warnings = if is_admin {
        state.config_warnings.clone()
    } else {
        Vec::new()
    };

    let (user_count, realm_count, app_count, org_count) = if is_admin {
        let probe = crate::core::PageRequest::new(0, 1);
        let realm_count = state
            .identity
            .list_realms(&probe)
            .map(|p| p.total as usize)
            .unwrap_or(0);

        let system_id = crate::identity::keys::system_realm_id();
        let mut user_count = 0usize;
        let mut app_count = 0usize;
        let mut org_count = 0usize;

        user_count += state
            .identity
            .list_users(&system_id, &probe)
            .map(|p| p.total as usize)
            .unwrap_or(0);

        if let Ok(realms_page) = state.identity.list_realms(&crate::core::PageRequest::new(
            0,
            crate::core::MAX_PAGE_LIMIT,
        )) {
            for realm in realms_page.items {
                user_count += state
                    .identity
                    .list_users(realm.id(), &probe)
                    .map(|p| p.total as usize)
                    .unwrap_or(0);
                app_count += state
                    .identity
                    .list_clients(realm.id(), &probe)
                    .map(|p| p.total as usize)
                    .unwrap_or(0);
                org_count += state
                    .identity
                    .list_organizations(realm.id(), &probe)
                    .map(|p| p.total as usize)
                    .unwrap_or(0);
            }
        }

        (user_count, realm_count, app_count, org_count)
    } else {
        (0, 0, 0, 0)
    };

    let greeting_name = greeting_name_for(&session);

    render(&DashboardTemplate {
        chrome: true,
        active: "dashboard",
        user_email: Some(session.user_email.clone()),
        is_admin,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        config_warnings,
        orphaned_realms: if is_admin {
            state.orphaned_realms.clone()
        } else {
            Vec::new()
        },
        user_count,
        realm_count,
        app_count,
        org_count,
        greeting_name,
    })
}

fn greeting_name_for(session: &super::auth::UiSession) -> String {
    let display = session.user_display_name.trim();
    if !display.is_empty() && display != session.user_email {
        return display.to_string();
    }
    session
        .user_email
        .split_once('@')
        .map(|(local, _)| local)
        .filter(|s| !s.is_empty())
        .unwrap_or(&session.user_email)
        .to_string()
}

pub(crate) fn is_admin(state: &WebState, session: &super::auth::UiSession) -> bool {
    match state
        .rbac
        .resolve_permissions(&session.user_id, &session.realm_id, None, None)
    {
        Ok(resolved) => resolved
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin"),
        Err(_) => false,
    }
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn logout_submit(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    session: super::auth::UiSession,
    Form(form): Form<LogoutForm>,
) -> Response {
    if let Err(resp) = super::auth::verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let secure = state.is_secure_request(&headers);

    let redirect_realm: Option<String> =
        if session.realm_id == crate::identity::keys::system_realm_id() {
            Some(super::auth::SYSTEM_REALM_SENTINEL.to_string())
        } else {
            state
                .identity
                .get_realm(&session.realm_id)
                .ok()
                .flatten()
                .map(|r| r.name().to_string())
        };

    match state
        .identity
        .revoke_session(&session.realm_id, &session.session_id)
    {
        Ok(()) | Err(crate::identity::IdentityError::SessionNotFound) => {}
        Err(e) => {
            tracing::warn!(error = %e, "logout: revoke_session failed");
        }
    }

    let login_url = super::auth::login_url_for_realm(redirect_realm.as_deref());
    let mut response = Redirect::to(&login_url).into_response();
    for cookie in super::auth::clearing_cookies(secure) {
        append_cookie(&mut response, &cookie);
    }
    if let Some(ref name) = redirect_realm {
        append_cookie(&mut response, &super::auth::last_realm_cookie(name, secure));
    }
    response
}

pub(super) fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(v) = header::HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
}

fn validate_setup_form(form: &SetupForm) -> Result<(), String> {
    if form.admin_email.trim().is_empty() {
        return Err("Admin email is required.".to_string());
    }
    if !form.admin_email.contains('@') {
        return Err("Admin email does not look like an email address.".to_string());
    }
    if form.admin_display_name.trim().is_empty() {
        return Err("Display name is required.".to_string());
    }
    if form.admin_password.len() < 12 {
        return Err("Password must be at least 12 characters.".to_string());
    }
    Ok(())
}

fn derive_base_url(
    configured_base_url: Option<&str>,
    fallback_origin: &str,
    _headers: &HeaderMap,
) -> String {
    configured_base_url
        .unwrap_or(fallback_origin)
        .trim_end_matches('/')
        .to_string()
}

const DEFAULT_LOGIN_LOCALE: &str = "en";

#[derive(Clone, Copy)]
struct LoginLocaleText {
    heading_text: &'static str,
    email_label: &'static str,
    password_label: &'static str,
    submit_label: &'static str,
    or_continue_with_label: &'static str,
    or_label: &'static str,
    sign_in_with_label: &'static str,
    forgot_password_label: &'static str,
    create_account_label: &'static str,
    passkey_sign_in_label: &'static str,
    passkey_authenticating_label: &'static str,
    passkey_unavailable_error: &'static str,
    passkey_cancelled_error: &'static str,
    passkey_failed_error: &'static str,
}

const LOGIN_LOCALE_EN: LoginLocaleText = LoginLocaleText {
    heading_text: "Sign in to your account",
    email_label: "Email",
    password_label: "Password",
    submit_label: "Sign in",
    or_continue_with_label: "or continue with",
    or_label: "or",
    sign_in_with_label: "Sign in with",
    forgot_password_label: "Forgot password?",
    create_account_label: "Create account",
    passkey_sign_in_label: "Sign in with passkey",
    passkey_authenticating_label: "Authenticating…",
    passkey_unavailable_error: "Passkey authentication is not available.",
    passkey_cancelled_error: "Authentication was cancelled.",
    passkey_failed_error: "Passkey authentication failed.",
};

const LOGIN_LOCALE_ES: LoginLocaleText = LoginLocaleText {
    heading_text: "Inicia sesión en tu cuenta",
    email_label: "Correo electrónico",
    password_label: "Contraseña",
    submit_label: "Iniciar sesión",
    or_continue_with_label: "o continúa con",
    or_label: "o",
    sign_in_with_label: "Iniciar sesión con",
    forgot_password_label: "¿Olvidaste tu contraseña?",
    create_account_label: "Crear cuenta",
    passkey_sign_in_label: "Iniciar sesión con passkey",
    passkey_authenticating_label: "Autenticando…",
    passkey_unavailable_error: "La autenticación con passkey no está disponible.",
    passkey_cancelled_error: "La autenticación fue cancelada.",
    passkey_failed_error: "La autenticación con passkey falló.",
};

fn login_locale_text(locale: &str) -> LoginLocaleText {
    if locale == "es" {
        LOGIN_LOCALE_ES
    } else {
        LOGIN_LOCALE_EN
    }
}

fn resolve_login_locale(requested: Option<&str>, accept_language: Option<&str>) -> &'static str {
    if let Some(locale) = requested.and_then(normalize_login_locale) {
        return locale;
    }

    if let Some(header) = accept_language {
        for candidate in header.split(',') {
            if let Some(locale) = normalize_login_locale(candidate) {
                return locale;
            }
        }
    }

    DEFAULT_LOGIN_LOCALE
}

fn normalize_login_locale(input: &str) -> Option<&'static str> {
    let raw = input.trim().split(';').next()?.trim();
    if raw.is_empty() {
        return None;
    }

    let normalized = raw.to_ascii_lowercase().replace('_', "-");
    if normalized == "es" || normalized.starts_with("es-") {
        return Some("es");
    }
    if normalized == "en" || normalized.starts_with("en-") {
        return Some("en");
    }

    None
}

fn with_locale_query(path: &str, locale: &str) -> String {
    if locale == DEFAULT_LOGIN_LOCALE {
        return path.to_string();
    }
    let encoded = form_urlencoded::byte_serialize(locale.as_bytes()).collect::<String>();
    format!("{path}?locale={encoded}")
}

#[derive(Template)]
#[template(path = "ui/forgot_password.html")]
struct ForgotPasswordTemplate {
    error: Option<String>,
    form_action: String,
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    captcha_widget_html: String,
}

impl ForgotPasswordTemplate {
    fn new(
        error: Option<String>,
        action_prefix: &str,
        product_name: String,
        logo_url: String,
        captcha_widget_html: String,
    ) -> Self {
        Self {
            error,
            form_action: format!("{action_prefix}/forgot-password"),
            login_url: format!("{action_prefix}/login"),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
            captcha_widget_html,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/forgot_password_sent.html")]
struct ForgotPasswordSentTemplate {
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl ForgotPasswordSentTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/reset_password.html")]
struct ResetPasswordTemplate {
    link_binding: String,
    setup: bool,
    error: Option<String>,
    form_action: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl ResetPasswordTemplate {
    fn new(
        link_binding: String,
        error: Option<String>,
        action_prefix: &str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            link_binding,
            setup: false,
            error,
            form_action: format!("{action_prefix}/reset-password"),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/reset_password_ok.html")]
struct ResetPasswordOkTemplate {
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl ResetPasswordOkTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub async fn forgot_password_form(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_form_impl(state, RealmSource::Path(None))
}

pub async fn forgot_password_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    forgot_password_form_impl(state, RealmSource::Path(Some(realm_name)))
}

pub async fn admin_forgot_password_form(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_form_impl(state, RealmSource::Admin)
}

#[allow(clippy::needless_pass_by_value)]
fn forgot_password_form_impl(state: Arc<WebState>, source: RealmSource) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    let mut tmpl = ForgotPasswordTemplate::new(
        None,
        &action_prefix,
        state.product_name.clone(),
        state.logo_url.clone(),
        state.captcha_provider.widget_html().to_string(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordForm {
    pub email: String,
    #[serde(default)]
    pub captcha_token: String,
}

pub async fn forgot_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(state, headers, form, RealmSource::Path(None), captcha_ok)
}

pub async fn forgot_password_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(
        state,
        headers,
        form,
        RealmSource::Path(Some(realm_name)),
        captcha_ok,
    )
}

pub async fn admin_forgot_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<ForgotPasswordForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    forgot_password_submit_impl(state, headers, form, RealmSource::Admin, captcha_ok)
}

fn spawn_off_request_path<F>(job: F)
where
    F: FnOnce() + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn_blocking(job);
        }
        Err(_) => job(),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn forgot_password_submit_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: ForgotPasswordForm,
    source: RealmSource,
    captcha_ok: bool,
) -> Response {
    let email = form.email.trim();
    let (realm, action_prefix) = match resolve_for_source(&state, source, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };

    if !captcha_ok {
        let mut tmpl = ForgotPasswordTemplate::new(
            Some("CAPTCHA verification failed. Please try again.".to_string()),
            &action_prefix,
            state.product_name.clone(),
            state.logo_url.clone(),
            state.captcha_provider.widget_html().to_string(),
        );
        tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
        tmpl.inline_theme_css = state.inline_theme_css();
        return render(&tmpl);
    }

    let sent_url = format!("{action_prefix}/forgot-password/sent");

    match state.identity.request_password_reset(realm.id(), email) {
        Ok(Some(token)) => {
            let base = derive_base_url(
                state
                    .config
                    .as_ref()
                    .and_then(|c| c.onboarding.base_url.as_deref()),
                &state.fallback_base_url(),
                &headers,
            );
            let reset_url = format!("{base}{action_prefix}/reset-password?token={token}");
            if let Some(email_service) = state.email.clone() {
                let realm_branding = realm.config().email_branding.clone();
                let stored = realm
                    .config()
                    .email_templates
                    .get("password_reset")
                    .cloned();
                let recipient = email.to_string();
                let guards = Arc::clone(&state.abuse_guards);
                let audit = Arc::clone(&state.audit);
                let realm_id = realm.id().clone();
                spawn_off_request_path(move || {
                    if !crate::protocol::outbound_email::admit(
                        &guards,
                        audit.as_ref(),
                        &realm_id,
                        &recipient,
                        crate::protocol::outbound_email::EmailFlow::PasswordReset,
                    ) {
                        return;
                    }
                    if let Err(e) = email_service.send_password_reset_email(
                        &recipient,
                        &reset_url,
                        realm_branding.as_ref(),
                        stored.as_ref(),
                        None,
                    ) {
                        tracing::warn!(
                            error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                            "forgot_password: failed to send email"
                        );
                    }
                });
            } else {
                tracing::warn!(
                    reset_url = %crate::protocol::redact::Redact(&reset_url),
                    "password reset URL (no email transport configured)"
                );
            }
        }
        Ok(None) | Err(IdentityError::RateLimited) => {}
        Err(e) => {
            tracing::warn!(error = %e, "forgot_password: error requesting reset");
        }
    }

    Redirect::to(&sent_url).into_response()
}

pub async fn forgot_password_sent(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_sent_impl(state, RealmSource::Path(None))
}

pub async fn forgot_password_sent_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    forgot_password_sent_impl(state, RealmSource::Path(Some(realm_name)))
}

pub async fn admin_forgot_password_sent(State(state): State<Arc<WebState>>) -> Response {
    forgot_password_sent_impl(state, RealmSource::Admin)
}

#[allow(clippy::needless_pass_by_value)]
fn forgot_password_sent_impl(state: Arc<WebState>, source: RealmSource) -> Response {
    let action_prefix = match resolve_for_source(&state, source, false) {
        PreAuthRealm::Ok { action_prefix, .. } => action_prefix,
        PreAuthRealm::Handled(resp) => return resp,
    };
    let tmpl = ForgotPasswordSentTemplate::new(
        format!("{action_prefix}/login"),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

pub async fn reset_password_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Path(None))
}

pub async fn reset_password_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Path(Some(realm_name)))
}

pub async fn admin_reset_password_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    reset_password_form_impl(state, &headers, RealmSource::Admin)
}

#[allow(clippy::needless_pass_by_value)]
fn reset_password_form_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    match link_token::read(headers) {
        Some(token) => {
            let binding = link_token::link_binding(&state.cookie_secret, &token);
            render(&reset_template(
                &state,
                &realm,
                &action_prefix,
                Some(&token),
                binding,
                None,
            ))
        }
        None => render_status(
            &reset_template(
                &state,
                &realm,
                &action_prefix,
                None,
                String::new(),
                Some("Missing or invalid reset link.".to_string()),
            ),
            StatusCode::BAD_REQUEST,
        ),
    }
}

fn reset_template(
    state: &WebState,
    realm: &Realm,
    action_prefix: &str,
    token: Option<&str>,
    link_binding: String,
    error: Option<String>,
) -> ResetPasswordTemplate {
    let mut tmpl = ResetPasswordTemplate::new(
        link_binding,
        error,
        action_prefix,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.setup = token.is_some_and(|t| {
        matches!(
            state.identity.password_link_kind(realm.id(), t),
            Ok(Some(crate::identity::PasswordEmailKind::Setup))
        )
    });
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl
}

#[derive(Deserialize)]
pub struct ResetPasswordFormData {
    #[serde(default)]
    pub link_binding: String,
    pub password: FormSecret,
    pub password_confirm: FormSecret,
}

impl std::fmt::Debug for ResetPasswordFormData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordFormData")
            .field("link_binding", &self.link_binding)
            .field("password", &"<redacted>")
            .field("password_confirm", &"<redacted>")
            .finish()
    }
}

const MIN_BROWSER_PASSWORD_LENGTH: usize = 12;

const RESET_LINK_INVALID: &str =
    "This reset link is invalid or has expired. Please request a new one.";

struct PreparedReset {
    realm: Realm,
    action_prefix: String,
    token: FormSecret,
}

fn reset_prepare(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &ResetPasswordFormData,
    source: RealmSource,
) -> Result<PreparedReset, Response> {
    let (realm, action_prefix) = match resolve_for_source(state, source, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return Err(resp),
    };
    let Some(token) = link_token::read(headers)
        .filter(|t| link_token::binding_matches(&state.cookie_secret, t, &form.link_binding))
    else {
        return Err(render_status(
            &reset_template(
                state,
                &realm,
                &action_prefix,
                None,
                String::new(),
                Some(RESET_LINK_INVALID.to_string()),
            ),
            StatusCode::BAD_REQUEST,
        ));
    };
    let reset_err = |msg: String| {
        render(&reset_template(
            state,
            &realm,
            &action_prefix,
            Some(&token),
            form.link_binding.clone(),
            Some(msg),
        ))
    };
    if *form.password != *form.password_confirm {
        return Err(reset_err("Passwords do not match.".to_string()));
    }
    if form.password.len() < MIN_BROWSER_PASSWORD_LENGTH {
        return Err(reset_err(format!(
            "Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."
        )));
    }
    Ok(PreparedReset {
        realm,
        action_prefix,
        token,
    })
}

pub async fn reset_password_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Path(None)).await
}

pub async fn reset_password_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_reset_password_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordFormData>,
) -> Response {
    reset_password_submit_gated(state, headers, form, RealmSource::Admin).await
}

async fn reset_password_submit_gated(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: ResetPasswordFormData,
    source: RealmSource,
) -> Response {
    let prepared = match reset_prepare(&state, &headers, &form, source) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let shed_state = Arc::clone(&state);
    match gate()
        .run(move || reset_password_submit_impl(state, form, prepared))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => {
            kdf_shed_html_response(&shed_state, &headers, retry_after, None, None, None)
        }
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn reset_password_submit_impl(
    state: Arc<WebState>,
    form: ResetPasswordFormData,
    prepared: PreparedReset,
) -> Response {
    let PreparedReset {
        realm,
        action_prefix,
        token,
    } = prepared;
    let reset_err = |binding: String, msg: String| {
        render(&reset_template(
            &state,
            &realm,
            &action_prefix,
            Some(&token),
            binding,
            Some(msg),
        ))
    };

    let password = CleartextPassword::new(form.password.as_bytes().to_vec());

    match state
        .identity
        .reset_password_with_token(realm.id(), &token, &password)
    {
        Ok(_user_id) => {
            let login_url = format!("{action_prefix}/login");
            let mut tmpl = ResetPasswordOkTemplate::new(
                login_url,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
            tmpl.inline_theme_css = state.inline_theme_css();
            link_token::mark_spent(render(&tmpl))
        }
        Err(IdentityError::PasswordResetTokenInvalid) => {
            link_token::mark_spent(reset_err(String::new(), RESET_LINK_INVALID.to_string()))
        }
        Err(IdentityError::InvalidInput { ref reason }) => {
            let mut msg = reason.clone();
            if let Some(first) = msg.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            reset_err(form.link_binding.clone(), format!("{msg}."))
        }
        Err(IdentityError::PasswordReused) => reset_err(
            form.link_binding.clone(),
            "That password has been used before. Please choose a different one.".to_string(),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "reset_password: error resetting password");
            reset_err(
                form.link_binding.clone(),
                "Failed to reset password. Please try again.".to_string(),
            )
        }
    }
}

const MAGIC_LINK_COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Sign in",
    message: "Continue to sign in with the link from your email.",
    button_label: "Sign in",
};

pub async fn magic_link_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    magic_link_page_impl(&state, &headers, RealmSource::Path(None))
}

pub async fn magic_link_page_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    magic_link_page_impl(&state, &headers, RealmSource::Path(Some(realm_name)))
}

pub async fn magic_link_redeem(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    magic_link_post(state, &headers, peer_addr, &form, RealmSource::Path(None))
}

pub async fn magic_link_redeem_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    magic_link_post(
        state,
        &headers,
        peer_addr,
        &form,
        RealmSource::Path(Some(realm_name)),
    )
}

fn magic_link_page_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(state, source, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    match link_token::read(headers) {
        Some(token) => render_link_confirm(
            state,
            headers,
            &token,
            MAGIC_LINK_COPY,
            format!("{action_prefix}/magic-link"),
            state.realm_theme_url_for(realm.id()),
            true,
        ),
        None => magic_link_expired(state, &realm, &action_prefix),
    }
}

fn magic_link_post(
    state: Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    form: &LinkConfirmForm,
    source: RealmSource,
) -> Response {
    let token = link_token::confirmed_token(&state, headers, &form.link_binding, &form.csrf, true);
    let reached_engine = token.is_some();
    let resp = magic_link_redeem_impl(state, headers, peer_addr, token, source);
    if reached_engine {
        link_token::mark_spent(resp)
    } else {
        resp
    }
}

fn magic_link_expired(state: &WebState, realm: &Realm, action_prefix: &str) -> Response {
    let mut tmpl = LoginTemplate::new(
        Some(
            "This sign-in link has expired or has already been used. \
             Request a new one."
                .to_string(),
        ),
        None,
        action_prefix,
        registration_enabled(realm),
        DEFAULT_LOGIN_LOCALE,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    tmpl.new_magic_link_url = Some(format!("{action_prefix}/login"));
    render_status(&tmpl, StatusCode::BAD_REQUEST)
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
fn magic_link_redeem_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
    token: Option<FormSecret>,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(&state, source, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };

    let expired = |state: &Arc<WebState>| magic_link_expired(state, &realm, &action_prefix);

    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        return expired(&state);
    };

    let user_id = match state.identity.validate_magic_link(realm.id(), &token) {
        Ok(id) => id,
        Err(e) => {
            tracing::info!(error = %e, "magic_link: redemption rejected");
            return expired(&state);
        }
    };

    let secure = state.is_secure_request(headers);

    let user = match state.identity.get_user(realm.id(), &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return expired(&state),
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: user lookup failed");
            return internal_error_response();
        }
    };
    let first = super::auth::FirstFactor::Inbox;
    match super::second_factor::second_factor_step(&state, &realm, &user, first) {
        Ok(Some(step)) => {
            return super::second_factor::redirect_to_second_factor(
                &state,
                realm.id(),
                &user_id,
                step,
                first,
                None,
                secure,
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: second-factor lookup failed");
            return internal_error_response();
        }
    }

    let now = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        realm.id(),
        &user_id,
        None,
        &SessionContext {
            sign_in: crate::identity::SignInMethod::Inbox,
            ..build_session_context(headers, peer_addr, &state.trusted_proxies)
        },
        super::auth::FirstFactor::Inbox,
        headers,
        now,
    ) {
        state.set_current_realm(realm.id().clone());
        return ra_response;
    }

    revoke_prior_session_cookie(state.identity.as_ref(), headers, &state.cookie_secret);

    let session_ctx = SessionContext {
        sign_in: crate::identity::SignInMethod::Inbox,
        ..build_session_context(headers, peer_addr, &state.trusted_proxies)
    };
    let session = match state
        .identity
        .create_session(realm.id(), &user_id, &session_ctx)
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: create_session failed");
            return expired(&state);
        }
    };

    let IssuedCookies {
        session_cookie,
        csrf_cookie,
    } = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);
    state.set_current_realm(realm.id().clone());

    let mut response = Redirect::to("/ui").into_response();
    append_cookie(&mut response, &session_cookie);
    append_cookie(&mut response, &csrf_cookie);
    append_cookie(
        &mut response,
        &super::auth::last_realm_cookie(
            &super::auth::last_realm_value(state.identity.as_ref(), realm.id()),
            secure,
        ),
    );
    response
}

#[derive(Template)]
#[template(path = "ui/register.html")]
#[allow(clippy::struct_excessive_bools)]
struct RegisterTemplate {
    disabled: bool,
    invite_only: bool,
    email_prefill: String,
    error: Option<String>,
    form_action: String,
    login_url: String,
    reload_url: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    captcha_widget_html: String,
}

impl RegisterTemplate {
    #[allow(clippy::too_many_arguments)]
    fn new(
        disabled: bool,
        invite_only: bool,
        email_prefill: String,
        error: Option<String>,
        form_action: String,
        login_url: String,
        product_name: String,
        logo_url: String,
        captcha_widget_html: String,
    ) -> Self {
        Self {
            disabled,
            invite_only,
            email_prefill,
            error,
            form_action,
            login_url,
            reload_url: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
            captcha_widget_html,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/register_sent.html")]
struct RegisterSentTemplate {
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl RegisterSentTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Deserialize)]
pub struct RegisterForm {
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    pub password: FormSecret,
    pub password_confirm: FormSecret,
    #[serde(default)]
    pub invitation_token: Option<FormSecret>,
    #[serde(default)]
    pub captcha_token: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl std::fmt::Debug for RegisterForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterForm")
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("password", &"<redacted>")
            .field("password_confirm", &"<redacted>")
            .field(
                "invitation_token",
                &self.invitation_token.as_ref().map(|_| "<redacted>"),
            )
            .field("captcha_token", &"<redacted>")
            .field("csrf", &"<redacted>")
            .finish()
    }
}

fn registration_policy_flags(realm: &Realm) -> (bool, bool) {
    match realm.config().registration_policy.clone() {
        None | Some(crate::identity::RegistrationPolicy::Disabled) => (true, false),
        Some(crate::identity::RegistrationPolicy::InviteOnly) => (false, true),
        Some(_) => (false, false),
    }
}

fn registration_enabled(realm: &Realm) -> bool {
    !registration_policy_flags(realm).0
}

pub async fn register_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    register_form_impl(state, &headers, None)
}

pub async fn register_form_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    register_form_impl(state, &headers, Some(realm_name))
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
fn register_form_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    path_realm: Option<String>,
) -> Response {
    let (realm, action_prefix) = match resolve_pre_auth_realm(&state, path_realm, false) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    let (disabled, invite_only) = registration_policy_flags(&realm);
    let form_action = format!("{action_prefix}/register");
    let login_url = format!("{action_prefix}/login");
    let mut tmpl = RegisterTemplate::new(
        disabled,
        invite_only,
        String::new(),
        None,
        form_action,
        login_url,
        state.product_name.clone(),
        state.logo_url.clone(),
        state.captcha_provider.widget_html().to_string(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();

    let secure = state.is_secure_request(headers);
    let (csrf_value, fresh_cookie) = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(existing) => (existing.to_string(), None),
        None => {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        }
    };
    tmpl.csrf = Some(csrf_value);
    let mut resp = render(&tmpl);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

fn register_error_message(err: &IdentityError) -> String {
    match err {
        IdentityError::InvalidInput { reason } => reason.clone(),
        IdentityError::RegistrationDomainNotAllowed { .. } => {
            "That email domain is not permitted for registration.".to_string()
        }
        IdentityError::RegistrationRequiresInvitation => {
            "A valid invitation is required to register in this realm.".to_string()
        }
        IdentityError::RegistrationDisabled => {
            "Registration is not enabled for this realm.".to_string()
        }
        IdentityError::RateLimited => {
            "Too many registration attempts. Please try again later.".to_string()
        }
        _ => "Registration failed. Please try again.".to_string(),
    }
}

fn register_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &crate::core::TrustedProxies,
) -> Option<String> {
    Some(crate::protocol::client_info::extract_client_ip(
        headers,
        peer,
        trusted_proxies,
    ))
}

fn captcha_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    trusted_proxies: &crate::core::TrustedProxies,
) -> std::net::IpAddr {
    crate::protocol::client_info::extract_client_ip(headers, peer, trusted_proxies)
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

async fn captcha_check(
    state: &Arc<super::WebState>,
    headers: &HeaderMap,
    peer: SocketAddr,
    token: &str,
) -> bool {
    if state.captcha_provider.widget_html().is_empty() {
        return true;
    }
    let ip = captcha_client_ip(headers, peer, &state.trusted_proxies);
    let provider = Arc::clone(&state.captcha_provider);
    let token = token.to_string();
    tokio::task::spawn_blocking(move || provider.verify(&token, ip))
        .await
        .unwrap_or(true)
}

struct PreparedRegister {
    realm: Realm,
    action_prefix: String,
}

fn register_pre_gate(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &RegisterForm,
    path_realm: Option<String>,
    captcha_ok: bool,
) -> Result<PreparedRegister, Response> {
    let (realm, action_prefix) = match resolve_pre_auth_realm(state, path_realm, true) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return Err(resp),
    };
    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let realm_theme = state.realm_theme_url_for(realm.id());
    let inline_css = state.inline_theme_css();
    let (disabled, invite_only) = registration_policy_flags(&realm);
    let form_action = format!("{action_prefix}/register");
    let login_url = format!("{action_prefix}/login");
    let captcha_widget_html = state.captcha_provider.widget_html().to_string();

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = RegisterTemplate::new(
            disabled,
            invite_only,
            form.email.clone(),
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            form_action.clone(),
            login_url.clone(),
            product_name.clone(),
            logo_url.clone(),
            captcha_widget_html.clone(),
        );
        tmpl.reload_url = Some(form_action);
        tmpl.csrf = Some(csrf_value);
        tmpl.realm_theme_url.clone_from(&realm_theme);
        tmpl.inline_theme_css.clone_from(&inline_css);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        return Err(resp);
    }

    if !captcha_ok {
        let mut tmpl = RegisterTemplate::new(
            disabled,
            invite_only,
            form.email.clone(),
            Some("CAPTCHA verification failed. Please try again.".to_string()),
            form_action,
            login_url,
            product_name,
            logo_url,
            captcha_widget_html,
        );
        tmpl.realm_theme_url.clone_from(&realm_theme);
        tmpl.inline_theme_css.clone_from(&inline_css);
        return Err(render_status(&tmpl, StatusCode::BAD_REQUEST));
    }

    Ok(PreparedRegister {
        realm,
        action_prefix,
    })
}

fn register_with_create_permit(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: RegisterForm,
    prepared: PreparedRegister,
    peer_addr: SocketAddr,
) -> Response {
    let _create_permit = match crate::identity::user_create_gate().try_admit() {
        Ok(permit) => permit,
        Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
            return kdf_shed_html_response(
                &state,
                &headers,
                retry_after,
                Some(form.email.trim().to_string()),
                None,
                Some(format!("{}/register", prepared.action_prefix)),
            );
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    register_submit_impl(state, headers, form, prepared, peer_addr)
}

pub async fn register_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    let prepared = match register_pre_gate(&state, &headers, &form, None, captcha_ok) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let shed_state = Arc::clone(&state);
    let shed_email = form.email.trim().to_string();
    let shed_headers = headers.clone();
    let shed_action = format!("{}/register", prepared.action_prefix);
    match gate()
        .run(move || register_with_create_permit(state, headers, form, prepared, peer_addr))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => kdf_shed_html_response(
            &shed_state,
            &shed_headers,
            retry_after,
            Some(shed_email),
            None,
            Some(shed_action),
        ),
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn register_submit_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> Response {
    let captcha_ok = captcha_check(&state, &headers, peer_addr, &form.captcha_token).await;
    let prepared = match register_pre_gate(&state, &headers, &form, Some(realm_name), captcha_ok) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let shed_state = Arc::clone(&state);
    let shed_email = form.email.trim().to_string();
    let shed_headers = headers.clone();
    let shed_action = format!("{}/register", prepared.action_prefix);
    match gate()
        .run(move || register_with_create_permit(state, headers, form, prepared, peer_addr))
        .await
    {
        Ok(resp) => resp,
        Err(KdfGateError::Overloaded { retry_after }) => kdf_shed_html_response(
            &shed_state,
            &shed_headers,
            retry_after,
            Some(shed_email),
            None,
            Some(shed_action),
        ),
        Err(KdfGateError::Join(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
fn register_submit_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    form: RegisterForm,
    prepared: PreparedRegister,
    peer_addr: SocketAddr,
) -> Response {
    let PreparedRegister {
        realm,
        action_prefix,
    } = prepared;
    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let realm_theme = state.realm_theme_url_for(realm.id());
    let inline_css = state.inline_theme_css();
    let (disabled, invite_only) = registration_policy_flags(&realm);
    let form_action = format!("{action_prefix}/register");
    let login_url = format!("{action_prefix}/login");
    let sent_url = format!("{action_prefix}/register/sent");
    let captcha_widget_html = state.captcha_provider.widget_html().to_string();

    let render_err_with_reload = |msg: String, email: String, reload_url: Option<String>| {
        let mut tmpl = RegisterTemplate::new(
            disabled,
            invite_only,
            email,
            Some(msg),
            form_action.clone(),
            login_url.clone(),
            product_name.clone(),
            logo_url.clone(),
            captcha_widget_html.clone(),
        );
        tmpl.reload_url = reload_url;
        tmpl.realm_theme_url.clone_from(&realm_theme);
        tmpl.inline_theme_css.clone_from(&inline_css);
        render_status(&tmpl, StatusCode::BAD_REQUEST)
    };
    let render_err = |msg: String, email: String| render_err_with_reload(msg, email, None);

    if disabled {
        return render_err(
            "Registration is not enabled for this realm.".to_string(),
            form.email,
        );
    }
    if *form.password != *form.password_confirm {
        return render_err("Passwords do not match.".to_string(), form.email);
    }
    if form.password.len() < MIN_BROWSER_PASSWORD_LENGTH {
        return render_err(
            format!("Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."),
            form.email,
        );
    }

    let request = crate::identity::RegisterUserRequest {
        email: form.email.clone(),
        display_name: form.display_name.clone(),
        first_name: form.first_name.clone(),
        last_name: form.last_name.clone(),
        password: CleartextPassword::new(form.password.as_bytes().to_vec()),
        client_ip: register_client_ip(&headers, peer_addr, &state.trusted_proxies),
        invitation_token: form.invitation_token.as_deref().map(str::to_string),
    };

    let response = match state.identity.register_user(realm.id(), &request) {
        Ok(r) => r,
        Err(e) => {
            if !matches!(
                e,
                IdentityError::InvalidInput { .. }
                    | IdentityError::RegistrationDomainNotAllowed { .. }
                    | IdentityError::RegistrationRequiresInvitation
                    | IdentityError::RegistrationDisabled
                    | IdentityError::RateLimited
            ) {
                tracing::warn!(error = %e, "register_submit: unexpected engine error");
            }
            return render_err(register_error_message(&e), form.email);
        }
    };

    send_verification_email_off_path(
        &state,
        &realm,
        form.email.clone(),
        &response.verification_token,
        &action_prefix,
        &headers,
    );

    Redirect::to(&sent_url).into_response()
}

pub(super) fn send_verification_email_off_path(
    state: &Arc<WebState>,
    realm: &Realm,
    recipient: String,
    token: &str,
    action_prefix: &str,
    headers: &HeaderMap,
) {
    let Some(email_service) = state.email.clone() else {
        tracing::warn!(
            "verification email: no email transport configured; verification cannot be delivered"
        );
        return;
    };
    let base = derive_base_url(
        state
            .config
            .as_ref()
            .and_then(|c| c.onboarding.base_url.as_deref()),
        &state.fallback_base_url(),
        headers,
    );
    let verify_url = format!("{base}{action_prefix}/verify-email?token={token}");
    let branding = realm.config().email_branding.clone();
    let stored_verification = realm.config().email_templates.get("verification").cloned();
    let guards = Arc::clone(&state.abuse_guards);
    let audit = Arc::clone(&state.audit);
    let realm_id = realm.id().clone();
    spawn_off_request_path(move || {
        if !crate::protocol::outbound_email::admit(
            &guards,
            audit.as_ref(),
            &realm_id,
            &recipient,
            crate::protocol::outbound_email::EmailFlow::Verification,
        ) {
            return;
        }
        if let Err(e) = email_service.send_verification_email(
            &recipient,
            &verify_url,
            branding.as_ref(),
            stored_verification.as_ref(),
            None,
        ) {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "verification email: send failed"
            );
        }
    });
}

pub async fn register_sent(State(state): State<Arc<WebState>>) -> Response {
    register_sent_impl(state, None)
}

pub async fn register_sent_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
) -> Response {
    register_sent_impl(state, Some(realm_name))
}

#[allow(clippy::needless_pass_by_value)]
fn register_sent_impl(state: Arc<WebState>, path_realm: Option<String>) -> Response {
    let action_prefix = match resolve_pre_auth_realm(&state, path_realm, false) {
        PreAuthRealm::Ok { action_prefix, .. } => action_prefix,
        PreAuthRealm::Handled(resp) => return resp,
    };
    let tmpl = RegisterSentTemplate::new(
        format!("{action_prefix}/login"),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

pub(super) fn not_found_response(body: &str) -> Response {
    let tmpl = crate::protocol::web::handlers_common::NotFoundTemplate::new(body.to_string());
    render_status(&tmpl, StatusCode::NOT_FOUND)
}

pub(super) fn internal_error_response() -> Response {
    let tmpl = crate::protocol::web::handlers_common::ServerErrorTemplate::new();
    render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Template)]
#[template(path = "ui/realm_required.html")]
struct RealmRequiredTemplate {
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl RealmRequiredTemplate {
    fn new(product_name: String, logo_url: String) -> Self {
        Self {
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Debug)]
pub(super) enum RealmSource {
    Path(Option<String>),
    Admin,
}

pub(super) fn resolve_for_source(
    state: &WebState,
    source: RealmSource,
    is_mutation: bool,
) -> PreAuthRealm {
    match source {
        RealmSource::Path(path_realm) => resolve_pre_auth_realm(state, path_realm, is_mutation),
        RealmSource::Admin => resolve_admin_realm(state),
    }
}

#[allow(clippy::large_enum_variant)]
pub(super) enum PreAuthRealm {
    Ok { realm: Realm, action_prefix: String },
    Handled(Response),
}

#[allow(clippy::needless_pass_by_value)]
pub(super) fn resolve_pre_auth_realm(
    state: &WebState,
    path_realm: Option<String>,
    is_mutation: bool,
) -> PreAuthRealm {
    let path_realm_present = path_realm.is_some();
    match realm_resolver::resolve(state, path_realm.as_deref()) {
        Resolved::Realm(realm) => {
            let action_prefix = if path_realm_present {
                format!("/ui/realms/{}", realm.name())
            } else {
                "/ui".to_string()
            };
            PreAuthRealm::Ok {
                realm,
                action_prefix,
            }
        }
        Resolved::NotFound => PreAuthRealm::Handled(not_found_response("Realm not found.")),
        Resolved::MustChoose(_realms) => {
            let _ = is_mutation;
            PreAuthRealm::Handled(realm_required_response(state))
        }
        Resolved::Storage => PreAuthRealm::Handled(internal_error_response()),
    }
}

pub(super) fn resolve_admin_realm(state: &WebState) -> PreAuthRealm {
    let system = crate::identity::keys::system_realm_id();
    match state.identity.get_realm(&system) {
        Ok(Some(realm)) => PreAuthRealm::Ok {
            realm,
            action_prefix: "/ui/admin".to_string(),
        },
        Ok(None) => {
            tracing::error!(
                "admin realm missing from storage — system realm seeding failed at startup"
            );
            PreAuthRealm::Handled(internal_error_response())
        }
        Err(e) => {
            tracing::error!(error = %e, "admin realm lookup failed");
            PreAuthRealm::Handled(internal_error_response())
        }
    }
}

fn realm_required_response(state: &WebState) -> Response {
    let tmpl = RealmRequiredTemplate::new(state.product_name.clone(), state.logo_url.clone());
    render_status(&tmpl, StatusCode::BAD_REQUEST)
}

#[derive(Template)]
#[template(path = "ui/accept_invitation.html")]
#[allow(clippy::struct_excessive_bools)]
struct AcceptInvitationTemplate {
    success: bool,
    org_name: String,
    error_message: String,
    login_url: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

const INVITATION_COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Accept invitation",
    message: "Accept the invitation to join the organization.",
    button_label: "Accept invitation",
};

pub async fn accept_invitation_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    accept_invitation_impl(state, &headers, None, None)
}

pub async fn accept_invitation_page_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    accept_invitation_impl(state, &headers, Some(realm_name), None)
}

pub async fn accept_invitation_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    accept_invitation_impl(state, &headers, None, Some(&form))
}

pub async fn accept_invitation_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    accept_invitation_impl(state, &headers, Some(realm_name), Some(&form))
}

#[allow(clippy::needless_pass_by_value)]
fn accept_invitation_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    path_realm: Option<String>,
    form: Option<&LinkConfirmForm>,
) -> Response {
    let render_result = |success: bool,
                         org_name: String,
                         error_message: String,
                         login_url: String,
                         realm_theme: Option<String>| {
        render(&AcceptInvitationTemplate {
            success,
            org_name,
            error_message,
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: realm_theme,
            inline_theme_css: state.inline_theme_css(),
        })
    };

    let (realm, action_prefix) = match resolve_pre_auth_realm(&state, path_realm, form.is_some()) {
        PreAuthRealm::Ok {
            realm,
            action_prefix,
        } => (realm, action_prefix),
        PreAuthRealm::Handled(resp) => return resp,
    };
    let realm_theme = state.realm_theme_url_for(realm.id());
    let login_url = format!("{action_prefix}/login");

    let token = match form {
        None => link_token::read(headers),
        Some(form) => {
            link_token::confirmed_token(&state, headers, &form.link_binding, &form.csrf, true)
        }
    };
    let Some(token) = token else {
        return render_status(
            &AcceptInvitationTemplate {
                success: false,
                org_name: String::new(),
                error_message: "This invitation link is missing or invalid.".to_string(),
                login_url,
                chrome: false,
                active: "",
                user_email: None,
                is_admin: false,
                flash: None,
                csrf: None,
                narrow: true,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: realm_theme,
                inline_theme_css: state.inline_theme_css(),
            },
            StatusCode::BAD_REQUEST,
        );
    };
    if form.is_none() {
        return render_link_confirm(
            &state,
            headers,
            &token,
            INVITATION_COPY,
            format!("{action_prefix}/accept-invitation"),
            realm_theme,
            true,
        );
    }

    link_token::mark_spent(match state.identity.accept_invitation(realm.id(), &token) {
        Ok(membership) => {
            let org_name = state
                .identity
                .get_organization(realm.id(), membership.org_id())
                .ok()
                .flatten()
                .map_or_else(|| "the organization".to_string(), |o| o.name().to_string());
            render_result(true, org_name, String::new(), login_url, realm_theme)
        }
        Err(_) => render_result(
            false,
            String::new(),
            "This invitation has expired or is invalid.".to_string(),
            login_url,
            realm_theme,
        ),
    })
}

#[derive(Debug, Deserialize)]
pub struct DeviceApproveParams {
    pub flash: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/device_approve.html")]
#[allow(clippy::struct_excessive_bools)]
pub struct DeviceApproveTemplate {
    pub chrome: bool,
    pub active: &'static str,
    pub user_email: Option<String>,
    pub is_admin: bool,
    pub flash: Option<super::templates::Flash>,
    pub csrf: Option<String>,
    pub narrow: bool,
    pub product_name: String,
    pub logo_url: String,
    pub realm_theme_url: Option<String>,
    pub inline_theme_css: Option<String>,
    pub pending: Option<DevicePendingView>,
}

pub struct DevicePendingView {
    pub client_name: String,
    pub client_logo_url: Option<String>,
    pub scopes: Vec<String>,
    pub user_code: String,
}

#[derive(Debug, Deserialize)]
pub struct DeviceApproveForm {
    pub user_code: String,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
}

pub async fn device_approve_form(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
    Query(params): Query<DeviceApproveParams>,
) -> Response {
    let admin = is_admin(&state, &session);
    let flash = match params.flash.as_deref() {
        Some("approved") => Some(super::templates::Flash {
            kind: "success",
            message: "Device approved successfully.".to_string(),
        }),
        Some("expired") => Some(super::templates::Flash {
            kind: "error",
            message: "That device code has expired.".to_string(),
        }),
        Some("invalid") => Some(super::templates::Flash {
            kind: "error",
            message: "Invalid device code. Please check and try again.".to_string(),
        }),
        Some("denied") => Some(super::templates::Flash {
            kind: "success",
            message: "Device access denied.".to_string(),
        }),
        _ => None,
    };

    render(&DeviceApproveTemplate {
        chrome: true,
        active: "",
        user_email: Some(session.user_email.clone()),
        is_admin: admin,
        flash,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        pending: None,
    })
}

pub async fn device_approve_submit(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
    headers: HeaderMap,
    PeerAddr(peer_addr): PeerAddr,
    Form(form): Form<DeviceApproveForm>,
) -> Response {
    if let Err(resp) =
        super::auth::verify_csrf_form_field(&session, form.csrf_token.as_deref().unwrap_or(""))
    {
        return resp;
    }

    let guard_key = format!(
        "{}:{}",
        session.realm_id.as_uuid(),
        session.user_id.as_uuid()
    );
    let peer_ip = captcha_client_ip(&headers, peer_addr, &state.trusted_proxies);

    match state
        .device_approval_guard
        .check(&guard_key, peer_ip, &session.realm_id)
    {
        DeviceApprovalDecision::Allow => {}
        decision => return device_approval_refusal(decision),
    }

    let code = form.user_code.trim().to_uppercase();

    if code.is_empty() || code.len() > 8 {
        let decision = state.device_approval_guard.record_failure(&guard_key);
        if decision != DeviceApprovalDecision::Allow {
            return device_approval_refusal(decision);
        }
        return Redirect::to("/ui/device?flash=invalid").into_response();
    }

    match form.decision.as_deref() {
        Some("approve") => {}
        Some("deny") => return deny_device(&state, &session, &guard_key, &code),
        _ => return confirm_device(&state, &session, &guard_key, &code),
    }

    if let Some(refusal) = device_mfa_use_gate(&state, &session, &code) {
        return refusal;
    }

    let now = crate::core::Timestamp::from_micros(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0),
    );
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &session.realm_id,
        &session.user_id,
        Some("/ui/device"),
        &SessionContext {
            mfa_proof: session.mfa_proof,
            sign_in: session.sign_in,
            ..build_session_context(&headers, peer_addr, &state.trusted_proxies)
        },
        super::auth::FirstFactor::Inbox,
        &headers,
        now,
    ) {
        return ra_response;
    }
    finish_device_approval(
        &state,
        &session.realm_id,
        &session.user_id,
        &code,
        session.mfa_proof,
    )
}

pub(super) fn finish_device_approval(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &crate::core::UserId,
    code: &str,
    mfa_proof: MfaProof,
) -> Response {
    let guard_key = format!("{}:{}", realm.as_uuid(), user_id.as_uuid());
    if let Err(resp) = record_device_consent(state, realm, user_id, code) {
        return resp;
    }
    match state
        .identity
        .approve_device_from_session(realm, code, user_id, mfa_proof)
    {
        Ok(()) => {
            state.device_approval_guard.record_success(&guard_key);
            Redirect::to("/ui/device?flash=approved").into_response()
        }
        Err(IdentityError::DeviceCodeExpired) => {
            Redirect::to("/ui/device?flash=expired").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: approve_device failed");
            let decision = state.device_approval_guard.record_failure(&guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            Redirect::to("/ui/device?flash=invalid").into_response()
        }
    }
}

fn record_device_consent(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &crate::core::UserId,
    code: &str,
) -> Result<(), Response> {
    let Ok(Some(pending)) = state.identity.pending_device_authorization(realm, code) else {
        return Ok(());
    };
    let client = match state.identity.get_client(realm, &pending.client_id) {
        Ok(Some(client)) => client,
        Ok(None) => return Ok(()),
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: client lookup failed");
            return Err(super::handlers_common::server_error());
        }
    };
    if !client.has_consent_step() {
        return Ok(());
    }
    let scopes: Vec<String> = pending
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let grant = crate::identity::ConsentGrant {
        key: crate::identity::ConsentKey {
            user_id: user_id.clone(),
            client_id: pending.client_id.clone(),
            org_id: None,
            resource: None,
        },
        scopes,
        via: crate::identity::ConsentSurface::Device,
    };
    if let Err(e) = state.identity.grant_consent(realm, &grant) {
        tracing::warn!(error = %e, "device_approve: grant_consent failed");
        return Err(super::handlers_common::server_error());
    }
    Ok(())
}

fn device_mfa_use_gate(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    code: &str,
) -> Option<Response> {
    if session.mfa_proof.satisfies_mfa_required() {
        return None;
    }
    let Ok(Some(pending)) = state
        .identity
        .pending_device_authorization(&session.realm_id, code)
    else {
        return None;
    };
    let client_id = pending.client_id.as_uuid().to_string();
    match super::required_action::mfa_requirement_for(
        state,
        &session.realm_id,
        &session.user_id,
        Some(&client_id),
    ) {
        Ok(false) => return None,
        Ok(true) => {}
        Err(()) => return Some(super::handlers_common::server_error()),
    }
    match state
        .identity
        .has_second_factor(&session.realm_id, &session.user_id)
    {
        Ok(false) => return None,
        Ok(true) => {}
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: factor lookup failed at the MFA-use gate");
            return Some(super::handlers_common::server_error());
        }
    }
    if let Err(e) = state
        .identity
        .revoke_session(&session.realm_id, &session.session_id)
    {
        tracing::warn!(error = %e, "device_approve: revoking an unproved session failed");
        return Some(super::handlers_common::server_error());
    }
    Some(Redirect::to("/ui/device").into_response())
}

fn confirm_device(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    guard_key: &str,
    code: &str,
) -> Response {
    let pending = match state
        .identity
        .pending_device_authorization(&session.realm_id, code)
    {
        Ok(Some(pending)) => pending,
        Err(IdentityError::DeviceCodeExpired) => {
            return Redirect::to("/ui/device?flash=expired").into_response();
        }
        Ok(None) | Err(_) => {
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            return Redirect::to("/ui/device?flash=invalid").into_response();
        }
    };
    let client = match state
        .identity
        .get_client(&session.realm_id, &pending.client_id)
    {
        Ok(Some(client)) => client,
        Ok(None) => return Redirect::to("/ui/device?flash=invalid").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: client lookup failed");
            return super::handlers_common::server_error();
        }
    };
    render(&DeviceApproveTemplate {
        chrome: true,
        active: "",
        user_email: Some(session.user_email.clone()),
        is_admin: is_admin(state, session),
        flash: None,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        pending: Some(DevicePendingView {
            client_name: client.client_name().to_string(),
            client_logo_url: client.client_logo_url().map(str::to_string),
            scopes: pending
                .scope
                .as_deref()
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            user_code: code.to_string(),
        }),
    })
}

fn deny_device(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    guard_key: &str,
    code: &str,
) -> Response {
    match state
        .identity
        .deny_device(&session.realm_id, code, &session.user_id)
    {
        Ok(()) => Redirect::to("/ui/device?flash=denied").into_response(),
        Err(IdentityError::DeviceCodeExpired) => {
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            Redirect::to("/ui/device?flash=expired").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "device_approve: deny_device failed");
            let decision = state.device_approval_guard.record_failure(guard_key);
            if decision != DeviceApprovalDecision::Allow {
                return device_approval_refusal(decision);
            }
            Redirect::to("/ui/device?flash=invalid").into_response()
        }
    }
}

fn device_approval_refusal(decision: DeviceApprovalDecision) -> Response {
    let retry_after = match decision {
        DeviceApprovalDecision::LockedOut { until, .. } => {
            DeviceApprovalGuard::retry_after_secs(until)
        }
        _ => 1,
    };
    tracing::warn!(?decision, "device_approve: refused by brute-force guard");
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after.to_string())],
        "Too many device approval attempts. Please wait and try again.",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_shed_response_is_503_with_retry_after() {
        let resp = kdf_shed_response(std::time::Duration::from_secs(3));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let retry = resp
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header present");
        assert_eq!(retry.to_str().expect("ascii"), "3");
    }

    #[test]
    fn kdf_shed_response_floors_retry_after_to_one() {
        let resp = kdf_shed_response(std::time::Duration::from_millis(200));
        let retry = resp
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header present");
        assert_eq!(retry.to_str().expect("ascii"), "1");
    }

    #[test]
    fn derive_base_url_uses_configured_origin() {
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            "auth.example.com:8420".parse().expect("valid header"),
        );
        h.insert("x-forwarded-proto", "https".parse().expect("valid header"));
        assert_eq!(
            derive_base_url(
                Some("https://canonical.example.com"),
                "http://127.0.0.1:8420",
                &h
            ),
            "https://canonical.example.com"
        );
    }

    #[test]
    fn derive_base_url_ignores_host_and_forwarded_proto_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            "attacker.example".parse().expect("valid header"),
        );
        h.insert("x-forwarded-proto", "https".parse().expect("valid header"));
        assert_eq!(
            derive_base_url(
                Some("https://auth.example.com"),
                "http://127.0.0.1:8420",
                &h
            ),
            "https://auth.example.com"
        );
    }

    #[test]
    fn derive_base_url_falls_back_to_bind_origin_with_port() {
        let h = HeaderMap::new();
        assert_eq!(
            derive_base_url(None, "http://127.0.0.1:8420", &h),
            "http://127.0.0.1:8420"
        );
    }

    #[test]
    fn derive_base_url_trims_trailing_slash() {
        let h = HeaderMap::new();
        assert_eq!(
            derive_base_url(
                Some("https://auth.example.com/"),
                "http://127.0.0.1:8420",
                &h
            ),
            "https://auth.example.com"
        );
    }

    #[test]
    fn validate_setup_form_requires_email_at_sign() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "no-at-sign".to_string(),
            admin_display_name: "d".to_string(),
            admin_password: FormSecret::new("longenough1234".to_string()),
        };
        let err = validate_setup_form(&form).expect_err("should reject");
        assert!(err.contains("email"), "got: {err}");
    }

    #[test]
    fn validate_setup_form_requires_password_min_length() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "a@b.com".to_string(),
            admin_display_name: "d".to_string(),
            admin_password: FormSecret::new("short".to_string()),
        };
        let err = validate_setup_form(&form).expect_err("should reject");
        assert!(err.contains("12 characters"), "got: {err}");
    }

    #[test]
    fn validate_setup_form_accepts_valid_input() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "alice@acme.com".to_string(),
            admin_display_name: "Alice".to_string(),
            admin_password: FormSecret::new("super-secret-123".to_string()),
        };
        assert!(validate_setup_form(&form).is_ok());
    }

    #[test]
    fn kdf_shed_template_renders_retry_form_when_action_is_provided() {
        use askama::Template as _;
        let tmpl = super::super::handlers_common::KdfShedTemplate {
            retry_after_secs: 5,
            email: "alice@example.com".to_string(),
            return_to: None,
            form_action: Some("/ui/login".to_string()),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: Some("test-csrf-token".to_string()),
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: "/_/logo.svg".to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        };
        let html = tmpl.render().expect("template renders");
        assert!(
            html.contains("kdf-shed-retry-form"),
            "retry form testid present in: {html}"
        );
        assert!(
            html.contains("alice@example.com"),
            "email pre-filled in: {html}"
        );
        assert!(
            html.contains("5 second"),
            "retry-after count present in: {html}"
        );
    }

    #[test]
    fn kdf_shed_template_renders_back_link_when_no_form_action() {
        use askama::Template as _;
        let tmpl = super::super::handlers_common::KdfShedTemplate {
            retry_after_secs: 2,
            email: String::new(),
            return_to: None,
            form_action: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: "/_/logo.svg".to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        };
        let html = tmpl.render().expect("template renders");
        assert!(
            !html.contains("kdf-shed-retry-form"),
            "no retry form when action is None in: {html}"
        );
        assert!(
            html.contains("Back to home"),
            "back-to-home link present in: {html}"
        );
    }

    #[test]
    fn kdf_shed_template_pluralises_seconds_correctly() {
        use askama::Template as _;
        let make = |secs: u64| super::super::handlers_common::KdfShedTemplate {
            retry_after_secs: secs,
            email: String::new(),
            return_to: None,
            form_action: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: "/_/logo.svg".to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        };
        let singular = make(1).render().expect("renders");
        assert!(singular.contains("1 second"), "singular: {singular}");
        assert!(!singular.contains("1 seconds"), "no trailing s: {singular}");
        let plural = make(30).render().expect("renders");
        assert!(plural.contains("30 seconds"), "plural: {plural}");
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn login_form_password_is_zeroized_and_redacted() {
        let form: LoginForm =
            serde_urlencoded::from_str("email=a%40b.test&password=CANARY-pw").expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_eq!(form.password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }

    #[test]
    fn register_form_secrets_are_zeroized_and_redacted() {
        let form: RegisterForm = serde_urlencoded::from_str(
            "email=a%40b.test&password=CANARY-pw&password_confirm=CANARY-pc\
             &invitation_token=CANARY-inv",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_zeroize_on_drop(&form.password_confirm);
        assert_zeroize_on_drop(&form.invitation_token);
        assert_eq!(form.password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }

    #[test]
    fn setup_form_password_is_zeroized_and_redacted() {
        let form: SetupForm = serde_urlencoded::from_str(
            "link_binding=b&admin_email=a%40b.test&admin_display_name=A\
             &admin_password=CANARY-pw",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.admin_password);
        assert_eq!(form.admin_password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }

    #[test]
    fn reset_password_form_is_zeroized_and_redacted() {
        let form: ResetPasswordFormData = serde_urlencoded::from_str(
            "link_binding=b&password=CANARY-pw&password_confirm=CANARY-pc",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_zeroize_on_drop(&form.password_confirm);
        assert_eq!(form.password_confirm.expose(), "CANARY-pc");
        assert_redacted(&format!("{form:?}"));
    }
}
