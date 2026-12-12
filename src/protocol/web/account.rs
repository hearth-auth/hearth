use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use qrcode::render::svg;
use qrcode::QrCode;

use crate::core::{FormSecret, SessionId, Timestamp};
use crate::identity::{
    verify_step_up, AuthenticationOptions, CleartextPassword, IdentityError, RegistrationOptions,
    StepUpError,
};
use crate::protocol::step_up::StepUpProofBody;

use super::auth::{clearing_cookies, verify_csrf_form_field, CsrfToken, UiSession};
use super::handlers::append_cookie;
use super::handlers_common;
use super::templates::{render, Flash};
use super::WebState;

#[derive(Template)]
#[template(path = "ui/account/index.html")]
#[allow(clippy::struct_excessive_bools)]
struct AccountIndexTemplate {
    password_error: Option<String>,
    mfa_enabled: bool,
    passkey_credentials: Vec<PasskeyRow>,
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

struct PasskeyRow {
    id_b64url: String,
    name_display: String,
    algorithm: i64,
    discoverable: bool,
}

impl AccountIndexTemplate {
    #[allow(clippy::too_many_arguments)]
    fn new(
        session: &UiSession,
        mfa_enabled: bool,
        passkey_credentials: Vec<PasskeyRow>,
        flash: Option<Flash>,
        password_error: Option<String>,
        is_admin: bool,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            password_error,
            mfa_enabled,
            passkey_credentials,
            chrome: true,
            active: "account",
            user_email: Some(session.user_email.clone()),
            is_admin,
            flash,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub async fn account_index(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let mfa_enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .unwrap_or(false);
    let passkey_credentials = load_passkey_rows(&state, &session);
    let admin = super::handlers::is_admin(&state, &session);
    let mut tmpl = AccountIndexTemplate::new(
        &session,
        mfa_enabled,
        passkey_credentials,
        None,
        None,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

#[derive(Deserialize)]
pub struct ChangePasswordForm {
    #[serde(default)]
    pub current_password: FormSecret,
    #[serde(default)]
    pub new_password: FormSecret,
    #[serde(default)]
    pub confirm_password: FormSecret,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl std::fmt::Debug for ChangePasswordForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangePasswordForm")
            .field("current_password", &"<redacted>")
            .field("new_password", &"<redacted>")
            .field("confirm_password", &"<redacted>")
            .field("csrf", &"<redacted>")
            .finish()
    }
}

pub async fn account_change_password(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    if *form.new_password != *form.confirm_password {
        return render_with_password_error(
            &state,
            &session,
            "New password and confirmation do not match.",
        );
    }

    let current = CleartextPassword::new(form.current_password.as_bytes().to_vec());
    let new_pw = CleartextPassword::new(form.new_password.as_bytes().to_vec());

    let identity = state.identity.clone();
    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let change_result = match crate::identity::gate_for_realm(&session.realm_id)
        .run(move || identity.change_password(&realm_id, &user_id, &current, &new_pw))
        .await
    {
        Ok(r) => r,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return super::handlers::kdf_shed_html_response(
                &state,
                &headers,
                retry_after,
                None,
                None,
                None,
            );
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "change_password KDF task panicked");
            return render_with_password_error(
                &state,
                &session,
                "Unable to change password right now.",
            );
        }
    };

    match change_result {
        Ok(()) => {
            if let Err(e) = audit_password_changed(&state, &session) {
                tracing::warn!(error = %e, "account password change audit append failed");
            }
            render_with_flash(&state, &session, Flash::success("Password changed."))
        }
        Err(IdentityError::InvalidCredential { .. }) => {
            render_with_password_error(&state, &session, "Current password is incorrect.")
        }
        Err(IdentityError::RateLimited) => locked_page(
            render_with_password_error(&state, &session, LOCKED_MESSAGE),
            crate::identity::password_retry_after(
                state.identity.as_ref(),
                &session.realm_id,
                &session.user_id,
            ),
        ),
        Err(IdentityError::InvalidInput { reason }) => {
            render_with_password_error(&state, &session, &reason)
        }
        Err(e) => {
            tracing::warn!(error = %e, "change_password failed");
            render_with_password_error(&state, &session, "Unable to change password right now.")
        }
    }
}

#[allow(dead_code)]
fn redirect_to_account() -> Response {
    Redirect::to("/ui/account").into_response()
}

fn render_with_password_error(state: &Arc<WebState>, session: &UiSession, msg: &str) -> Response {
    let mfa_enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .unwrap_or(false);
    let passkey_credentials = load_passkey_rows(state, session);
    let admin = super::handlers::is_admin(state, session);
    let mut tmpl = AccountIndexTemplate::new(
        session,
        mfa_enabled,
        passkey_credentials,
        None,
        Some(msg.to_string()),
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn render_with_flash(state: &Arc<WebState>, session: &UiSession, flash: Flash) -> Response {
    let mfa_enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .unwrap_or(false);
    let passkey_credentials = load_passkey_rows(state, session);
    let admin = super::handlers::is_admin(state, session);
    let mut tmpl = AccountIndexTemplate::new(
        session,
        mfa_enabled,
        passkey_credentials,
        Some(flash),
        None,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn audit_password_changed(
    state: &Arc<WebState>,
    session: &UiSession,
) -> Result<(), crate::audit::AuditError> {
    use crate::audit::{AuditAction, CreateAuditEvent};
    state.audit.append(&CreateAuditEvent {
        realm_id: session.realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: AuditAction::CredentialChanged,
        resource_type: "user".to_string(),
        resource_id: session.user_id.as_uuid().to_string(),
        metadata: Some(serde_json::json!({ "via": "ui" })),
    })?;
    Ok(())
}

pub fn generate_qr_svg(provisioning_uri: &str) -> String {
    if provisioning_uri.is_empty() {
        return String::new();
    }
    match QrCode::new(provisioning_uri.as_bytes()) {
        Ok(code) => code
            .render()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build(),
        Err(e) => {
            tracing::warn!(error = %e, "failed to generate QR code for TOTP enrolment");
            String::new()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/account/totp.html")]
#[allow(clippy::struct_excessive_bools)]
struct TotpEnrollTemplate {
    mfa_enabled: bool,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    activation_error: Option<String>,
    disable_error: Option<String>,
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

impl TotpEnrollTemplate {
    #[allow(clippy::too_many_arguments)]
    fn new(
        session: &UiSession,
        mfa_enabled: bool,
        secret_base32: String,
        provisioning_uri: String,
        qr_svg: String,
        recovery_codes: Vec<String>,
        activation_error: Option<String>,
        is_admin: bool,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            mfa_enabled,
            secret_base32,
            provisioning_uri,
            qr_svg,
            recovery_codes,
            activation_error,
            disable_error: None,
            chrome: true,
            active: "account",
            user_email: Some(session.user_email.clone()),
            is_admin,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub async fn totp_enroll_form(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let admin = super::handlers::is_admin(&state, &session);
    let enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .unwrap_or(false);

    if enabled {
        let mut tmpl = TotpEnrollTemplate::new(
            &session,
            true,
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            None,
            admin,
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.realm_theme_url = state.realm_theme_url();
        tmpl.inline_theme_css = state.inline_theme_css();
        tmpl.inline_theme_css = state.inline_theme_css();
        return render(&tmpl);
    }

    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let identity = state.identity.clone();
    let enroll_result =
        tokio::task::spawn_blocking(move || identity.enroll_totp(&realm_id, &user_id)).await;

    let enroll_result = match enroll_result {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "enroll_totp spawn_blocking panicked");
            Err(IdentityError::Storage(Box::new(e)))
        }
    };

    match enroll_result {
        Ok(enrollment) => {
            let qr_svg = generate_qr_svg(&enrollment.provisioning_uri);
            let mut tmpl = TotpEnrollTemplate::new(
                &session,
                false,
                enrollment.secret_base32,
                enrollment.provisioning_uri,
                qr_svg,
                enrollment.recovery_codes.as_slice().to_vec(),
                None,
                admin,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url();
            tmpl.inline_theme_css = state.inline_theme_css();
            tmpl.inline_theme_css = state.inline_theme_css();
            render(&tmpl)
        }
        Err(IdentityError::MfaAlreadyEnabled) => {
            let mut tmpl = TotpEnrollTemplate::new(
                &session,
                true,
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
                None,
                admin,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url();
            tmpl.inline_theme_css = state.inline_theme_css();
            tmpl.inline_theme_css = state.inline_theme_css();
            render(&tmpl)
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_totp failed");
            let mut tmpl = TotpEnrollTemplate::new(
                &session,
                false,
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
                Some("Unable to start MFA enrolment right now.".to_string()),
                admin,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url();
            tmpl.inline_theme_css = state.inline_theme_css();
            tmpl.inline_theme_css = state.inline_theme_css();
            render(&tmpl)
        }
    }
}

#[derive(Deserialize)]
pub struct ActivateTotpForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub password: FormSecret,
}

pub async fn totp_activate(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
    Form(form): Form<ActivateTotpForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let password = CleartextPassword::from_string(form.password.trim().to_string());
    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let identity = state.identity.clone();
    let pw_result = crate::identity::gate_for_realm(&session.realm_id)
        .run(move || identity.verify_password(&realm_id, &user_id, &password))
        .await;
    match pw_result {
        Ok(Ok(true)) => {}
        Ok(Err(IdentityError::RateLimited)) => {
            return locked_page(
                render_totp_error(&state, &session, LOCKED_MESSAGE),
                crate::identity::password_retry_after(
                    state.identity.as_ref(),
                    &session.realm_id,
                    &session.user_id,
                ),
            );
        }
        Ok(Ok(false) | Err(_)) => {
            return render_totp_error(
                &state,
                &session,
                "Current password is incorrect. Please try again.",
            );
        }
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return super::handlers::kdf_shed_html_response(
                &state,
                &headers,
                retry_after,
                None,
                None,
                None,
            );
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "verify_password KDF task panicked");
            return render_totp_error(&state, &session, "Unable to verify password right now.");
        }
    }

    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        identity.verify_totp_enrollment(&realm_id, &user_id, &code)
    })
    .await;

    let verify_result = match verify_result {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "verify_totp_enrollment spawn_blocking panicked");
            Err(IdentityError::Storage(Box::new(e)))
        }
    };

    match verify_result {
        Ok(()) => {
            if let Err(e) = audit_mfa_event(&state, &session, "mfa_enable") {
                tracing::warn!(error = %e, "totp enable audit append failed");
            }
            Redirect::to("/ui/account").into_response()
        }
        Err(IdentityError::InvalidMfaCode) => {
            render_totp_error(&state, &session, "Invalid authentication code.")
        }
        Err(IdentityError::MfaNotEnabled) => Redirect::to("/ui/account/totp").into_response(),
        Err(IdentityError::MfaAlreadyEnabled) => Redirect::to("/ui/account").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "verify_totp_enrollment failed");
            render_totp_error(&state, &session, "Unable to activate MFA right now.")
        }
    }
}

#[derive(Deserialize)]
pub struct DisableTotpForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub current_totp_code: String,
}

pub async fn totp_disable(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Form(form): Form<DisableTotpForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let code = form.current_totp_code.trim().to_string();
    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let identity = state.identity.clone();
    let totp_result =
        tokio::task::spawn_blocking(move || identity.verify_totp(&realm_id, &user_id, &code)).await;
    match totp_result {
        Ok(Ok(())) => {}
        Ok(Err(IdentityError::RateLimited)) => {
            return locked_page(
                render_disable_error(&state, &session, LOCKED_MESSAGE),
                crate::identity::totp_retry_after(
                    state.identity.as_ref(),
                    &session.realm_id,
                    &session.user_id,
                ),
            );
        }
        Ok(Err(IdentityError::InvalidMfaCode)) => {
            return render_disable_error(
                &state,
                &session,
                "Invalid authentication code. Please try again.",
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "verify_totp in disable failed");
            return render_disable_error(&state, &session, "Unable to verify code right now.");
        }
        Err(e) => {
            tracing::warn!(error = %e, "verify_totp spawn_blocking panicked");
            return render_disable_error(&state, &session, "Unable to verify code right now.");
        }
    }

    match state
        .identity
        .disable_mfa(&session.realm_id, &session.user_id)
    {
        Ok(()) | Err(IdentityError::MfaNotEnabled) => {
            if let Err(e) = audit_mfa_event(&state, &session, "mfa_disable") {
                tracing::warn!(error = %e, "totp disable audit append failed");
            }
            Redirect::to("/ui/account").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "disable_mfa failed");
            render_disable_error(&state, &session, "Unable to disable MFA right now.")
        }
    }
}

pub async fn totp_download_recovery_codes(
    State(state): State<Arc<WebState>>,
    session: UiSession,
) -> Response {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};

    let mfa_state = match state
        .identity
        .load_pending_recovery_codes(&session.realm_id, &session.user_id)
    {
        Ok(Some(codes)) => codes,
        Ok(None) => return super::handlers_common::not_found("No pending recovery codes"),
        Err(e) => {
            tracing::warn!(error = %e, "load_pending_recovery_codes failed");
            return super::handlers_common::not_found("No pending recovery codes");
        }
    };

    let body = mfa_state.join("\n") + "\n";
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(
            CONTENT_DISPOSITION,
            "attachment; filename=\"hearth-recovery-codes.txt\"",
        )
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| super::handlers_common::not_found("error"))
}

pub async fn totp_regenerate_codes(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Form(form): Form<DisableTotpForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let code = form.current_totp_code.trim().to_string();
    let realm_id_v = session.realm_id.clone();
    let user_id_v = session.user_id.clone();
    let identity_v = state.identity.clone();
    let totp_result =
        tokio::task::spawn_blocking(move || identity_v.verify_totp(&realm_id_v, &user_id_v, &code))
            .await;
    match totp_result {
        Ok(Ok(())) => {}
        Ok(Err(IdentityError::RateLimited)) => {
            return locked_page(
                render_disable_error(&state, &session, LOCKED_MESSAGE),
                crate::identity::totp_retry_after(
                    state.identity.as_ref(),
                    &session.realm_id,
                    &session.user_id,
                ),
            );
        }
        Ok(Err(IdentityError::InvalidMfaCode)) => {
            return render_disable_error(
                &state,
                &session,
                "Invalid authentication code. Please try again.",
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "verify_totp in regenerate-codes failed");
            return render_disable_error(&state, &session, "Unable to verify code right now.");
        }
        Err(e) => {
            tracing::warn!(error = %e, "verify_totp spawn_blocking panicked");
            return render_disable_error(&state, &session, "Unable to verify code right now.");
        }
    }

    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let identity = state.identity.clone();
    let result = tokio::task::spawn_blocking(move || {
        identity.regenerate_recovery_codes(&realm_id, &user_id)
    })
    .await;

    let codes = match result {
        Ok(Ok(c)) => c,
        Ok(Err(IdentityError::MfaNotEnabled)) => {
            return Redirect::to("/ui/account/totp").into_response();
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "regenerate_recovery_codes failed");
            return render_totp_error(&state, &session, "Unable to regenerate codes right now.");
        }
        Err(e) => {
            tracing::warn!(error = %e, "regenerate_recovery_codes panicked");
            return render_totp_error(&state, &session, "Unable to regenerate codes right now.");
        }
    };

    let admin = super::handlers::is_admin(&state, &session);
    let mut tmpl = TotpEnrollTemplate::new(
        &session,
        false,
        String::new(),
        String::new(),
        String::new(),
        codes,
        None,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

const LOCKED_MESSAGE: &str =
    "Too many failed attempts. Your account is locked for a few minutes; try again later.";

fn locked_page(mut page: Response, retry_after: std::time::Duration) -> Response {
    *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    crate::protocol::step_up::set_retry_after(&mut page, retry_after);
    page
}

fn render_disable_error(state: &Arc<WebState>, session: &UiSession, msg: &str) -> Response {
    let admin = super::handlers::is_admin(state, session);
    let mut tmpl = TotpEnrollTemplate::new(
        session,
        true,
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
        None,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.disable_error = Some(msg.to_string());
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn render_totp_error(state: &Arc<WebState>, session: &UiSession, msg: &str) -> Response {
    let admin = super::handlers::is_admin(state, session);
    let enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .unwrap_or(false);

    if enabled {
        return render_disable_error(state, session, msg);
    }

    let secret_base32 = state
        .identity
        .load_pending_totp_secret(&session.realm_id, &session.user_id)
        .unwrap_or_default()
        .unwrap_or_default();
    let recovery_codes = state
        .identity
        .load_pending_recovery_codes(&session.realm_id, &session.user_id)
        .unwrap_or_default()
        .unwrap_or_default();
    let provisioning_uri = if !secret_base32.is_empty() {
        crate::identity::totp::generate_provisioning_uri(
            &secret_base32,
            &session.user_email,
            "Hearth",
        )
    } else {
        String::new()
    };
    let qr_svg = if !provisioning_uri.is_empty() {
        generate_qr_svg(&provisioning_uri)
    } else {
        String::new()
    };

    let mut tmpl = TotpEnrollTemplate::new(
        session,
        false,
        secret_base32,
        provisioning_uri,
        qr_svg,
        recovery_codes,
        Some(msg.to_string()),
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn audit_mfa_event(
    state: &Arc<WebState>,
    session: &UiSession,
    op: &'static str,
) -> Result<(), crate::audit::AuditError> {
    use crate::audit::{AuditAction, CreateAuditEvent};
    state.audit.append(&CreateAuditEvent {
        realm_id: session.realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: AuditAction::CredentialChanged,
        resource_type: "user".to_string(),
        resource_id: session.user_id.as_uuid().to_string(),
        metadata: Some(serde_json::json!({ "via": "ui", "op": op })),
    })?;
    Ok(())
}

fn load_passkey_rows(state: &Arc<WebState>, session: &UiSession) -> Vec<PasskeyRow> {
    state
        .identity
        .list_webauthn_credentials(&session.realm_id, &session.user_id)
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let id_b64url = c.credential_id_b64url();
            PasskeyRow {
                name_display: c.name().map(str::to_string).unwrap_or_default(),
                id_b64url,
                algorithm: c.algorithm(),
                discoverable: c.discoverable(),
            }
        })
        .collect()
}

fn step_up_error_response(error: &StepUpError) -> Response {
    use axum::Json;
    match error {
        StepUpError::Overloaded { retry_after } => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(
                axum::http::header::RETRY_AFTER,
                retry_after.as_secs().to_string(),
            )],
            Json(serde_json::json!({
                "error": "temporarily_unavailable",
                "error_description": "step-up verification is shedding load; retry shortly",
            })),
        )
            .into_response(),
        StepUpError::Locked { retry_after } => {
            crate::protocol::step_up::locked_json_response(*retry_after)
        }
        _ => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "step_up_required",
                "error_description":
                    "supply the account password, a current TOTP code, or an assertion from an \
                     enrolled passkey to enrol or remove a passkey",
            })),
        )
            .into_response(),
    }
}

pub async fn passkey_step_up_begin(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    _csrf: CsrfToken,
    headers: axum::http::HeaderMap,
) -> Response {
    use axum::Json;
    use base64::Engine as _;

    let origin = state.public_origin_str(&headers);
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();

    let challenge = match state.identity.start_webauthn_authentication(
        &session.realm_id,
        Some(&session.user_id),
        &AuthenticationOptions {
            rp_id: rp_id.clone(),
        },
    ) {
        Ok(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c),
        Err(e) => {
            tracing::warn!(error = %e, "passkey step-up begin failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Step-up unavailable").into_response();
        }
    };

    let allow_credentials: Vec<serde_json::Value> = load_passkey_rows(&state, &session)
        .into_iter()
        .map(|row| serde_json::json!({ "type": "public-key", "id": row.id_b64url }))
        .collect();

    let user_verification = state
        .identity
        .get_realm(&session.realm_id)
        .ok()
        .flatten()
        .and_then(|r| r.config().webauthn_user_verification.clone())
        .unwrap_or_else(|| "preferred".to_string());

    Json(serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "allowCredentials": allow_credentials,
        "userVerification": user_verification,
        "timeout": 300_000,
    }))
    .into_response()
}

pub async fn passkey_register_begin(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    _csrf: CsrfToken,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<StepUpProofBody>,
) -> Response {
    use axum::http::StatusCode;
    use axum::Json;
    use base64::Engine as _;

    let origin = state.public_origin_str(&headers);
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();

    if let Err(e) = verify_step_up(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        body.into_proof(&origin),
    )
    .await
    {
        return step_up_error_response(&e);
    }

    let (resident_key, user_verification) = state
        .identity
        .get_realm(&session.realm_id)
        .ok()
        .flatten()
        .map(|r| {
            let cfg = r.config();
            (
                cfg.webauthn_resident_key
                    .clone()
                    .unwrap_or_else(|| "preferred".to_string()),
                cfg.webauthn_user_verification
                    .clone()
                    .unwrap_or_else(|| "preferred".to_string()),
            )
        })
        .unwrap_or_else(|| ("preferred".to_string(), "preferred".to_string()));

    let options = RegistrationOptions {
        rp_id: rp_id.clone(),
        discoverable: resident_key != "discouraged",
    };

    match state
        .identity
        .start_webauthn_registration(&session.realm_id, &session.user_id, &options)
    {
        Ok(challenge) => {
            let challenge_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge);
            let user_id_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(session.user_id.as_uuid().as_bytes());
            let mut body = serde_json::json!({
                "challenge": challenge_b64,
                "rp": { "id": rp_id, "name": state.product_name },
                "user": {
                    "id": user_id_b64,
                    "name": session.user_email,
                    "displayName": session.user_email,
                },
                "pubKeyCredParams": [
                    { "type": "public-key", "alg": -7 },
                    { "type": "public-key", "alg": -257 },
                ],
                "authenticatorSelection": {
                    "residentKey": resident_key,
                    "userVerification": user_verification,
                },
                "attestation": "none",
            });
            super::handlers_common::add_registration_extensions(
                &state,
                &session.realm_id,
                &mut body,
            );
            Json(body).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "start_webauthn_registration failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Registration unavailable",
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct PasskeyRegisterCompleteBody {
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub client_extension_results: crate::identity::ClientExtensionResults,
}

pub async fn passkey_register_complete(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    _csrf: CsrfToken,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<PasskeyRegisterCompleteBody>,
) -> Response {
    use axum::http::StatusCode;
    use base64::Engine as _;

    let Ok(client_data_json) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&body.client_data_json)
    else {
        return (StatusCode::BAD_REQUEST, "Invalid client_data_json").into_response();
    };
    let Ok(attestation_object) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&body.attestation_object)
    else {
        return (StatusCode::BAD_REQUEST, "Invalid attestation_object").into_response();
    };

    let origin = state.public_origin_str(&headers);

    match state.identity.complete_webauthn_registration(
        &session.realm_id,
        &session.user_id,
        &client_data_json,
        &attestation_object,
        &origin,
        true,
        &body.client_extension_results,
    ) {
        Ok(cred) => {
            if let Some(ref name) = body.name {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    if let Err(e) = state.identity.rename_webauthn_credential(
                        &session.realm_id,
                        &session.user_id,
                        cred.credential_id(),
                        trimmed,
                    ) {
                        tracing::warn!(error = %e, "passkey rename after registration failed");
                    }
                }
            }
            if let Err(e) = audit_mfa_event(&state, &session, "passkey_register") {
                tracing::warn!(error = %e, "passkey register audit append failed");
            }
            (StatusCode::OK, "OK").into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "complete_webauthn_registration failed");
            (StatusCode::BAD_REQUEST, "Registration failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeletePasskeyForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub step_up_secret: Option<crate::core::FormSecret>,
    #[serde(default)]
    pub step_up_assertion: Option<String>,
}

impl DeletePasskeyForm {
    fn step_up(&mut self) -> StepUpProofBody {
        let secret = self.step_up_secret.take();
        let (password, totp_code) = match secret {
            Some(s) if is_totp_code(s.expose()) => (None, Some(s.expose().trim().to_string())),
            Some(s) => (Some(s), None),
            None => (None, None),
        };
        StepUpProofBody {
            password,
            totp_code,
            assertion: self
                .step_up_assertion
                .as_deref()
                .filter(|a| !a.trim().is_empty())
                .and_then(|a| serde_json::from_str(a).ok()),
        }
    }
}

fn is_totp_code(secret: &str) -> bool {
    let secret = secret.trim();
    secret.len() == 6 && secret.bytes().all(|b| b.is_ascii_digit())
}

pub async fn passkey_delete(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: axum::http::HeaderMap,
    axum::extract::Path(cred_id_b64): axum::extract::Path<String>,
    Form(mut form): Form<DeletePasskeyForm>,
) -> Response {
    use base64::Engine as _;

    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let Ok(cred_id_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cred_id_b64)
    else {
        return Redirect::to("/ui/account").into_response();
    };

    let origin = state.public_origin_str(&headers);
    if let Err(e) = verify_step_up(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        form.step_up().into_proof(&origin),
    )
    .await
    {
        return step_up_error_response(&e);
    }

    match state.identity.revoke_webauthn_credential(
        &session.realm_id,
        &session.user_id,
        &cred_id_bytes,
    ) {
        Ok(()) => {
            if let Err(e) = audit_mfa_event(&state, &session, "passkey_revoke") {
                tracing::warn!(error = %e, "passkey revoke audit append failed");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_webauthn_credential failed");
        }
    }

    Redirect::to("/ui/account").into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenamePasskeyBody {
    pub name: String,
}

pub async fn passkey_rename(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    _csrf: CsrfToken,
    axum::extract::Path(cred_id_b64): axum::extract::Path<String>,
    axum::Json(body): axum::Json<RenamePasskeyBody>,
) -> Response {
    use axum::http::StatusCode;
    use base64::Engine as _;

    let Ok(cred_id_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cred_id_b64)
    else {
        return (StatusCode::BAD_REQUEST, "Invalid credential ID").into_response();
    };

    match state.identity.rename_webauthn_credential(
        &session.realm_id,
        &session.user_id,
        &cred_id_bytes,
        body.name.trim(),
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "rename_webauthn_credential failed");
            (StatusCode::BAD_REQUEST, "Rename failed").into_response()
        }
    }
}

struct AccountSessionRow {
    id: String,
    device_label: String,
    ip_address: String,
    created_at: String,
    created_at_iso: String,
    last_active: String,
    last_active_iso: String,
    expires_at: String,
    expires_at_iso: String,
    is_current: bool,
}

#[derive(Template)]
#[template(path = "ui/account/sessions.html")]
#[allow(clippy::struct_excessive_bools)]
struct AccountSessionsTemplate {
    sessions: Vec<AccountSessionRow>,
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

impl AccountSessionsTemplate {
    fn new(
        session: &UiSession,
        sessions: Vec<AccountSessionRow>,
        is_admin: bool,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            sessions,
            chrome: true,
            active: "account",
            user_email: Some(session.user_email.clone()),
            is_admin,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub async fn sessions_index(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let rows = load_session_rows(&state, &session);
    let admin = super::handlers::is_admin(&state, &session);
    let mut tmpl = AccountSessionsTemplate::new(
        &session,
        rows,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct RevokeSessionForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn revoke_session(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    session: UiSession,
    axum::extract::Path(sid): axum::extract::Path<String>,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let Ok(uuid) = sid.parse::<uuid::Uuid>() else {
        return handlers_common::not_found("Session not found");
    };
    let target = SessionId::new(uuid);

    let target_session = match state.identity.get_session(&session.realm_id, &target) {
        Ok(Some(s)) if s.user_id() == &session.user_id => s,
        Ok(_) => return handlers_common::not_found("Session not found"),
        Err(e) => {
            tracing::warn!(error = %e, "sessions: get_session failed");
            return handlers_common::server_error();
        }
    };

    let is_current = target_session.id() == &session.session_id;

    match state.identity.revoke_session(&session.realm_id, &target) {
        Ok(()) | Err(IdentityError::SessionNotFound) => {
            audit_self_session_revoke(&state, &session, &target, false);
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_session failed");
            return handlers_common::server_error();
        }
    }

    if is_current {
        let secure = state.is_secure_request(&headers);
        let mut response = Redirect::to("/ui/login").into_response();
        for cookie in clearing_cookies(secure) {
            append_cookie(&mut response, &cookie);
        }
        response
    } else {
        Redirect::to("/ui/account/sessions").into_response()
    }
}

pub async fn revoke_other_sessions(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = match state.identity.list_sessions_by_user(
            &session.realm_id,
            &session.user_id,
            &crate::core::PageRequest::new(offset, batch),
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "revoke_other: list_sessions_by_user failed");
                return handlers_common::server_error();
            }
        };
        let n = page.items.len() as u64;
        for s in &page.items {
            if s.id() == &session.session_id || s.is_revoked() {
                continue;
            }
            let sid = s.id().clone();
            match state.identity.revoke_session(&session.realm_id, &sid) {
                Ok(()) | Err(IdentityError::SessionNotFound) => {
                    audit_self_session_revoke(&state, &session, &sid, true);
                }
                Err(e) => {
                    tracing::warn!(error = %e, session_id = %sid.as_uuid(), "revoke_session failed in batch");
                }
            }
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }

    Redirect::to("/ui/account/sessions").into_response()
}

fn audit_self_session_revoke(
    state: &Arc<WebState>,
    session: &UiSession,
    target: &SessionId,
    batch: bool,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let metadata = if batch {
        serde_json::json!({ "via": "self", "batch": true })
    } else {
        serde_json::json!({ "via": "self" })
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: session.realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: AuditAction::SessionRevoked,
        resource_type: "session".to_string(),
        resource_id: target.as_uuid().to_string(),
        metadata: Some(metadata),
    }) {
        tracing::warn!(error = %e, "self session revoke audit append failed");
    }
}

fn load_session_rows(state: &Arc<WebState>, session: &UiSession) -> Vec<AccountSessionRow> {
    let mut out = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = match state.identity.list_sessions_by_user(
            &session.realm_id,
            &session.user_id,
            &crate::core::PageRequest::new(offset, batch),
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list_sessions_by_user failed");
                break;
            }
        };
        let n = page.items.len() as u64;
        for s in page.items {
            if s.is_revoked() {
                continue;
            }
            out.push(AccountSessionRow {
                id: s.id().as_uuid().to_string(),
                device_label: s
                    .device_label()
                    .map_or_else(|| "Unknown device".to_string(), str::to_string),
                ip_address: s
                    .ip_address()
                    .map_or_else(|| "—".to_string(), str::to_string),
                created_at: format_ts(s.created_at()),
                created_at_iso: super::format_ts_iso(s.created_at()),
                last_active: format_ts(s.last_refreshed_at()),
                last_active_iso: super::format_ts_iso(s.last_refreshed_at()),
                expires_at: format_ts(s.expires_at()),
                expires_at_iso: super::format_ts_iso(s.expires_at()),
                is_current: s.id() == &session.session_id,
            });
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    out
}

fn format_ts(ts: Timestamp) -> String {
    super::format_ts(ts)
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    #[test]
    fn change_password_form_is_zeroized_and_redacted() {
        let form: ChangePasswordForm = serde_urlencoded::from_str(
            "current_password=CANARY-cur&new_password=CANARY-new&confirm_password=CANARY-cfm",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.current_password);
        assert_zeroize_on_drop(&form.new_password);
        assert_zeroize_on_drop(&form.confirm_password);
        assert_eq!(form.new_password.expose(), "CANARY-new");
        let dbg = format!("{form:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn activate_totp_form_password_is_zeroized() {
        let form: ActivateTotpForm =
            serde_urlencoded::from_str("code=123456&password=CANARY-pw").expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_eq!(form.password.expose(), "CANARY-pw");
    }
}
