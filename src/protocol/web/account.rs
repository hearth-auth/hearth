use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use qrcode::render::svg;
use qrcode::QrCode;

use crate::core::FormSecret;
use crate::identity::email::SignInChange;
use crate::identity::{
    gate_for_realm, is_totp_code, AuthenticationOptions, CleartextPassword, FactorEnrolment,
    IdentityError, MfaProof, OfferedMethods, RegistrationOptions, RequiredAction, SecondFactors,
    SessionContext, StepUpError,
};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::step_up::{step_up_error_response, StepUpProofBody};

use super::auth::{
    last_realm_value, login_url_for_realm, verify_csrf_form_field, CsrfToken, FirstFactor,
    UiSession,
};
use super::handlers::{verify_code, CodeCheck};
use super::templates::{render, Flash};
use super::WebState;

mod email;
mod mailed_code;
mod sessions;
pub(super) mod step_up;
pub(super) use step_up::sign_in_url;
pub use step_up::ProofFields;

use super::{format_ts, format_ts_iso, handlers};
pub use email::{
    admin_change_link, admin_change_link_submit, change_link, change_link_submit, email_page,
    email_submit, ChangeEmailForm,
};
pub(super) use mailed_code::before_passkey;
pub use mailed_code::{mailed_code_page, mailed_code_send, mailed_code_verify, NextPage, SendForm};
pub use sessions::{revoke_other_sessions, revoke_session, sessions_index, RevokeSessionForm};

#[derive(Template)]
#[template(path = "ui/account/index.html")]
struct AccountIndexTemplate {
    password_error: Option<String>,
    set_password_url: Option<String>,
    mfa_enabled: bool,
    offers: OfferedMethods,
    mailed_code_first: bool,
    has_allowed_passkey: bool,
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
    step_up: step_up::StepUpView,
    show_delegations: bool,
    show_approvals: bool,
    waiting_approvals: Option<String>,
}

struct PasskeyRow {
    id_b64url: String,
    name_display: String,
    algorithm: i64,
    discoverable: bool,
}

pub async fn account_index(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    account_page(&state, &session, None).await
}

async fn account_page(
    state: &Arc<WebState>,
    session: &UiSession,
    password_error: Option<&str>,
) -> Response {
    let factors = state
        .identity
        .second_factors(&session.realm_id, &session.user_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "account: factor lookup failed");
            SecondFactors::default()
        });
    render(&AccountIndexTemplate {
        password_error: password_error.map(str::to_string),
        set_password_url: set_password_url(state, session).await,
        mfa_enabled: factors.holds_totp(),
        offers: factors.offered,
        mailed_code_first: mailed_code::owed(state, session).await.is_err(),
        has_allowed_passkey: factors.passkey(),
        passkey_credentials: load_passkey_rows(state, session).await,
        chrome: true,
        active: "account",
        user_email: session.own_email(),
        is_admin: super::handlers::is_admin(state, session),
        flash: None,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        step_up: step_up::StepUpView::load(state, session, "/ui/account").await,
        show_delegations: state.agent_identity_enabled
            || has_live_delegations(state, session).await,
        show_approvals: state.agent_approval_enabled,
        waiting_approvals: if state.agent_approval_enabled {
            super::account_approvals::waiting(state, session).await
        } else {
            None
        },
    })
}

async fn set_password_url(state: &Arc<WebState>, session: &UiSession) -> Option<String> {
    let realm = state.identity.get_realm(&session.realm_id).await.ok()??;
    let has_password = state
        .identity
        .has_password_credential(&session.realm_id, &session.user_id)
        .await
        .unwrap_or(true);
    if has_password || !realm.config().allows_auth_method("password") {
        return None;
    }
    let login = super::auth::login_url_for_realm(Some(realm.name()));
    Some(format!(
        "{}/forgot-password",
        login.trim_end_matches("/login")
    ))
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
    #[serde(flatten)]
    pub proof: step_up::ProofFields,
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
        )
        .await;
    }

    let proof = form.proof.into_proof(&state.public_origin_str(&headers));
    if let Err(e) = step_up::verify_beside_password(&state, &session, proof).await {
        return password_step_up_refusal(&state, &session, &e).await;
    }

    let current = CleartextPassword::new(form.current_password.as_bytes().to_vec());
    let new_pw = CleartextPassword::new(form.new_password.as_bytes().to_vec());

    let identity = state.identity.clone();
    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let change_result = match crate::identity::gate_for_realm(&session.realm_id)
        .admitted(identity.change_password(&realm_id, &user_id, current, new_pw))
        .await
    {
        Ok(r) => r,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return super::handlers::kdf_shed_html_response(
                &state,
                retry_after,
                Some("/ui/account".to_string()),
            );
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "change_password KDF task panicked");
            return render_with_password_error(
                &state,
                &session,
                "Unable to change password right now.",
            )
            .await;
        }
    };

    match change_result {
        Ok(()) => {
            audit_password_changed(&state, &session);
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &session.realm_id,
                &session.user_id,
                crate::identity::email::SignInChange::Password,
            )
            .await;
            sign_in_again(&state, &session, "password_changed").await
        }
        Err(IdentityError::InvalidCredential { .. }) => {
            render_with_password_error(&state, &session, "Current password is incorrect.").await
        }
        Err(IdentityError::RateLimited) => locked_page(
            render_with_password_error(&state, &session, LOCKED_MESSAGE).await,
            crate::identity::password_retry_after(
                &state.identity,
                &session.realm_id,
                &session.user_id,
            ),
        ),
        Err(IdentityError::InvalidInput { reason }) => {
            render_with_password_error(&state, &session, &reason).await
        }
        Err(IdentityError::PasswordCompromised) => {
            render_with_password_error(&state, &session, super::handlers_common::PASSWORD_LEAKED)
                .await
        }
        Err(IdentityError::PasswordReused) => {
            render_with_password_error(
                &state,
                &session,
                "That password has been used before. Please choose a different one.",
            )
            .await
        }
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            super::handlers::kdf_shed_html_response(
                &state,
                retry_after,
                Some("/ui/account".to_string()),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "change_password failed");
            render_with_password_error(&state, &session, "Unable to change password right now.")
                .await
        }
    }
}

async fn password_step_up_refusal(
    state: &Arc<WebState>,
    session: &UiSession,
    refusal: &StepUpError,
) -> Response {
    if let StepUpError::Locked { retry_after } = refusal {
        let page = render_with_password_error(state, session, LOCKED_MESSAGE).await;
        return locked_page(page, *retry_after);
    }
    render_with_password_error(state, session, &refusal.to_string()).await
}

async fn render_with_password_error(
    state: &Arc<WebState>,
    session: &UiSession,
    msg: &str,
) -> Response {
    account_page(state, session, Some(msg)).await
}

async fn has_live_delegations(state: &WebState, session: &UiSession) -> bool {
    let user = session.user_id.to_string();
    let grants = state
        .identity
        .list_delegation_grants(&session.realm_id, &user);
    grants.await.map_or(true, |grants| !grants.is_empty())
}

pub(super) async fn sign_in_again(state: &WebState, session: &UiSession, notice: &str) -> Response {
    let realm = last_realm_value(&state.identity, &session.realm_id).await;
    let sign_in = login_url_for_realm(Some(&realm));
    Redirect::to(&format!("{sign_in}?notice={notice}")).into_response()
}

fn audit_password_changed(state: &Arc<WebState>, session: &UiSession) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: session.realm_id.clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: AuditAction::CredentialChanged,
            resource_type: "user".to_string(),
            resource_id: session.user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "via": "ui" }),
            )),
        },
    );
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
    step_up: step_up::StepUpView,
}

impl TotpEnrollTemplate {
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
            user_email: session.own_email(),
            is_admin,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
            step_up: step_up::StepUpView::default(),
        }
    }
}

pub async fn totp_enroll_form(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let admin = super::handlers::is_admin(&state, &session);
    let enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .await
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

    if let Some(first) = mailed_code::before_totp(&state, &session).await {
        return first;
    }

    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let identity = state.identity.clone();
    let enroll_result = identity
        .enroll_totp_in_session(&realm_id, &user_id, Some(&session.session_id))
        .await;

    match enroll_result {
        Ok(enrollment) => {
            let provisioning_uri =
                enrollment.provisioning_uri(&state.product_name_for(&session.realm_id));
            let qr_svg = generate_qr_svg(&provisioning_uri);
            let mut tmpl = TotpEnrollTemplate::new(
                &session,
                false,
                enrollment.secret_base32,
                provisioning_uri,
                qr_svg,
                enrollment.recovery_codes.as_slice().to_vec(),
                None,
                admin,
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.realm_theme_url = state.realm_theme_url();
            tmpl.step_up = step_up::StepUpView::load(&state, &session, TOTP_PAGE).await;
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
    #[serde(default)]
    pub step_up_assertion: Option<String>,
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

    if mailed_code::owed(&state, &session).await.is_err() {
        return Redirect::to(TOTP_PAGE).into_response();
    }
    match state
        .identity
        .load_pending_totp_secret(
            &session.realm_id,
            &session.user_id,
            Some(&session.session_id),
        )
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return Redirect::to(TOTP_PAGE).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "totp_activate: loading the started set-up failed");
            return super::handlers_common::server_error();
        }
    }

    let origin = state.public_origin_str(&headers);
    let proof = StepUpProofBody {
        password: Some(form.password),
        totp_code: None,
        assertion: step_up::parse_assertion(form.step_up_assertion.as_deref()),
    }
    .into_proof(&origin);
    match step_up::verify(&state, &session, proof).await {
        Ok(()) => {}
        Err(StepUpError::Locked { retry_after }) => {
            return locked_page(
                render_totp_error(&state, &session, LOCKED_MESSAGE).await,
                retry_after,
            );
        }
        Err(StepUpError::Overloaded { retry_after }) => {
            return totp_page_shed(&state, retry_after);
        }
        Err(e) => return render_totp_error(&state, &session, &e.to_string()).await,
    }

    let realm_id = session.realm_id.clone();
    let user_id = session.user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();
    let verify_result = identity
        .verify_totp_enrollment(&realm_id, &user_id, &code)
        .await;

    match verify_result {
        Ok(()) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &session.realm_id,
                &session.user_id,
                crate::identity::email::SignInChange::Totp,
            )
            .await;
            audit_mfa_event(&state, &session, "mfa_enable", None);
            Redirect::to("/ui/account").into_response()
        }
        Err(IdentityError::InvalidMfaCode) => {
            render_totp_error(
                &state,
                &session,
                "Invalid authentication code. Wait for the next code in your app, then enter it.",
            )
            .await
        }
        Err(IdentityError::MfaNotEnabled) => Redirect::to("/ui/account/totp").into_response(),
        Err(IdentityError::MfaAlreadyEnabled) => Redirect::to("/ui/account").into_response(),
        Err(IdentityError::KdfOverloaded { retry_after }) => totp_page_shed(&state, retry_after),
        Err(e) => {
            tracing::warn!(error = %e, "verify_totp_enrollment failed");
            render_totp_error(&state, &session, "Unable to activate MFA right now.").await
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

fn totp_page_shed(state: &WebState, retry_after: std::time::Duration) -> Response {
    super::handlers::kdf_shed_html_response(state, retry_after, Some(TOTP_PAGE.to_string()))
}

async fn check_confirming_code(
    state: &Arc<WebState>,
    session: &UiSession,
    code: &str,
) -> Result<&'static str, Response> {
    let code = code.trim();
    let mut check = CodeCheck {
        realm: &session.realm_id,
        user: &session.user_id,
        withdrawn: false,
        return_to: None,
        page: TOTP_PAGE,
    };
    let mut checked = verify_code(state, &check, code).await?;
    if let Err(IdentityError::MfaMethodNotAllowed { .. }) = checked {
        check.withdrawn = true;
        checked = verify_code(state, &check, code).await?;
    }
    match checked {
        Ok(()) if is_totp_code(code) => Ok("totp"),
        Ok(()) => Ok("recovery_code"),
        Err(IdentityError::RateLimited) => Err(locked_page(
            render_disable_error(state, session, LOCKED_MESSAGE),
            crate::identity::totp_retry_after(&state.identity, &session.realm_id, &session.user_id),
        )),
        Err(IdentityError::InvalidMfaCode) => Err(render_disable_error(
            state,
            session,
            "Invalid authentication code. Please try again.",
        )),
        Err(e) => {
            tracing::warn!(error = %e, "code check on the account page failed");
            Err(render_disable_error(
                state,
                session,
                "Unable to verify code right now.",
            ))
        }
    }
}

enum Removal {
    Remove,
    Replace,
    Refuse,
}

async fn what_removal_does(state: &Arc<WebState>, session: &UiSession) -> Result<Removal, ()> {
    let (realm, user) = (&session.realm_id, &session.user_id);
    let factors = state
        .identity
        .second_factors(realm, user)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "totp removal: factor lookup failed");
        })?;
    let required = factors.passkey_is_required()
        || super::required_action::mfa_requirement_for(state, realm, user, None).await?;
    Ok(if !required || factors.passkey() {
        Removal::Remove
    } else if factors.enrolment() == Some(FactorEnrolment::Totp) {
        Removal::Replace
    } else {
        Removal::Refuse
    })
}

async fn replace_totp(
    state: &Arc<WebState>,
    session: &UiSession,
    headers: &HeaderMap,
    peer_addr: std::net::SocketAddr,
    proof: &'static str,
) -> Response {
    let (realm, user) = (&session.realm_id, &session.user_id);
    if let Err(e) = state.identity.start_totp_replacement(realm, user).await {
        tracing::warn!(error = %e, "start_totp_replacement failed");
        return render_disable_error(state, session, "Unable to replace the app right now.");
    }
    if proof == "recovery_code" {
        let change = SignInChange::TotpReplacementWithRecoveryCode;
        mail_totp_change(state, session, change).await;
    }
    audit_mfa_event(state, session, "mfa_replace_start", Some(proof));
    let access_generation = match super::required_action::generation_of_open_session(
        state,
        realm,
        user,
        Some(&session.session_id),
    )
    .await
    {
        Ok(generation) => generation,
        Err(response) => return response,
    };
    if let Err(e) = state
        .identity
        .require_new_sign_in(realm, &session.session_id)
        .await
    {
        tracing::warn!(error = %e, "totp replacement: ending the open session failed");
        return render_disable_error(state, session, "Unable to replace the app right now.");
    }
    let first = FirstFactor::of_sign_in(session.sign_in);
    let ctx = SessionContext {
        mfa_proof: match session.mfa_proof {
            MfaProof::Proved => first.proof(),
            other => other,
        },
        sign_in: session.sign_in,
        ..super::required_action::client_context(state, headers, peer_addr)
    };
    super::required_action::start_browser_actions(
        state,
        &session.realm_id,
        &session.user_id,
        Some("/ui/account"),
        &ctx,
        access_generation,
        first,
        headers,
        state.clock.now(),
        &super::required_action::ActionScope {
            set_up: Some(RequiredAction::EnrollMfa),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_else(|| Redirect::to("/ui/account").into_response())
}

async fn mail_totp_change(state: &Arc<WebState>, session: &UiSession, change: SignInChange) {
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        &session.realm_id,
        &session.user_id,
        change,
    )
    .await;
}

pub async fn totp_disable(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<DisableTotpForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let removal = match what_removal_does(&state, &session).await {
        Ok(Removal::Refuse) => {
            return render_disable_error(&state, &session, NEEDS_ANOTHER_FACTOR);
        }
        Ok(removal) => removal,
        Err(()) => {
            return render_disable_error(&state, &session, "Unable to disable MFA right now.");
        }
    };
    let proof = match check_confirming_code(&state, &session, &form.current_totp_code).await {
        Ok(proof) => proof,
        Err(page) => return page,
    };
    if matches!(removal, Removal::Replace) {
        return replace_totp(&state, &session, &headers, peer_addr, proof).await;
    }

    let disabled = state
        .identity
        .disable_mfa(&session.realm_id, &session.user_id)
        .await;
    match IdentityError::unless_done(disabled) {
        disabled @ (Ok(()) | Err(IdentityError::MfaNotEnabled)) => {
            let change = if proof == "recovery_code" {
                SignInChange::TotpRemovedWithRecoveryCode
            } else {
                SignInChange::TotpRemoved
            };
            mail_totp_change(&state, &session, change).await;
            if disabled.is_ok() {
                audit_mfa_event(&state, &session, "mfa_disable", Some(proof));
            }
            sign_in_again(&state, &session, "totp_removed").await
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
        .load_pending_recovery_codes(
            &session.realm_id,
            &session.user_id,
            Some(&session.session_id),
        )
        .await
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

    let (realm_id, user_id) = (&session.realm_id, &session.user_id);
    let replaced = gate_for_realm(realm_id).admitted_as_one(async {
        let proof = check_confirming_code(&state, &session, &form.current_totp_code).await?;
        let codes = state.identity.regenerate_recovery_codes(realm_id, user_id);
        Ok((proof, codes.await))
    });
    let (proof, result) = match Box::pin(replaced).await.map_err(IdentityError::from) {
        Ok(Ok(replaced)) => replaced,
        Ok(Err(page)) => return page,
        Err(e) => ("", Err(e)),
    };

    let codes = match result {
        Ok(c) => c,
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            return totp_page_shed(&state, retry_after);
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/ui/account/totp").into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "regenerate_recovery_codes failed");
            return render_totp_error(&state, &session, "Unable to regenerate codes right now.")
                .await;
        }
    };
    if proof == "recovery_code" {
        mail_totp_change(
            &state,
            &session,
            SignInChange::CodesReplacedWithRecoveryCode,
        )
        .await;
    }
    audit_mfa_event(&state, &session, "recovery_codes_replace", Some(proof));

    let admin = super::handlers::is_admin(&state, &session);
    let mut tmpl = TotpEnrollTemplate::new(
        &session,
        true,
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

pub(super) const LAST_WAY_IN: &str =
    "This is your last way to sign in. Add another way to sign in first.";

const NEEDS_ANOTHER_FACTOR: &str =
    "A second factor is required here. Add another second factor first, then remove this app.";

const TOTP_PAGE: &str = "/ui/account/totp";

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

async fn render_totp_error(state: &Arc<WebState>, session: &UiSession, msg: &str) -> Response {
    let admin = super::handlers::is_admin(state, session);
    let enabled = state
        .identity
        .mfa_enabled(&session.realm_id, &session.user_id)
        .await
        .unwrap_or(false);

    if enabled {
        return render_disable_error(state, session, msg);
    }

    let secret_base32 = state
        .identity
        .load_pending_totp_secret(
            &session.realm_id,
            &session.user_id,
            Some(&session.session_id),
        )
        .await
        .unwrap_or_default()
        .unwrap_or_default();
    let recovery_codes = state
        .identity
        .load_pending_recovery_codes(
            &session.realm_id,
            &session.user_id,
            Some(&session.session_id),
        )
        .await
        .unwrap_or_default()
        .unwrap_or_default();
    let provisioning_uri = if secret_base32.is_empty() {
        String::new()
    } else {
        crate::identity::totp::generate_provisioning_uri(
            &secret_base32,
            &session.label(),
            &state.product_name_for(&session.realm_id),
        )
    };
    let qr_svg = if provisioning_uri.is_empty() {
        String::new()
    } else {
        generate_qr_svg(&provisioning_uri)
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
    tmpl.step_up = step_up::StepUpView::load(state, session, TOTP_PAGE).await;
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

fn audit_mfa_event(
    state: &Arc<WebState>,
    session: &UiSession,
    op: &'static str,
    proof: Option<&'static str>,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    #[derive(serde::Serialize)]
    struct Details {
        via: &'static str,
        op: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        proof: Option<&'static str>,
    }
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: session.realm_id.clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: AuditAction::CredentialChanged,
            resource_type: "user".to_string(),
            resource_id: session.user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&Details {
                via: "ui",
                op,
                proof,
            })),
        },
    );
}

async fn load_passkey_rows(state: &Arc<WebState>, session: &UiSession) -> Vec<PasskeyRow> {
    state
        .identity
        .list_webauthn_credentials(&session.realm_id, &session.user_id)
        .await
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

    let takes_a_tap = crate::identity::step_up_takes_a_tap(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        session.signed_in(),
        state.clock.now(),
    )
    .unwrap_or(false);
    let challenge = match state
        .identity
        .start_webauthn_authentication(
            &session.realm_id,
            Some(&session.user_id),
            &AuthenticationOptions {
                rp_id: rp_id.clone(),
            },
        )
        .await
    {
        Ok(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c),
        Err(e) => {
            tracing::warn!(error = %e, "passkey step-up begin failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Step-up unavailable").into_response();
        }
    };

    let allow_credentials: Vec<serde_json::Value> = load_passkey_rows(&state, &session)
        .await
        .into_iter()
        .map(|row| serde_json::json!({ "type": "public-key", "id": row.id_b64url }))
        .collect();

    Json(serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "allowCredentials": allow_credentials,
        "userVerification": if takes_a_tap { "preferred" } else { "required" },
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

    let access_generation = match step_up::generation_before_the_proof(&state, &session).await {
        Ok(generation) => generation,
        Err(resp) => return resp,
    };
    if let Err(e) = mailed_code::owed(&state, &session).await {
        return step_up_error_response(&e);
    }
    if super::passkey_prompt::takes_ticket(&state, &session, &headers).await {
        let proof = Some("sign_in_ticket");
        audit_mfa_event(&state, &session, "passkey_register_start", proof);
    } else if let Err(e) = step_up::verify(&state, &session, body.into_proof(&origin)).await {
        return step_up_error_response(&e);
    }

    let (resident_key, user_verification) = state
        .identity
        .get_realm(&session.realm_id)
        .await
        .ok()
        .flatten()
        .map_or_else(
            || ("preferred".to_string(), "preferred".to_string()),
            |r| {
                let cfg = r.config();
                (
                    cfg.webauthn_resident_key
                        .clone()
                        .unwrap_or_else(|| "preferred".to_string()),
                    cfg.webauthn_user_verification
                        .clone()
                        .unwrap_or_else(|| "preferred".to_string()),
                )
            },
        );

    let options = RegistrationOptions {
        rp_id: rp_id.clone(),
        discoverable: resident_key != "discouraged",
    };

    match state
        .identity
        .start_webauthn_registration_under(
            &session.realm_id,
            &session.user_id,
            access_generation,
            &options,
        )
        .await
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
                    "name": session.label(),
                    "displayName": session.label(),
                },
                "pubKeyCredParams": super::handlers_common::passkey_algorithms(),
                "authenticatorSelection": {
                    "residentKey": resident_key,
                    "userVerification": user_verification,
                },
            });
            super::handlers_common::apply_registration_policy(&state, &session.realm_id, &mut body)
                .await;
            Json(body).into_response()
        }
        Err(e) => {
            if let Some(refused) = super::handlers_common::passkey_registration_refused(&e) {
                return refused;
            }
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

    match state
        .identity
        .complete_webauthn_registration(
            &session.realm_id,
            &session.user_id,
            &client_data_json,
            &attestation_object,
            &origin,
            true,
            &body.client_extension_results,
        )
        .await
    {
        Ok(cred) => {
            if let Some(ref name) = body.name {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    if let Err(e) = state
                        .identity
                        .rename_webauthn_credential(
                            &session.realm_id,
                            &session.user_id,
                            cred.credential_id(),
                            trimmed,
                        )
                        .await
                    {
                        tracing::warn!(error = %e, "passkey rename after registration failed");
                    }
                }
            }
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &session.realm_id,
                &session.user_id,
                crate::identity::email::SignInChange::Passkey,
            )
            .await;
            audit_mfa_event(&state, &session, "passkey_register", None);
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
            Some(s) if is_totp_code(s.expose().trim()) => {
                (None, Some(s.expose().trim().to_string()))
            }
            Some(s) => (Some(s), None),
            None => (None, None),
        };
        StepUpProofBody {
            password,
            totp_code,
            assertion: step_up::parse_assertion(self.step_up_assertion.as_deref()),
        }
    }
}

#[derive(serde::Serialize)]
struct Refusal {
    error: &'static str,
    error_description: &'static str,
}

fn last_way_in_response() -> Response {
    let refusal = Refusal {
        error: "last_sign_in_method",
        error_description: LAST_WAY_IN,
    };
    (StatusCode::CONFLICT, axum::Json(refusal)).into_response()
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
    if let Err(e) = step_up::verify(&state, &session, form.step_up().into_proof(&origin)).await {
        return step_up_error_response(&e);
    }

    match state
        .identity
        .remove_own_passkey(&session.realm_id, &session.user_id, &cred_id_bytes)
        .await
    {
        Ok(()) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &session.realm_id,
                &session.user_id,
                crate::identity::email::SignInChange::PasskeyRemoved,
            )
            .await;
            audit_mfa_event(&state, &session, "passkey_revoke", None);
        }
        Err(IdentityError::LastSignInMethod) => return last_way_in_response(),
        Err(e) => {
            tracing::warn!(error = %e, "remove_own_passkey failed");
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

    match state
        .identity
        .rename_webauthn_credential(
            &session.realm_id,
            &session.user_id,
            &cred_id_bytes,
            body.name.trim(),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "rename_webauthn_credential failed");
            (StatusCode::BAD_REQUEST, "Rename failed").into_response()
        }
    }
}

#[cfg(test)]
mod secret_field_tests;
