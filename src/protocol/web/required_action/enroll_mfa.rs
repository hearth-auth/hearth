use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token;
use crate::identity::SessionContext;
use crate::identity::{FactorEnrolment, RequiredAction, SecondFactor};
use crate::protocol::client_info::PeerAddr;

use super::super::handlers_common;
use super::super::WebState;

use super::passkey::render_enroll_passkey_page;
use super::{
    advance_flow, clear_persisted_action, client_context, mfa_requirement_for, ra_claims_user_id,
    ra_form_ok, ra_form_refused, ra_form_token, read_ra_cookie, skip_satisfied_action,
    unless_pending, validated_ra_session_at,
};

#[derive(Template)]
#[template(path = "ui/required_action/enroll_mfa.html")]
struct EnrollMfaPageTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EnrollMfaForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub code: String,
}

pub(super) enum EnrollMfaStatus {
    Satisfied,
    NeedsPasskey,
    NeedsTotp,
    ProveOld(SecondFactor),
    NothingOffered { required: bool },
}

pub(super) async fn enroll_mfa_status(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
) -> Result<EnrollMfaStatus, ()> {
    let factors = state
        .identity
        .second_factors(realm, user_id)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "enroll_mfa_status: factor lookup failed");
        })?;
    if factors.holds_a_factor_beside(claims.opened_by(), claims.proof()) {
        return Ok(EnrollMfaStatus::Satisfied);
    }
    if !claims.old_factor_proved() {
        if let Some(factor) = factors.withdrawn_before_set_up(claims.opened_by(), claims.proof()) {
            return Ok(EnrollMfaStatus::ProveOld(factor));
        }
    }
    match factors.enrolment() {
        Some(FactorEnrolment::Totp) => Ok(EnrollMfaStatus::NeedsTotp),
        Some(FactorEnrolment::Passkey) => Ok(EnrollMfaStatus::NeedsPasskey),
        Some(FactorEnrolment::EmailOtp) | None => {
            let client_id = claims.oidc_params.as_ref().map(|o| o.client_id.as_str());
            let required = mfa_requirement_for(state, realm, user_id, client_id).await?;
            Ok(EnrollMfaStatus::NothingOffered {
                required: required || factors.passkey_is_required(),
            })
        }
    }
}

fn nothing_offered_page(state: &Arc<WebState>, headers: &HeaderMap) -> Response {
    enroll_mfa_error_page(
        state,
        headers,
        "This sign-in requires a second factor, but this realm offers none that you can set \
         up here. Ask your administrator to allow authenticator apps or passkeys.",
        StatusCode::CONFLICT,
    )
}

fn enroll_mfa_error_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    message: &str,
    status: StatusCode,
) -> Response {
    let tmpl = EnrollMfaPageTemplate {
        error: Some(message.to_string()),
        secret_base32: String::new(),
        provisioning_uri: String::new(),
        qr_svg: String::new(),
        recovery_codes: Vec::new(),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    super::templates::render_status(&tmpl, status)
}

async fn enroll_mfa_gate(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: ra_token::RaClaims,
    headers: &HeaderMap,
    client: &SessionContext,
    now: Timestamp,
) -> Option<Response> {
    let reason = match enroll_mfa_status(state, realm, user_id, &claims).await {
        Err(()) => return Some(handlers_common::server_error()),
        Ok(EnrollMfaStatus::NeedsTotp) => return None,
        Ok(EnrollMfaStatus::ProveOld(factor)) => {
            let page = match factor {
                SecondFactor::WithdrawnPasskey => super::old_factor::PASSKEY_PAGE,
                _ => super::old_factor::CODE_PAGE,
            };
            return Some(Redirect::to(page).into_response());
        }
        Ok(EnrollMfaStatus::NeedsPasskey) => {
            return Some(render_enroll_passkey_page(state, headers));
        }
        Ok(EnrollMfaStatus::NothingOffered { required: true }) => {
            return Some(nothing_offered_page(state, headers));
        }
        Ok(EnrollMfaStatus::NothingOffered { required: false }) => "method_not_offered",
        Ok(EnrollMfaStatus::Satisfied) => "mfa_already_enrolled",
    };
    Some(
        skip_satisfied_action(
            state,
            realm,
            user_id,
            claims,
            RequiredAction::EnrollMfa,
            reason,
            client,
            state.is_secure_request(headers),
            now,
        )
        .await,
    )
}

pub async fn enroll_mfa_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(token_str) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&token_str) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state
        .identity
        .validate_ra_token(&realm, &token_str, now)
        .await
    {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return handlers_common::bad_request("Required-action session has expired");
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollMfa) {
        return next;
    }

    let client = client_context(&state, &headers, peer_addr);
    if let Some(resp) = enroll_mfa_gate(
        &state,
        &realm,
        &user_id,
        claims.clone(),
        &headers,
        &client,
        now,
    )
    .await
    {
        return resp;
    }

    let identity = state.identity.clone();
    let enroll_realm = realm.clone();
    let enroll_user = user_id.clone();
    let enroll_result = identity.enroll_totp(&enroll_realm, &enroll_user).await;

    match enroll_result {
        Ok(enrollment) => {
            let qr_svg = super::account::generate_qr_svg(&enrollment.provisioning_uri);
            let tmpl = EnrollMfaPageTemplate {
                error: None,
                secret_base32: enrollment.secret_base32,
                provisioning_uri: enrollment.provisioning_uri,
                qr_svg,
                recovery_codes: enrollment.recovery_codes.as_slice().to_vec(),
                chrome: false,
                active: "",
                user_email: None,
                is_admin: false,
                narrow: true,
                flash: None,
                csrf: ra_form_token(&state, &headers),
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            };
            super::templates::render(&tmpl)
        }
        Err(IdentityError::MfaAlreadyEnabled) => {
            let secure = state.is_secure_request(&headers);
            skip_satisfied_action(
                &state,
                &realm,
                &user_id,
                claims,
                RequiredAction::EnrollMfa,
                "mfa_already_enrolled",
                &client_context(&state, &headers, peer_addr),
                secure,
                now,
            )
            .await
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_page: enroll_totp failed");
            enroll_mfa_error_page(
                &state,
                &headers,
                "Unable to start MFA enrollment. Please try again.",
                StatusCode::INTERNAL_SERVER_ERROR,
            )
        }
    }
}

async fn record_totp_set_up(state: &Arc<WebState>, realm: &RealmId, user_id: &UserId) {
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm,
        user_id,
        crate::identity::email::SignInChange::Totp,
    )
    .await;
    clear_persisted_action(state, realm, user_id, RequiredAction::EnrollMfa).await;
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "ENROLL_MFA" }),
        )),
    }) {
        tracing::warn!(error = %e, "enroll_mfa_submit: audit append failed");
    }
}

pub async fn enroll_mfa_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<EnrollMfaForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let now = state.clock.now();
    let (realm, claims, _) = match validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollMfa) {
        return next;
    }
    match enroll_mfa_status(&state, &realm, &user_id, &claims).await {
        Ok(EnrollMfaStatus::ProveOld(_)) => {
            return Redirect::to("/required-action/enroll-mfa").into_response();
        }
        Ok(_) => {}
        Err(()) => return handlers_common::server_error(),
    }
    let realm_clone = realm.clone();
    let user_id_clone = user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();

    let verify_result = identity
        .verify_totp_enrollment(&realm_clone, &user_id_clone, &code)
        .await;

    let render_error = |msg: &str| {
        let tmpl = EnrollMfaPageTemplate {
            error: Some(msg.to_string()),
            secret_base32: String::new(),
            provisioning_uri: String::new(),
            qr_svg: String::new(),
            recovery_codes: Vec::new(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            narrow: true,
            flash: None,
            csrf: ra_form_token(&state, &headers),
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        };
        super::templates::render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY)
    };

    match verify_result {
        Err(IdentityError::InvalidMfaCode) => {
            return render_error("Invalid code. Please re-scan the QR code and try again.");
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/required-action/enroll-mfa").into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_submit: verify_totp_enrollment failed");
            return render_error("Unable to verify the code. Please try again.");
        }
        Ok(()) => {}
    }

    record_totp_set_up(&state, &realm, &user_id).await;
    let mut claims = claims;
    claims.record_enrolled_factor();
    let secure = state.is_secure_request(&headers);
    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::EnrollMfa,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await
}
