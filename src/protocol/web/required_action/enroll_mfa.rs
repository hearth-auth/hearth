use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::email::SignInChange;
use crate::identity::error::IdentityError;
use crate::identity::ra_token;
use crate::identity::{FactorEnrolment, RequiredAction, SecondFactor};
use crate::identity::{RecoveryCodes, SessionContext, TotpEnrollment};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::step_up::needs_mailed_code;

use super::super::handlers_common;
use super::super::WebState;

use super::passkey::render_enroll_passkey_page;
use super::{
    advance_flow, clear_persisted_action, client_context, mfa_requirement_for, no_open_sign_in,
    ra_claims_user_id, ra_form_ok, ra_form_refused, ra_form_token, read_ra_cookie,
    skip_satisfied_action, unless_pending, validated_ra_session_at,
};

const WRONG_CODE: &str =
    "This code is wrong or was used already. Wait for the next code in your app, then enter it.";

#[derive(Template)]
#[template(path = "ui/required_action/enroll_mfa.html")]
struct EnrollMfaPageTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    passkey_instead: bool,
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
    NeedsTotp { or_passkey: bool },
    ReplacesTotp,
    ProveOld(SecondFactor),
    MailedCode,
    NothingOffered { required: bool },
}

async fn replacement_in_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
) -> Result<Option<TotpEnrollment>, IdentityError> {
    if !claims.old_factor_proved() {
        return Ok(None);
    }
    state
        .identity
        .pending_totp_replacement(realm, user_id)
        .await
}

async fn set_up_in_progress(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
) -> Result<Option<TotpEnrollment>, IdentityError> {
    if let Some(replacement) = replacement_in_flow(state, realm, user_id, claims).await? {
        return Ok(Some(replacement));
    }
    let identity = &state.identity;
    let secret = identity.load_pending_totp_secret(realm, user_id, None);
    let codes = identity.load_pending_recovery_codes(realm, user_id, None);
    let (Some(secret_base32), Some(codes)) = (secret.await?, codes.await?) else {
        return Ok(None);
    };
    let user = identity
        .get_user(realm, user_id)?
        .ok_or(IdentityError::UserNotFound)?;
    Ok(Some(TotpEnrollment {
        account: user.email().to_string(),
        secret_base32,
        recovery_codes: RecoveryCodes::new(codes),
    }))
}

async fn wrong_code_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
    passkey_instead: bool,
) -> Response {
    match set_up_in_progress(state, realm, user_id, claims).await {
        Ok(Some(set_up)) => set_up_page(
            state,
            headers,
            realm,
            set_up,
            passkey_instead,
            Some(WRONG_CODE),
        ),
        Ok(None) => Redirect::to("/required-action/enroll-mfa").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_submit: set-up lookup failed");
            handlers_common::server_error()
        }
    }
}

pub(super) async fn enroll_mfa_status(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
) -> Result<EnrollMfaStatus, ()> {
    let replacement = replacement_in_flow(state, realm, user_id, claims)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "enroll_mfa_status: replacement lookup failed");
        })?;
    if replacement.is_some() {
        return Ok(EnrollMfaStatus::ReplacesTotp);
    }
    let factors = state
        .identity
        .second_factors(realm, user_id)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "enroll_mfa_status: factor lookup failed");
        })?;
    if claims.oidc_params.is_none() && factors.lacks_the_way_in(claims.opened_by()) {
        return Ok(EnrollMfaStatus::NeedsPasskey);
    }
    if factors.holds_a_factor_beside(claims.opened_by(), claims.proof()) {
        return Ok(EnrollMfaStatus::Satisfied);
    }
    if !claims.old_factor_proved() {
        if let Some(factor) = factors.withdrawn_before_set_up(claims.opened_by(), claims.proof()) {
            return Ok(EnrollMfaStatus::ProveOld(factor));
        }
    }
    let sets_up = matches!(
        factors.enrolment(),
        Some(FactorEnrolment::Totp | FactorEnrolment::Passkey)
    );
    if sets_up && mailed_code_owed(state, realm, user_id, claims).await? {
        return Ok(EnrollMfaStatus::MailedCode);
    }
    match factors.enrolment() {
        Some(FactorEnrolment::Totp) => Ok(EnrollMfaStatus::NeedsTotp {
            or_passkey: factors.passkey_instead_of_new_app(),
        }),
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

async fn mailed_code_owed(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &ra_token::RaClaims,
) -> Result<bool, ()> {
    let mail = state.email.as_ref();
    let (sign_in, proof) = (claims.opened_by(), claims.proof());
    needs_mailed_code(&state.identity, mail, realm, user_id, sign_in, proof)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "enroll_mfa_status: factor lookup failed");
        })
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
        passkey_instead: false,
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

fn set_up_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm: &RealmId,
    enrollment: TotpEnrollment,
    passkey_instead: bool,
    error: Option<&str>,
) -> Response {
    let status = if error.is_some() {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::OK
    };
    let provisioning_uri = enrollment.provisioning_uri(&state.product_name_for(realm));
    let tmpl = EnrollMfaPageTemplate {
        error: error.map(str::to_string),
        qr_svg: super::account::generate_qr_svg(&provisioning_uri),
        secret_base32: enrollment.secret_base32,
        provisioning_uri,
        recovery_codes: enrollment.recovery_codes.as_slice().to_vec(),
        passkey_instead,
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
    with_passkey: bool,
    now: Timestamp,
) -> Result<bool, Response> {
    let reason = match enroll_mfa_status(state, realm, user_id, &claims).await {
        Err(()) => return Err(handlers_common::server_error()),
        Ok(EnrollMfaStatus::NeedsTotp { or_passkey: true }) if with_passkey => {
            return Err(render_enroll_passkey_page(state, headers, true));
        }
        Ok(EnrollMfaStatus::NeedsTotp { or_passkey }) => return Ok(or_passkey),
        Ok(EnrollMfaStatus::ReplacesTotp) => return Ok(false),
        Ok(EnrollMfaStatus::ProveOld(factor)) => {
            let page = match factor {
                SecondFactor::WithdrawnPasskey => super::old_factor::PASSKEY_PAGE,
                _ => super::old_factor::CODE_PAGE,
            };
            return Err(Redirect::to(page).into_response());
        }
        Ok(EnrollMfaStatus::MailedCode) => {
            return Err(Redirect::to(super::mailed_code::page_for(&claims)).into_response());
        }
        Ok(EnrollMfaStatus::NeedsPasskey) => {
            return Err(render_enroll_passkey_page(state, headers, false));
        }
        Ok(EnrollMfaStatus::NothingOffered { required: true }) => {
            return Err(nothing_offered_page(state, headers));
        }
        Ok(EnrollMfaStatus::NothingOffered { required: false }) => "method_not_offered",
        Ok(EnrollMfaStatus::Satisfied) => "mfa_already_enrolled",
    };
    Err(skip_satisfied_action(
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
    .await)
}

#[derive(Debug, Default, Deserialize)]
pub struct EnrollMfaQuery {
    #[serde(default)]
    pub with: Option<String>,
}

pub async fn enroll_mfa_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<EnrollMfaQuery>,
) -> Response {
    let Some(token_str) = read_ra_cookie(&headers) else {
        return no_open_sign_in();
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
    let passkey_instead = match enroll_mfa_gate(
        &state,
        &realm,
        &user_id,
        claims.clone(),
        &headers,
        &client,
        query.with.as_deref() == Some("passkey"),
        now,
    )
    .await
    {
        Ok(passkey_instead) => passkey_instead,
        Err(resp) => return resp,
    };

    let enroll_result = match replacement_in_flow(&state, &realm, &user_id, &claims).await {
        Ok(Some(replacement)) => Ok(replacement),
        Ok(None) => state.identity.enroll_totp(&realm, &user_id).await,
        Err(e) => Err(e),
    };

    match enroll_result {
        Ok(enrollment) => set_up_page(&state, &headers, &realm, enrollment, passkey_instead, None),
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

async fn record_totp_set_up(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    change: SignInChange,
) {
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm,
        user_id,
        change,
    )
    .await;
    if !clear_persisted_action(state, realm, user_id, RequiredAction::EnrollMfa).await {
        return;
    }
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user_id.as_uuid().to_string(),
            action: AuditAction::RequiredActionCompleted,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "action_type": "ENROLL_MFA" }),
            )),
        },
    );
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
    let status = match enroll_mfa_status(&state, &realm, &user_id, &claims).await {
        Ok(EnrollMfaStatus::ProveOld(_) | EnrollMfaStatus::MailedCode) => {
            return Redirect::to("/required-action/enroll-mfa").into_response();
        }
        Ok(status) => status,
        Err(()) => return handlers_common::server_error(),
    };
    let replacing = matches!(status, EnrollMfaStatus::ReplacesTotp);
    let code = form.code.trim();
    let identity = &state.identity;
    let (verify_result, change) = if replacing {
        let confirmed = identity
            .confirm_totp_replacement(&realm, &user_id, claims.access_generation, code)
            .await;
        (confirmed, SignInChange::TotpReplaced)
    } else {
        let verified = identity
            .verify_totp_enrollment(&realm, &user_id, code)
            .await
            .map(|()| claims.access_generation);
        (verified, SignInChange::Totp)
    };

    let access_generation = match verify_result {
        Err(IdentityError::InvalidMfaCode) => {
            let or_passkey = matches!(status, EnrollMfaStatus::NeedsTotp { or_passkey: true });
            return wrong_code_page(&state, &headers, &realm, &user_id, &claims, or_passkey).await;
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/required-action/enroll-mfa").into_response();
        }
        Err(IdentityError::InvalidToken) => {
            let login_page = super::super::auth::login_page_of(&state, &realm).await;
            return Redirect::to(&login_page).into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_submit: verify_totp_enrollment failed");
            return enroll_mfa_error_page(
                &state,
                &headers,
                "Unable to verify the code. Please try again.",
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
        Ok(generation) => generation,
    };

    record_totp_set_up(&state, &realm, &user_id, change).await;
    let mut claims = claims;
    claims.record_enrolled_factor();
    claims.access_generation = access_generation;
    if let Some(oidc) = claims.oidc_params.as_mut().filter(|_| replacing) {
        oidc.browser_session_revoked = true;
    }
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
