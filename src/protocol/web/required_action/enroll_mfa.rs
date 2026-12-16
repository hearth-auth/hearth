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
use crate::identity::RequiredAction;
use crate::identity::SessionContext;
use crate::protocol::client_info::PeerAddr;

use super::super::handlers_common;
use super::super::WebState;

use super::passkey::render_enroll_passkey_page;
use super::{
    advance_flow, clear_persisted_action, client_context, ra_form_ok, ra_form_refused,
    ra_form_token, read_ra_cookie, skip_satisfied_action,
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
}

pub(super) async fn enroll_mfa_status(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) -> Result<EnrollMfaStatus, ()> {
    let log = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, lookup = what, "enroll_mfa_status: lookup failed");
    };
    let has_totp = state
        .identity
        .mfa_enabled(realm, user_id)
        .await
        .map_err(|e| log("totp", &e))?;
    let has_passkeys = !state
        .identity
        .list_webauthn_credentials(realm, user_id)
        .await
        .map_err(|e| log("passkeys", &e))?
        .is_empty();
    let realm_requires_passkey = state
        .identity
        .get_realm(realm)
        .await
        .map_err(|e| log("realm", &e))?
        .and_then(|r| r.config().webauthn_required)
        .unwrap_or(false);
    Ok(if has_passkeys || (has_totp && !realm_requires_passkey) {
        EnrollMfaStatus::Satisfied
    } else if realm_requires_passkey {
        EnrollMfaStatus::NeedsPasskey
    } else {
        EnrollMfaStatus::NeedsTotp
    })
}

fn passkey_required_page(state: &Arc<WebState>, headers: &HeaderMap) -> Response {
    enroll_mfa_error_page(
        state,
        headers,
        "This sign-in requires a passkey, but this realm does not offer passkey \
         registration. Ask your administrator to enable passkeys for the realm.",
        StatusCode::CONFLICT,
    )
}

async fn realm_offers_passkeys(state: &Arc<WebState>, realm: &RealmId) -> bool {
    match state.identity.get_realm(realm).await {
        Ok(Some(r)) => r
            .config()
            .mfa_methods
            .as_ref()
            .is_none_or(|m| m.iter().any(|x| x == "webauthn")),
        _ => false,
    }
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
    match enroll_mfa_status(state, realm, user_id).await {
        Err(()) => Some(handlers_common::server_error()),
        Ok(EnrollMfaStatus::Satisfied) => Some(
            skip_satisfied_action(
                state,
                realm,
                user_id,
                claims,
                RequiredAction::EnrollMfa,
                "mfa_already_enrolled",
                client,
                state.is_secure_request(headers),
                now,
            )
            .await,
        ),
        Ok(EnrollMfaStatus::NeedsPasskey) => Some(if realm_offers_passkeys(state, realm).await {
            render_enroll_passkey_page(state, headers)
        } else {
            passkey_required_page(state, headers)
        }),
        Ok(EnrollMfaStatus::NeedsTotp) => None,
    }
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

pub async fn enroll_mfa_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<EnrollMfaForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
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

    clear_persisted_action(&state, &realm, &user_id, RequiredAction::EnrollMfa).await;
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
