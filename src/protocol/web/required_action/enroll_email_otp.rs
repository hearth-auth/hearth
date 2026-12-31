use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::core::{RealmId, UserId};
use crate::identity::ra_token;
use crate::identity::{MailedCodeUse, RequiredAction};
use crate::protocol::client_info::PeerAddr;

use super::super::handlers_common;
use super::super::mailed_code::{check, send, MailedCodeForm, MailedCodePage};
use super::super::WebState;

use super::email_otp;
use super::{
    advance_flow, client_context, no_open_sign_in, ra_claims_user_id, ra_form_ok, ra_form_refused,
    ra_form_token, read_ra_cookie, skip_satisfied_action, unless_pending, validated_ra_session_at,
    RaFormToken,
};

const PAGE: &str = "/required-action/ENROLL_EMAIL_OTP";

fn page(state: &WebState, headers: &HeaderMap, email: &str) -> MailedCodePage {
    let csrf = ra_form_token(state, headers);
    MailedCodePage {
        heading: "Set up email verification",
        purpose: "",
        ..MailedCodePage::before_first_factor(state, PAGE, "", email, csrf)
    }
}

pub async fn enroll_email_otp_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(token) = read_ra_cookie(&headers) else {
        return no_open_sign_in();
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    let Ok(claims) = state.identity.validate_ra_token(&realm, &token, now).await else {
        return Redirect::to("/").into_response();
    };
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }
    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };
    let offered = match state.identity.second_factors(&realm, &user_id).await {
        Ok(factors) => factors.email_otp_offered(),
        Err(e) => {
            tracing::warn!(error = %e, "enroll_email_otp_page: factor lookup failed");
            return handlers_common::server_error();
        }
    };
    if user.email_otp_enabled() || !offered {
        let secure = state.is_secure_request(&headers);
        return skip_satisfied_action(
            &state,
            &realm,
            &user_id,
            claims,
            RequiredAction::EnrollEmailOtp,
            if offered {
                "email_otp_already_enabled"
            } else {
                "method_not_offered"
            },
            &client_context(&state, &headers, peer_addr),
            secure,
            now,
        )
        .await;
    }
    page(&state, &headers, user.email()).show()
}

pub async fn enroll_email_otp_send(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RaFormToken>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let Some(token) = read_ra_cookie(&headers) else {
        return no_open_sign_in();
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    let Ok(claims) = state.identity.validate_ra_token(&realm, &token, now).await else {
        return Redirect::to("/").into_response();
    };
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }

    let email = match state.identity.get_user(&realm, &user_id) {
        Ok(Some(u)) => u.email().to_string(),
        _ => {
            return handlers_common::server_error();
        }
    };

    let page = page(&state, &headers, &email);
    match send(&state, &realm, &email, MailedCodeUse::SecondFactor).await {
        Ok(nonce) => page.enter(&nonce, None),
        Err(refusal) => page.refused(&refusal),
    }
}

pub async fn enroll_email_otp_verify_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MailedCodeForm>,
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
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }
    let secure = state.is_secure_request(&headers);

    let email = match state.identity.get_user(&realm, &user_id) {
        Ok(Some(u)) => u.email().to_string(),
        _ => return handlers_common::server_error(),
    };

    let client = client_context(&state, &headers, peer_addr);
    let ip = client.ip_address.as_deref();
    if let Err(refusal) = check(&state, &realm, &user_id, &email, &form, ip).await {
        return page(&state, &headers, &email).enter(&form.nonce, Some(refusal));
    }

    if let Err(response) = email_otp::record_email_otp_enrolled(&state, &realm, &user_id).await {
        return response;
    }

    let mut claims = claims;
    claims.record_enrolled_email_otp();
    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::EnrollEmailOtp,
        &client,
        secure,
        now,
    )
    .await
}
