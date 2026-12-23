use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;

use super::super::handlers::{
    challenge_error, old_code_page, verify_code, CodeCheck, OldCode, PasskeyLoginCompleteBody,
};
use super::super::handlers_common;
use super::super::second_factor::{
    old_passkey_page, passkey_request_options, redirect_as_json, verify_passkey_assertion,
};
use super::super::WebState;
use super::passkey::header_token_ok;
use super::{
    client_context, enroll_mfa_status, next_required_action, ra_claims_user_id, ra_form_ok,
    ra_form_refused, ra_form_token, validated_ra_session, EnrollMfaStatus,
};
use crate::core::{RealmId, UserId};
use crate::identity::ra_token::RaClaims;
use crate::identity::{is_totp_code, RequiredAction, SecondFactor};
use crate::protocol::client_info::PeerAddr;

pub(super) const CODE_PAGE: &str = "/required-action/enroll-mfa/old-code";
pub(super) const RECOVERY_PAGE: &str = "/required-action/enroll-mfa/old-recovery-code";
pub(super) const PASSKEY_PAGE: &str = "/required-action/enroll-mfa/old-passkey";
const PASSKEY_BEGIN: &str = "/required-action/enroll-mfa/old-passkey/begin";
const PASSKEY_COMPLETE: &str = "/required-action/enroll-mfa/old-passkey/complete";
const SET_UP_PAGE: &str = "/required-action/enroll-mfa";

#[derive(Debug, Deserialize)]
pub struct OldCodeForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub code: String,
}

struct Owed {
    realm: RealmId,
    user: UserId,
    claims: RaClaims,
}

async fn owed(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    factor: SecondFactor,
) -> Result<Owed, Response> {
    let (realm, claims) = validated_ra_session(state, headers).await?;
    let user = ra_claims_user_id(&claims)?;
    if claims.pending_actions.contains(&RequiredAction::EnrollMfa) {
        match enroll_mfa_status(state, &realm, &user, &claims).await {
            Ok(EnrollMfaStatus::ProveOld(owed)) if owed == factor => {
                return Ok(Owed {
                    realm,
                    user,
                    claims,
                })
            }
            Ok(_) => {}
            Err(()) => return Err(handlers_common::server_error()),
        }
    }
    Err(Redirect::to(SET_UP_PAGE).into_response())
}

async fn go_on(state: &Arc<WebState>, headers: &HeaderMap, owed: Owed) -> Response {
    let mut claims = owed.claims;
    claims.record_old_factor();
    next_required_action(
        state,
        &owed.realm,
        claims,
        state.is_secure_request(headers),
        state.clock.now(),
    )
    .await
}

fn code_page(
    state: &WebState,
    headers: &HeaderMap,
    recovery: bool,
    error: Option<(&str, StatusCode)>,
) -> Response {
    old_code_page(
        state,
        OldCode {
            form_action: CODE_PAGE,
            recovery_page: RECOVERY_PAGE,
            recovery,
            csrf: ra_form_token(state, headers),
            error,
        },
    )
}

pub async fn old_code_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    match owed(&state, &headers, SecondFactor::WithdrawnTotp).await {
        Ok(_) => code_page(&state, &headers, false, None),
        Err(response) => response,
    }
}

pub async fn old_recovery_code_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    match owed(&state, &headers, SecondFactor::WithdrawnTotp).await {
        Ok(_) => code_page(&state, &headers, true, None),
        Err(response) => response,
    }
}

pub async fn old_code_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<OldCodeForm>,
) -> Response {
    let owed = match owed(&state, &headers, SecondFactor::WithdrawnTotp).await {
        Ok(owed) => owed,
        Err(response) => return response,
    };
    if !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let code = form.code.trim();
    let check = CodeCheck {
        realm: &owed.realm,
        user: &owed.user,
        withdrawn: true,
        return_to: None,
        page: CODE_PAGE,
    };
    match verify_code(&state, &headers, &check, code).await {
        Ok(Ok(())) => go_on(&state, &headers, owed).await,
        Ok(Err(e)) => code_page(
            &state,
            &headers,
            !is_totp_code(code),
            Some(challenge_error(&e)),
        ),
        Err(response) => response,
    }
}

pub async fn old_passkey_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    match owed(&state, &headers, SecondFactor::WithdrawnPasskey).await {
        Ok(_) => old_passkey_page(
            &state,
            PASSKEY_BEGIN,
            PASSKEY_COMPLETE,
            ra_form_token(&state, &headers),
        ),
        Err(response) => response,
    }
}

async fn owed_passkey(state: &Arc<WebState>, headers: &HeaderMap) -> Result<Owed, Response> {
    if !header_token_ok(state, headers) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Reload the page and try again." })),
        )
            .into_response());
    }
    owed(state, headers, SecondFactor::WithdrawnPasskey)
        .await
        .map_err(|response| match response.status() {
            StatusCode::SEE_OTHER => redirect_as_json(&response),
            _ => response,
        })
}

pub async fn old_passkey_begin(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let owed = match owed_passkey(&state, &headers).await {
        Ok(owed) => owed,
        Err(response) => return response,
    };
    match state.identity.get_realm(&owed.realm).await {
        Ok(Some(realm)) => passkey_request_options(&state, &headers, &realm, &owed.user).await,
        _ => handlers_common::server_error(),
    }
}

pub async fn old_passkey_complete(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<PasskeyLoginCompleteBody>,
) -> Response {
    let owed = match owed_passkey(&state, &headers).await {
        Ok(owed) => owed,
        Err(response) => return response,
    };
    let client = client_context(&state, &headers, peer_addr);
    let ip = client.limit_address.as_deref();
    match verify_passkey_assertion(&state, &headers, ip, &owed.realm, &owed.user, &body).await {
        Ok(_) => redirect_as_json(&go_on(&state, &headers, owed).await),
        Err(response) => response,
    }
}
