use std::sync::Arc;

use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::core::{RealmId, UserId};
use crate::identity::ra_token::RaClaims;
use crate::identity::{MailedCodeUse, RequiredAction};
use crate::protocol::client_info::PeerAddr;

use super::super::mailed_code::{check, send, MailedCodeForm, MailedCodePage};
use super::super::{handlers_common, WebState};
use super::{
    client_context, enroll_mfa_status, next_required_action, ra_claims_user_id, ra_form_ok,
    ra_form_refused, ra_form_token, validated_ra_session, EnrollMfaStatus, RaFormToken,
};

const PAGE: &str = "/required-action/enroll-mfa/mailed-code";
const EMAIL_FACTOR_PAGE: &str = "/required-action/ENROLL_EMAIL_OTP";
const SET_UP_PAGE: &str = "/required-action/enroll-mfa";

pub(super) fn page_for(claims: &RaClaims) -> &'static str {
    let sets_up_email_codes = claims
        .pending_actions
        .contains(&RequiredAction::EnrollEmailOtp);
    if sets_up_email_codes {
        EMAIL_FACTOR_PAGE
    } else {
        PAGE
    }
}

struct Owed {
    realm: RealmId,
    user: UserId,
    email: String,
    claims: RaClaims,
}

async fn owed(state: &Arc<WebState>, headers: &HeaderMap) -> Result<Owed, Response> {
    let (realm, claims) = validated_ra_session(state, headers).await?;
    let user = ra_claims_user_id(&claims)?;
    if claims.pending_actions.contains(&RequiredAction::EnrollMfa) {
        match enroll_mfa_status(state, &realm, &user, &claims).await {
            Ok(EnrollMfaStatus::MailedCode) => {
                let Ok(Some(account)) = state.identity.get_user(&realm, &user) else {
                    return Err(handlers_common::server_error());
                };
                let email = account.email().to_string();
                return Ok(Owed {
                    realm,
                    user,
                    email,
                    claims,
                });
            }
            Ok(_) => {}
            Err(()) => return Err(handlers_common::server_error()),
        }
    }
    Err(Redirect::to(SET_UP_PAGE).into_response())
}

fn page(state: &WebState, headers: &HeaderMap, owed: &Owed) -> MailedCodePage {
    let csrf = ra_form_token(state, headers);
    MailedCodePage::before_first_factor(state, PAGE, "", &owed.email, csrf)
}

pub async fn mailed_code_page(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    match owed(&state, &headers).await {
        Ok(owed) => page(&state, &headers, &owed).show(),
        Err(response) => response,
    }
}

pub async fn mailed_code_send(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RaFormToken>,
) -> Response {
    let owed = match owed(&state, &headers).await {
        Ok(owed) => owed,
        Err(response) => return response,
    };
    if !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let page = page(&state, &headers, &owed);
    match send(&state, &owed.realm, &owed.email, MailedCodeUse::Address).await {
        Ok(nonce) => page.enter(&nonce, None),
        Err(refusal) => page.refused(&refusal),
    }
}

pub async fn mailed_code_verify(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MailedCodeForm>,
) -> Response {
    let owed = match owed(&state, &headers).await {
        Ok(owed) => owed,
        Err(response) => return response,
    };
    if !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let client = client_context(&state, &headers, peer_addr);
    let ip = client.ip_address.as_deref();
    let checked = check(
        &state,
        &owed.realm,
        &owed.user,
        &owed.email,
        MailedCodeUse::Address,
        &form,
        ip,
    )
    .await;
    if let Err(refusal) = checked {
        return page(&state, &headers, &owed).enter(&form.nonce, Some(refusal));
    }
    let mut claims = owed.claims;
    claims.record_enrolled_email_otp();
    let secure = state.is_secure_request(&headers);
    next_required_action(&state, &owed.realm, claims, secure, state.clock.now()).await
}
