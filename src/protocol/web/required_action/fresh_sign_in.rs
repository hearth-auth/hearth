use std::sync::Arc;

use axum::response::{IntoResponse, Redirect, Response};

use crate::core::{RealmId, SessionId, Timestamp, UserId};
use crate::identity::{set_up_needs_new_sign_in, MfaProof, RequiredAction, SignInMethod, SignedIn};

use super::super::authorize_gate::{send_app_back_to_sign_in, AuthorizeParams};
use super::super::{handlers_common, reauthentication, WebState};

fn needs_new_sign_in(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    actions: &[RequiredAction],
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<bool, Response> {
    if actions.iter().all(|a| *a == RequiredAction::VerifyEmail) {
        return Ok(false);
    }
    set_up_needs_new_sign_in(&state.identity, realm, user_id, signed_in, now).map_err(|e| {
        tracing::warn!(error = %e, "required actions: factor lookup failed; refusing");
        handlers_common::server_error()
    })
}

pub(super) async fn before_app(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    actions: &[RequiredAction],
    now: Timestamp,
) -> Option<Response> {
    let signed_in = match signed_in_at(state, realm, params.session_id.as_ref()) {
        Ok(signed_in) => signed_in,
        Err(response) => return Some(response),
    };
    match needs_new_sign_in(state, realm, user_id, actions, signed_in, now) {
        Ok(false) => None,
        Ok(true) => Some(match params.resume.as_deref() {
            Some(query) => {
                let query = reauthentication::for_set_up(query);
                reauthentication::sign_in_redirect(state, realm, &query, now).await
            }
            None => {
                send_app_back_to_sign_in(
                    state,
                    realm,
                    params,
                    "this change needs a new sign-in; start again",
                )
                .await
            }
        }),
        Err(response) => Some(response),
    }
}

pub(super) async fn before_page(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    actions: &[RequiredAction],
    (signed_in, page): (SignedIn, &str),
) -> Result<(), Response> {
    let now = state.clock.now();
    if needs_new_sign_in(state, realm, user_id, actions, signed_in, now)? {
        let url = super::super::account::sign_in_url(state, realm, page).await;
        return Err(Redirect::to(&url).into_response());
    }
    Ok(())
}

fn signed_in_at(
    state: &Arc<WebState>,
    realm: &RealmId,
    session_id: Option<&SessionId>,
) -> Result<SignedIn, Response> {
    let session = match session_id {
        Some(id) => state.identity.get_session(realm, id).map_err(|e| {
            tracing::warn!(error = %e, "required actions: session lookup failed; refusing");
            handlers_common::server_error()
        })?,
        None => None,
    };
    Ok(session.as_ref().map_or(
        SignedIn {
            at: Timestamp::from_micros(0),
            proof: MfaProof::None,
            sign_in: SignInMethod::Unknown,
        },
        SignedIn::from,
    ))
}
