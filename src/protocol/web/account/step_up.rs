use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use crate::core::{FormSecret, RealmId};
use crate::identity::{step_up_need, StepUpError, StepUpNeed, StepUpProof};
use crate::protocol::step_up::{set_retry_after, StepUpAssertionBody, StepUpProofBody};

use super::super::auth::{login_url_for_realm, UiSession};
use super::super::required_action::generation_of_open_session;
use super::super::WebState;

#[derive(Default)]
pub(in crate::protocol::web) struct StepUpView {
    pub password: bool,
    pub totp: bool,
    pub passkey: bool,
    pub sign_in_url: Option<String>,
}

impl StepUpView {
    pub(in crate::protocol::web) async fn load(
        state: &Arc<WebState>,
        session: &UiSession,
        page: &str,
    ) -> Self {
        Self::of(state, &session.realm_id, need(state, session), page).await
    }

    pub(in crate::protocol::web) async fn of(
        state: &Arc<WebState>,
        realm_id: &RealmId,
        need: StepUpNeed,
        page: &str,
    ) -> Self {
        match need {
            StepUpNeed::Nothing => Self::default(),
            StepUpNeed::Password => Self {
                password: true,
                ..Self::default()
            },
            StepUpNeed::SecondFactor { totp, passkey } => Self {
                totp,
                passkey,
                ..Self::default()
            },
            StepUpNeed::SignInAgain => Self {
                sign_in_url: Some(sign_in_url(state, realm_id, page).await),
                ..Self::default()
            },
        }
    }

    pub(super) fn asks_for_a_secret(&self) -> bool {
        self.password || self.totp
    }

    pub(super) fn needs_nothing(&self) -> bool {
        !self.asks_for_a_secret() && !self.passkey && self.sign_in_url.is_none()
    }
}

fn need(state: &Arc<WebState>, session: &UiSession) -> StepUpNeed {
    step_up_need(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        session.signed_in(),
        state.clock.now(),
    )
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "account: step-up lookup failed");
        StepUpNeed::SignInAgain
    })
}

pub(in crate::protocol::web) async fn sign_in_url(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    page: &str,
) -> String {
    let realm = state.identity.get_realm(realm_id).await;
    let name = realm.ok().flatten().map(|r| r.name().to_string());
    let return_to = form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", page)
        .finish();
    format!("{}?{return_to}", login_url_for_realm(name.as_deref()))
}

#[derive(Default, Deserialize)]
pub struct ProofFields {
    #[serde(default)]
    pub(in crate::protocol::web) password: Option<FormSecret>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    step_up_assertion: Option<String>,
}

impl ProofFields {
    pub(in crate::protocol::web) fn into_proof(self, origin: &str) -> StepUpProof {
        StepUpProofBody {
            password: self.password,
            totp_code: self.totp_code,
            assertion: parse_assertion(self.step_up_assertion.as_deref()),
        }
        .into_proof(origin)
    }
}

pub(super) fn parse_assertion(field: Option<&str>) -> Option<StepUpAssertionBody> {
    serde_json::from_str(field?).ok()
}

pub(super) async fn generation_before_the_proof(
    state: &WebState,
    session: &UiSession,
) -> Result<uuid::Uuid, Response> {
    generation_of_open_session(
        state,
        &session.realm_id,
        &session.user_id,
        Some(&session.session_id),
    )
    .await
}

pub(in crate::protocol::web) async fn verify(
    state: &Arc<WebState>,
    session: &UiSession,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    crate::identity::verify_step_up(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        session.signed_in(),
        state.clock.now(),
        proof,
    )
    .await
}

pub(in crate::protocol::web) fn refused(mut page: Response, refusal: &StepUpError) -> Response {
    *page.status_mut() = StatusCode::FORBIDDEN;
    if let StepUpError::Locked { retry_after } | StepUpError::Overloaded { retry_after } = refusal {
        *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        set_retry_after(&mut page, *retry_after);
    }
    page
}

pub(super) async fn verify_beside_password(
    state: &Arc<WebState>,
    session: &UiSession,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    match need(state, session) {
        StepUpNeed::Password => Ok(()),
        _ => verify(state, session, proof).await,
    }
}
