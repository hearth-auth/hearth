use std::sync::Arc;

use crate::identity::{step_up_need, SignedIn, StepUpError, StepUpNeed, StepUpProof};

use super::super::auth::{login_url_for_realm, UiSession};
use super::super::WebState;

#[derive(Default)]
pub(super) struct StepUpView {
    pub password: bool,
    pub totp: bool,
    pub passkey: bool,
    pub sign_in_url: Option<String>,
}

impl StepUpView {
    pub(super) async fn load(state: &Arc<WebState>, session: &UiSession) -> Self {
        let need = step_up_need(
            &state.identity,
            &session.realm_id,
            &session.user_id,
            signed_in(session),
            state.clock.now(),
        )
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "account: step-up lookup failed");
            StepUpNeed::SignInAgain
        });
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
                sign_in_url: Some(sign_in_url(state, session).await),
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

async fn sign_in_url(state: &Arc<WebState>, session: &UiSession) -> String {
    let realm = state.identity.get_realm(&session.realm_id).await;
    let name = realm.ok().flatten().map(|r| r.name().to_string());
    format!(
        "{}?return_to=%2Fui%2Faccount",
        login_url_for_realm(name.as_deref())
    )
}

fn signed_in(session: &UiSession) -> SignedIn {
    SignedIn {
        at: session.authenticated_at,
        proof: session.mfa_proof,
    }
}

pub(super) async fn verify(
    state: &Arc<WebState>,
    session: &UiSession,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    crate::identity::verify_step_up(
        &state.identity,
        &session.realm_id,
        &session.user_id,
        signed_in(session),
        state.clock.now(),
        proof,
    )
    .await
}
