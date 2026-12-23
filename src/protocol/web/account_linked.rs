use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::IdpId;
use crate::identity::email::SignInChange;
use crate::identity::{IdentityError, StepUpError};

use super::account::step_up::{self, ProofFields, StepUpView};
use super::account::LAST_WAY_IN;
use super::auth::{last_realm_value, login_url_for_realm, verify_csrf_form_field, UiSession};
use super::federation::audit_federation_unlinked;
use super::handlers_common;
use super::templates::render;
use super::WebState;

const PAGE: &str = "/ui/account/linked-accounts";

struct LinkedRow {
    idp_id: String,
    display_name: String,
    external_sub: String,
}

#[derive(Template)]
#[template(path = "ui/account/linked_accounts.html")]
struct LinkedAccountsPage {
    linked: Vec<LinkedRow>,
    error: Option<String>,
    step_up: StepUpView,
    chrome: bool,
    active: &'static str,
    narrow: bool,
    is_admin: bool,
    user_email: Option<String>,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn linked_accounts_index(
    State(state): State<Arc<WebState>>,
    session: UiSession,
) -> Response {
    linked_accounts_page(&state, &session, None).await
}

async fn linked_accounts_page(
    state: &Arc<WebState>,
    session: &UiSession,
    error: Option<String>,
) -> Response {
    let pairs = state
        .identity
        .list_external_identities_for_user(&session.realm_id, &session.user_id)
        .await
        .unwrap_or_default();
    let mut rows = Vec::with_capacity(pairs.len());
    for (idp_id, external_sub) in pairs {
        let display = state
            .identity
            .get_idp(&session.realm_id, &idp_id)
            .await
            .ok()
            .flatten()
            .map_or_else(|| "external IdP".to_string(), |c| c.display_name);
        rows.push(LinkedRow {
            idp_id: idp_id.as_uuid().to_string(),
            display_name: display,
            external_sub,
        });
    }
    let tmpl = LinkedAccountsPage {
        linked: rows,
        error,
        step_up: StepUpView::load(state, session, PAGE).await,
        chrome: true,
        active: "account",
        narrow: true,
        is_admin: super::handlers::is_admin(state.as_ref(), session),
        user_email: Some(session.user_email.clone()),
        flash: None,
        csrf: session.csrf.clone(),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

#[derive(Deserialize)]
pub struct UnlinkForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(flatten)]
    pub proof: ProofFields,
}

pub async fn unlink(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Path(idp_id_str): Path<String>,
    headers: HeaderMap,
    Form(form): Form<UnlinkForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let Ok(uuid) = idp_id_str.parse::<uuid::Uuid>() else {
        return handlers_common::not_found("Linked account not found");
    };
    let idp_id = IdpId::new(uuid);
    let proof = form.proof.into_proof(&state.public_origin_str(&headers));
    if let Err(e) = step_up::verify(&state, &session, proof).await {
        let mut page = linked_accounts_page(&state, &session, Some(e.to_string())).await;
        *page.status_mut() = StatusCode::FORBIDDEN;
        if let StepUpError::Locked { retry_after } | StepUpError::Overloaded { retry_after } = e {
            *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            crate::protocol::step_up::set_retry_after(&mut page, retry_after);
        }
        return page;
    }
    match state
        .identity
        .unlink_external_identity(&session.realm_id, &session.user_id, &idp_id)
        .await
    {
        Ok(()) => {
            audit_federation_unlinked(&state, &session.realm_id, &idp_id, &session.user_id, "self");
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &session.realm_id,
                &session.user_id,
                SignInChange::Unlinked,
            )
            .await;
            let own_session = state
                .identity
                .get_session(&session.realm_id, &session.session_id);
            if let Ok(Some(_)) = own_session {
                return Redirect::to(PAGE).into_response();
            }
            let realm = last_realm_value(&state.identity, &session.realm_id).await;
            Redirect::to(&login_url_for_realm(Some(&realm))).into_response()
        }
        Err(IdentityError::LastSignInMethod) => {
            let why = Some(LAST_WAY_IN.to_string());
            let mut page = linked_accounts_page(&state, &session, why).await;
            *page.status_mut() = StatusCode::CONFLICT;
            page
        }
        Err(IdentityError::FederationNotLinked) => {
            handlers_common::not_found("Linked account not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "unlink failed");
            handlers_common::server_error()
        }
    }
}
