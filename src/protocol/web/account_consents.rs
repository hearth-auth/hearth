use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::ClientId;
use crate::identity::{ConsentListEntry, IdentityError};

use super::auth::{verify_csrf_form_field, UiSession};
use super::handlers_common;
use super::scope_rows::{ScopeRow, ScopeTexts};
use super::templates::{render, Flash};
use super::WebState;

struct ConsentRow {
    client_id: String,
    client_name: String,
    client_logo_url: Option<String>,
    scopes: Vec<ScopeRow>,
    granted_at: String,
    granted_at_iso: String,
    updated_at: String,
    updated_at_iso: String,
}

#[derive(Template)]
#[template(path = "ui/account/consents.html")]
struct ConsentsIndexTemplate {
    consents: Vec<ConsentRow>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl ConsentsIndexTemplate {
    fn new(
        session: &UiSession,
        consents: Vec<ConsentRow>,
        is_admin: bool,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            consents,
            chrome: true,
            active: "account",
            user_email: Some(session.user_email.clone()),
            is_admin,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/account/applications.html")]
struct AccountApplicationsTemplate {
    consents: Vec<ConsentRow>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn account_applications(
    State(state): State<Arc<WebState>>,
    session: UiSession,
) -> Response {
    let rows = match load_consents(&state, &session).await {
        Ok(rows) => rows,
        Err(e) => return handlers_common::lookup_failed(&e),
    };
    let admin = super::handlers::is_admin(state.as_ref(), &session);
    render(&AccountApplicationsTemplate {
        consents: rows,
        chrome: true,
        active: "account",
        user_email: Some(session.user_email.clone()),
        is_admin: admin,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn consents_index(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let rows = match load_consents(&state, &session).await {
        Ok(rows) => rows,
        Err(e) => return handlers_common::lookup_failed(&e),
    };
    let admin = super::handlers::is_admin(state.as_ref(), &session);
    let mut tmpl = ConsentsIndexTemplate::new(
        &session,
        rows,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnlyForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn revoke_consent(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    axum::extract::Path(client_id_str): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let Ok(uuid) = client_id_str.parse::<uuid::Uuid>() else {
        return handlers_common::not_found("Consent not found");
    };
    let client_id = ClientId::new(uuid);
    match state
        .identity
        .revoke_consent(
            &session.realm_id,
            &session.user_id,
            &client_id,
            &crate::audit::Actor::User(session.user_id.clone()),
        )
        .await
    {
        Ok(_) => Redirect::to("/ui/account/applications").into_response(),
        Err(IdentityError::ConsentNotFound) => handlers_common::not_found("Consent not found"),
        Err(e) => {
            tracing::warn!(error = %e, "revoke_consent failed");
            handlers_common::server_error()
        }
    }
}

pub async fn revoke_all_consents(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let entries = match state
        .identity
        .list_consents_by_user(&session.realm_id, &session.user_id)
        .await
    {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "list_consents_by_user failed");
            return handlers_common::server_error();
        }
    };
    let mut failed = false;
    for entry in &entries {
        let revoked = state
            .identity
            .revoke_consent(
                &session.realm_id,
                &session.user_id,
                &entry.record.client_id,
                &crate::audit::Actor::User(session.user_id.clone()),
            )
            .await;
        match revoked {
            Ok(_) | Err(IdentityError::ConsentNotFound) => {}
            Err(e) => {
                tracing::warn!(error = %e, "revoke_all_consents: one consent was not revoked");
                failed = true;
            }
        }
    }
    if failed {
        return handlers_common::server_error();
    }
    Redirect::to("/ui/account/applications").into_response()
}

async fn load_consents(
    state: &Arc<WebState>,
    session: &UiSession,
) -> Result<Vec<ConsentRow>, IdentityError> {
    let texts = ScopeTexts::read(state, &session.realm_id)
        .await
        .unwrap_or_default();
    let entries = state
        .identity
        .list_consents_by_user(&session.realm_id, &session.user_id)
        .await?;
    Ok(entries
        .into_iter()
        .map(|e: ConsentListEntry| ConsentRow {
            client_id: e.record.client_id.as_uuid().to_string(),
            client_name: e.client_name,
            client_logo_url: e.client_logo_url,
            scopes: texts.consented(&e.scopes_by_resource),
            granted_at: format_ts(e.record.granted_at),
            granted_at_iso: super::format_ts_iso(e.record.granted_at),
            updated_at: format_ts(e.record.updated_at),
            updated_at_iso: super::format_ts_iso(e.record.updated_at),
        })
        .collect())
}

fn format_ts(ts: crate::core::Timestamp) -> String {
    super::format_ts(ts)
}
