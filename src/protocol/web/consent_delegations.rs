use std::collections::BTreeSet;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;

use crate::core::{ClientId, Timestamp};
use crate::identity::tokens::parse_issued_client_id;
use crate::identity::IdentityError;

use super::approval_view::visible;
use super::auth::{verify_csrf_form_field, UiSession};
use super::templates::{drop_shown_flash, redirect_with_flash, render, take_flash_cookie, Flash};
use super::{handlers_common, WebState};

struct ActorRow {
    client_id: ClientId,
    name: Option<String>,
    is_agent: bool,
    scopes: BTreeSet<String>,
    first_granted: Shown,
    last_expiry: Shown,
}

struct Shown(Timestamp);

impl Shown {
    fn text(&self) -> String {
        super::format_ts(self.0)
    }

    fn iso(&self) -> String {
        super::format_ts_iso(self.0)
    }
}

impl ActorRow {
    fn id(&self) -> String {
        self.client_id.as_uuid().to_string()
    }

    fn shown_name(&self) -> &str {
        self.name.as_deref().unwrap_or("A deleted application")
    }
}

#[derive(Template)]
#[template(path = "ui/consent/delegations.html")]
struct ConsentDelegationsTemplate {
    actors: Vec<ActorRow>,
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

pub async fn delegations_index(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    headers: HeaderMap,
) -> Response {
    let rows = match load_actors(&state, &session).await {
        Ok(rows) => rows,
        Err(e) => return handlers_common::lookup_failed(&e),
    };
    let admin = super::handlers::is_admin(state.as_ref(), &session);
    let page = render(&ConsentDelegationsTemplate {
        actors: rows,
        chrome: true,
        active: "account",
        user_email: Some(session.user_email.clone()),
        is_admin: admin,
        flash: take_flash_cookie(&headers),
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

pub async fn revoke_actor(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<super::account_consents::CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let Ok(actor) = client_id.parse::<uuid::Uuid>().map(ClientId::new) else {
        return handlers_common::not_found("Delegation not found");
    };
    match state
        .identity
        .revoke_delegations_of_actor(&session.realm_id, &session.user_id, &actor)
        .await
    {
        Ok(()) => redirect_with_flash(
            "/ui/consent/delegations",
            "Access revoked.",
            "success",
            state.is_secure_request(&headers),
        ),
        Err(IdentityError::DelegationGrantNotFound) => {
            handlers_common::not_found("Delegation not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, actor = %client_id, "revoke_actor failed");
            handlers_common::server_error()
        }
    }
}

pub async fn revoke_delegation(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    axum::extract::Path(delegation_id): axum::extract::Path<String>,
    Form(form): Form<super::account_consents::CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let user_sub = session.user_id.to_string();
    match state
        .identity
        .revoke_delegation_grant(&session.realm_id, &delegation_id, &user_sub)
        .await
    {
        Ok(()) => Redirect::to("/ui/consent/delegations").into_response(),
        Err(IdentityError::DelegationGrantNotFound) => {
            handlers_common::not_found("Delegation not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, %delegation_id, "revoke_delegation failed");
            handlers_common::server_error()
        }
    }
}

async fn load_actors(
    state: &WebState,
    session: &UiSession,
) -> Result<Vec<ActorRow>, IdentityError> {
    let user_sub = session.user_id.to_string();
    let grants = state
        .identity
        .list_delegation_grants(&session.realm_id, &user_sub)
        .await?;
    let mut actors: Vec<ActorRow> = Vec::new();
    for grant in grants {
        let Some(client_id) = parse_issued_client_id(&grant.actor_sub) else {
            tracing::warn!(actor = %grant.actor_sub, "a delegation names no client");
            continue;
        };
        if let Some(row) = actors.iter_mut().find(|row| row.client_id == client_id) {
            row.scopes.extend(grant.granted_scopes);
            row.first_granted.0 = row.first_granted.0.min(grant.created_at);
            row.last_expiry.0 = row.last_expiry.0.max(grant.expires_at);
            continue;
        }
        let client = state
            .identity
            .get_client(&session.realm_id, &client_id)
            .await?;
        actors.push(ActorRow {
            name: client.as_ref().map(|c| visible(c.client_name())),
            is_agent: client.is_some_and(|c| c.is_agent()),
            client_id,
            scopes: grant.granted_scopes.into_iter().collect(),
            first_granted: Shown(grant.created_at),
            last_expiry: Shown(grant.expires_at),
        });
    }
    actors.sort_by_key(|row| std::cmp::Reverse(row.first_granted.0));
    Ok(actors)
}
