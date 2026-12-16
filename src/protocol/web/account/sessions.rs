use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::{SessionId, Timestamp};
use crate::identity::IdentityError;

use super::super::auth::{clearing_cookies, verify_csrf_form_field, UiSession};
use super::super::handlers::append_cookie;
use super::super::handlers_common;
use super::super::templates::{render, Flash};
use super::super::WebState;

struct AccountSessionRow {
    id: String,
    device_label: String,
    ip_address: String,
    created_at: String,
    created_at_iso: String,
    last_active: String,
    last_active_iso: String,
    expires_at: String,
    expires_at_iso: String,
    is_current: bool,
}

#[derive(Template)]
#[template(path = "ui/account/sessions.html")]
struct AccountSessionsTemplate {
    sessions: Vec<AccountSessionRow>,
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

impl AccountSessionsTemplate {
    fn new(
        session: &UiSession,
        sessions: Vec<AccountSessionRow>,
        is_admin: bool,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            sessions,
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

pub async fn sessions_index(State(state): State<Arc<WebState>>, session: UiSession) -> Response {
    let rows = load_session_rows(&state, &session).await;
    let admin = super::handlers::is_admin(&state, &session);
    let mut tmpl = AccountSessionsTemplate::new(
        &session,
        rows,
        admin,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url();
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct RevokeSessionForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn revoke_session(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    session: UiSession,
    axum::extract::Path(sid): axum::extract::Path<String>,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let Ok(uuid) = sid.parse::<uuid::Uuid>() else {
        return handlers_common::not_found("Session not found");
    };
    let target = SessionId::new(uuid);

    let target_session = match state.identity.get_session(&session.realm_id, &target) {
        Ok(Some(s)) if s.user_id() == &session.user_id => s,
        Ok(_) => return handlers_common::not_found("Session not found"),
        Err(e) => {
            tracing::warn!(error = %e, "sessions: get_session failed");
            return handlers_common::server_error();
        }
    };

    let is_current = target_session.id() == &session.session_id;

    match state
        .identity
        .revoke_session(&session.realm_id, &target)
        .await
    {
        Ok(()) | Err(IdentityError::SessionNotFound) => {
            audit_self_session_revoke(&state, &session, &target, false);
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_session failed");
            return handlers_common::server_error();
        }
    }

    if is_current {
        let secure = state.is_secure_request(&headers);
        let mut response = Redirect::to("/ui/login").into_response();
        for cookie in clearing_cookies(secure) {
            append_cookie(&mut response, &cookie);
        }
        response
    } else {
        Redirect::to("/ui/account/sessions").into_response()
    }
}

pub async fn revoke_other_sessions(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = match state
            .identity
            .list_sessions_by_user(
                &session.realm_id,
                &session.user_id,
                &crate::core::PageRequest::new(offset, batch),
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "revoke_other: list_sessions_by_user failed");
                return handlers_common::server_error();
            }
        };
        let n = page.items.len() as u64;
        for s in &page.items {
            if s.id() == &session.session_id || s.is_revoked() {
                continue;
            }
            let sid = s.id().clone();
            match state.identity.revoke_session(&session.realm_id, &sid).await {
                Ok(()) | Err(IdentityError::SessionNotFound) => {
                    audit_self_session_revoke(&state, &session, &sid, true);
                }
                Err(e) => {
                    tracing::warn!(error = %e, session_id = %sid.as_uuid(), "revoke_session failed in batch");
                }
            }
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }

    Redirect::to("/ui/account/sessions").into_response()
}

fn audit_self_session_revoke(
    state: &Arc<WebState>,
    session: &UiSession,
    target: &SessionId,
    batch: bool,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let metadata = if batch {
        serde_json::json!({ "via": "self", "batch": true })
    } else {
        serde_json::json!({ "via": "self" })
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: session.realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: AuditAction::SessionRevoked,
        resource_type: "session".to_string(),
        resource_id: target.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
    }) {
        tracing::warn!(error = %e, "self session revoke audit append failed");
    }
}

async fn load_session_rows(state: &Arc<WebState>, session: &UiSession) -> Vec<AccountSessionRow> {
    let mut out = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = match state
            .identity
            .list_sessions_by_user(
                &session.realm_id,
                &session.user_id,
                &crate::core::PageRequest::new(offset, batch),
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list_sessions_by_user failed");
                break;
            }
        };
        let n = page.items.len() as u64;
        for s in page.items {
            if s.is_revoked() {
                continue;
            }
            out.push(AccountSessionRow {
                id: s.id().as_uuid().to_string(),
                device_label: s
                    .device_label()
                    .map_or_else(|| "Unknown device".to_string(), str::to_string),
                ip_address: s
                    .ip_address()
                    .map_or_else(|| "—".to_string(), str::to_string),
                created_at: format_ts(s.created_at()),
                created_at_iso: super::format_ts_iso(s.created_at()),
                last_active: format_ts(s.last_refreshed_at()),
                last_active_iso: super::format_ts_iso(s.last_refreshed_at()),
                expires_at: format_ts(s.expires_at()),
                expires_at_iso: super::format_ts_iso(s.expires_at()),
                is_current: s.id() == &session.session_id,
            });
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    out
}

fn format_ts(ts: Timestamp) -> String {
    super::format_ts(ts)
}
