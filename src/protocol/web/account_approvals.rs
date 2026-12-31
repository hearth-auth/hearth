use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::identity::{ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, IdentityError};

use super::account_consents::CsrfOnlyForm;
use super::approval_view::{caller_name, detail, visible, ApprovalDetail};
use super::auth::{verify_csrf_form_field, UiSession};
use super::handlers_common;
use super::templates::{render, Flash};
use super::WebState;

const PAGE: usize = 25;

struct ApprovalRow {
    request_id: String,
    tool: String,
    expires_display: String,
    expires_iso: String,
}

#[derive(Template)]
#[template(path = "ui/account/approvals.html")]
struct ApprovalsTemplate {
    rows: Vec<ApprovalRow>,
    next_cursor: Option<String>,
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

#[derive(Template)]
#[template(path = "ui/account/approval.html")]
struct ApprovalTemplate {
    req: ApprovalDetail,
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

#[derive(Debug, Deserialize)]
pub struct ListParams {
    cursor: Option<String>,
    flash: Option<String>,
}

fn refusal(error: &IdentityError) -> Response {
    if matches!(error, IdentityError::ApprovalRequestNotFound) {
        return handlers_common::not_found("Approval request not found");
    }
    tracing::warn!(error = %error, "account approvals failed");
    handlers_common::server_error()
}

pub(super) async fn waiting(state: &WebState, session: &UiSession) -> Option<String> {
    let page = state
        .identity
        .list_approval_requests(
            &session.realm_id,
            Some(&session.user_id),
            Some(ApprovalRequestStatus::Pending),
            None,
            PAGE,
        )
        .await
        .inspect_err(|error| tracing::warn!(%error, "cannot count the waiting approvals"))
        .ok()?;
    match page.items.len() {
        0 => None,
        1 => Some("1 request is waiting for you.".into()),
        n if page.next_cursor.is_some() => {
            Some(format!("More than {n} requests are waiting for you."))
        }
        n => Some(format!("{n} requests are waiting for you.")),
    }
}

pub async fn approvals_index(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Query(params): Query<ListParams>,
) -> Response {
    let page = match state
        .identity
        .list_approval_requests(
            &session.realm_id,
            Some(&session.user_id),
            Some(ApprovalRequestStatus::Pending),
            params.cursor.as_deref(),
            PAGE,
        )
        .await
    {
        Ok(page) => page,
        Err(e) => return refusal(&e),
    };
    let flash = match params.flash.as_deref() {
        Some("approved") => Some(Flash::success(
            "Approved. The agent can make this call once.",
        )),
        Some("denied") => Some(Flash::success("Denied.")),
        Some("closed") => Some(Flash::error("This request can no longer be decided.")),
        _ => None,
    };
    render(&ApprovalsTemplate {
        rows: page
            .items
            .iter()
            .map(|r| ApprovalRow {
                request_id: r.request_id.clone(),
                tool: visible(&r.tool),
                expires_display: super::format_ts(r.expires_at),
                expires_iso: super::format_ts_iso(r.expires_at),
            })
            .collect(),
        next_cursor: page.next_cursor,
        chrome: true,
        active: "account",
        user_email: Some(session.user_email.clone()),
        is_admin: super::handlers::is_admin(state.as_ref(), &session),
        flash,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn approval_detail(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Path(request_id): Path<String>,
) -> Response {
    let request = match state
        .identity
        .get_approval_request(&session.realm_id, &request_id)
        .await
    {
        Ok(r) if r.user_id.as_ref() == Some(&session.user_id) => r,
        Ok(_) => return refusal(&IdentityError::ApprovalRequestNotFound),
        Err(e) => return refusal(&e),
    };
    let agent_name = match caller_name(&state.identity, &session.realm_id, &request).await {
        Ok(name) => name,
        Err(e) => return refusal(&e),
    };
    render(&ApprovalTemplate {
        req: detail(&request, agent_name, state.clock.now()),
        chrome: true,
        active: "account",
        user_email: Some(session.user_email.clone()),
        is_admin: super::handlers::is_admin(state.as_ref(), &session),
        flash: None,
        csrf: session.csrf.clone(),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn approve(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Path(request_id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let decider = ApprovalDecider::User(session.user_id.clone());
    let outcome = state
        .identity
        .approve_approval_request(&session.realm_id, &request_id, &decider, None)
        .await;
    after_decision(outcome, "approved")
}

pub async fn deny(
    State(state): State<Arc<WebState>>,
    session: UiSession,
    Path(request_id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let decider = ApprovalDecider::User(session.user_id.clone());
    let outcome = state
        .identity
        .deny_approval_request(&session.realm_id, &request_id, &decider, None)
        .await;
    after_decision(outcome, "denied")
}

fn after_decision(decided: Result<ApprovalRequest, IdentityError>, done: &str) -> Response {
    let flash = match decided {
        Ok(_) => done,
        Err(
            IdentityError::ApprovalRequestNotPending { .. }
            | IdentityError::ApprovalRequestExpired
            | IdentityError::AgentNotFound
            | IdentityError::AgentRevoked
            | IdentityError::InvalidInput { .. }
            | IdentityError::AgentOwnerInactive,
        ) => "closed",
        Err(e) => return refusal(&e),
    };
    Redirect::to(&format!("/ui/account/approvals?flash={flash}")).into_response()
}
