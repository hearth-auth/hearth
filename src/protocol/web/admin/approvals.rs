use super::*;
use crate::identity::{
    ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, IdentityError, ToolCaller,
};
use crate::protocol::web::approval_view::{
    caller_id, caller_name, detail, status_badge_class, status_label, visible, ApprovalDetail,
};

pub struct ApprovalRow {
    pub request_id: String,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_href: Option<String>,
    pub tool: String,
    pub action: String,
    pub user_id: Option<String>,
    pub user_email: Option<String>,
    pub delegation_depth: usize,
    pub status: &'static str,
    pub status_badge_class: &'static str,
    pub requested_display: String,
    pub requested_iso: String,
    pub requested_ago: String,
    pub expires_display: String,
    pub expires_iso: String,
    pub is_pending: bool,
}

#[derive(Template)]
#[template(path = "ui/admin/approvals/queue.html")]
struct ApprovalsQueueTemplate {
    realm_name: String,
    rows: Vec<ApprovalRow>,
    status_filter: String,
    next_cursor: Option<String>,
    flash: Option<Flash>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/approvals/detail.html")]
struct ApprovalDetailTemplate {
    realm_name: String,
    req: ApprovalDetail,
    flash: Option<Flash>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct ApprovalQueueParams {
    pub status: Option<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct ApproveForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub capability_ttl_secs: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct DenyForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub reason: Option<String>,
}

struct Named {
    agent_name: Option<String>,
    agent_href: Option<String>,
    user_email: Option<String>,
}

async fn names_of(state: &WebState, target: &TargetRealm, req: &ApprovalRequest) -> Named {
    let (identity, realm_id) = (&state.identity, target.id());
    let agent_name = caller_name(identity, realm_id, req).await.ok().flatten();
    let agent_href = match req.asked_by() {
        ToolCaller::Agent(id) if state.agent_identity_enabled && agent_name.is_some() => {
            Some(super::agents::agent_url(target, &id))
        }
        _ => None,
    };
    let user = match &req.user_id {
        Some(id) => identity.get_user(realm_id, id).ok().flatten(),
        None => None,
    };
    Named {
        agent_name,
        agent_href,
        user_email: user.map(|user| user.email().to_string()),
    }
}

fn to_row(req: &ApprovalRequest, named: Named, now: crate::core::Timestamp) -> ApprovalRow {
    ApprovalRow {
        request_id: req.request_id.clone(),
        agent_id: caller_id(req),
        agent_name: named.agent_name,
        agent_href: named.agent_href,
        tool: visible(&req.tool),
        action: visible(&req.action),
        user_id: req.user_id.as_ref().map(ToString::to_string),
        user_email: named.user_email,
        delegation_depth: req.delegation_chain.len(),
        status: status_label(req.status),
        status_badge_class: status_badge_class(req.status),
        requested_display: format_ts(req.requested_at),
        requested_iso: super::super::format_ts_iso(req.requested_at),
        requested_ago: format_ts_relative(req.requested_at, now),
        expires_display: format_ts(req.expires_at),
        expires_iso: super::super::format_ts_iso(req.expires_at),
        is_pending: matches!(req.status, ApprovalRequestStatus::Pending),
    }
}

fn parse_status_filter(s: &str) -> Option<ApprovalRequestStatus> {
    match s {
        "pending" => Some(ApprovalRequestStatus::Pending),
        "approved" => Some(ApprovalRequestStatus::Approved),
        "denied" => Some(ApprovalRequestStatus::Denied),
        "expired" => Some(ApprovalRequestStatus::Expired),
        _ => None,
    }
}

pub async fn admin_approvals_queue(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    Query(params): Query<ApprovalQueueParams>,
) -> Response {
    let realm_name = target.0.name().to_string();
    let realm_id = target.id().clone();

    let status_filter_str = params
        .status
        .clone()
        .filter(|status| parse_status_filter(status).is_some())
        .unwrap_or_else(|| "pending".to_string());
    let status_filter = parse_status_filter(&status_filter_str);
    let cursor = params.cursor.clone();

    let now = state.clock.now();
    let (rows, next_cursor) = match state
        .identity
        .list_approval_requests(&realm_id, None, status_filter, cursor.as_deref(), 25)
        .await
    {
        Ok(page) => {
            let mut rows = Vec::with_capacity(page.items.len());
            for req in &page.items {
                rows.push(to_row(req, names_of(&state, &target, req).await, now));
            }
            (rows, page.next_cursor)
        }
        _ => (vec![], None),
    };

    let page = render(&ApprovalsQueueTemplate {
        realm_name,
        rows,
        status_filter: status_filter_str,
        next_cursor,
        flash: super::templates::take_flash_cookie(&headers),
        chrome: true,
        active: "approvals",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

pub async fn admin_approval_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, request_id)): AxumPath<(String, String)>,
) -> Response {
    let realm_name = target.0.name().to_string();
    let realm_id = target.id().clone();

    let identity = state.identity.clone();
    let now = state.clock.now();
    let result = identity.get_approval_request(&realm_id, &request_id).await;

    let req = match result {
        Ok(r) => r,
        Err(IdentityError::ApprovalRequestNotFound) => {
            return StatusCode::NOT_FOUND.into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin_approval_detail: engine error");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let named = names_of(&state, &target, &req).await;
    let mut req = detail(&req, named.agent_name, now);
    req.agent_href = named.agent_href;
    req.user_email = named.user_email;

    render(&ApprovalDetailTemplate {
        realm_name,
        req,
        flash: None,
        chrome: true,
        active: "approvals",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

fn back_to_queue(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    realm_name: &str,
    message: &str,
) -> Response {
    let url = format!("/ui/admin/realms/{realm_name}/approvals");
    let secure = state.is_secure_request(headers);
    super::templates::redirect_with_flash(&url, message, "success", secure)
}

pub async fn admin_approval_approve(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((realm_name, request_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<ApproveForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_id = target.id().clone();
    let decider = ApprovalDecider::AgentAdmin(session.user_id.clone());
    let ttl: Option<i64> = form
        .capability_ttl_secs
        .as_deref()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&n| n > 0);

    let identity = state.identity_as(&session);
    match identity
        .approve_approval_request(&realm_id, &request_id, &decider, ttl)
        .await
    {
        Ok(_) => back_to_queue(&state, &headers, &realm_name, "Request approved."),
        Err(IdentityError::ApprovalRequestNotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin_approval_approve: engine error");
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
}

pub async fn admin_approval_deny(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((realm_name, request_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DenyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_id = target.id().clone();
    let decider = ApprovalDecider::AgentAdmin(session.user_id.clone());
    let reason = form.reason.filter(|r| !r.trim().is_empty());

    let identity = state.identity_as(&session);
    match identity
        .deny_approval_request(&realm_id, &request_id, &decider, reason)
        .await
    {
        Ok(_) => back_to_queue(&state, &headers, &realm_name, "Request denied."),
        Err(IdentityError::ApprovalRequestNotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin_approval_deny: engine error");
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
}
