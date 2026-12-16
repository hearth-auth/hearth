use super::*;

pub struct SessionRow {
    pub session: Session,
    pub user_email: String,
    pub created_at_display: String,
    pub created_at_iso: String,
    pub expires_at_display: String,
    pub expires_at_iso: String,
    pub device_label: String,
    pub ip_address: String,
    pub realm_name: String,
    pub realm_target_query: String,
    pub is_active: bool,
}

#[derive(Template)]
#[template(path = "ui/admin/sessions/list.html")]
struct SessionListTemplate {
    sessions: Vec<SessionRow>,
    pagination: PrevNextPager,
    realm_name: String,
    sort_field: String,
    sort_dir: String,
    list_url: String,
    is_global: bool,
    status_filter: String,
    live_total: u64,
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

#[derive(Debug, Deserialize, Default)]
pub struct SessionsListParams {
    #[serde(default)]
    pub per_page: Option<u32>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub pos: Option<u64>,
}

impl SessionsListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or(crate::identity::search::SortDir::Desc)
    }

    fn status(&self) -> crate::identity::search::SessionStatusFilter {
        use crate::identity::search::SessionStatusFilter;
        match self.status.as_deref() {
            Some("expired") => SessionStatusFilter::Expired,
            Some("all") => SessionStatusFilter::All,
            _ => SessionStatusFilter::Active,
        }
    }

    fn cursor(&self) -> crate::identity::search::SessionPageCursor {
        use crate::identity::search::SessionPageCursor;
        let parse = |raw: &Option<String>| {
            raw.as_deref()
                .and_then(|v| uuid::Uuid::parse_str(v).ok())
                .map(SessionId::new)
        };
        if let Some(id) = parse(&self.after) {
            SessionPageCursor::After(id)
        } else if let Some(id) = parse(&self.before) {
            SessionPageCursor::Before(id)
        } else {
            SessionPageCursor::First
        }
    }
}

pub(super) async fn resolve_user_org_memberships(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> Vec<UserOrgView> {
    let memberships = state
        .identity
        .list_user_organizations(realm_id, user_id, None, 50)
        .await
        .map(|p| p.items)
        .unwrap_or_default();

    let mut views = Vec::with_capacity(memberships.len());
    for m in memberships {
        views.push({
            let org_name = state
                .identity
                .get_organization(realm_id, m.org_id())
                .await
                .ok()
                .flatten()
                .map_or_else(
                    || m.org_id().as_uuid().to_string(),
                    |o| o.name().to_string(),
                );
            UserOrgView {
                org_name,
                org_id: m.org_id().as_uuid().to_string(),
                role: m.role(),
            }
        });
    }
    views
}

pub(super) fn resolve_user_email(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
) -> String {
    state
        .identity
        .get_user(realm_id, user_id)
        .ok()
        .flatten()
        .map_or_else(|| "(unknown)".to_string(), |u| u.email().to_string())
}

fn session_list_paging(
    params: &SessionsListParams,
    page: &crate::identity::search::SessionCursorPage,
    per_page: u32,
    status: crate::identity::search::SessionStatusFilter,
    base_url: &str,
) -> (PrevNextPager, String, String) {
    let sort_field_str = match params.sort.as_deref() {
        Some("created") => "created".to_string(),
        _ => String::new(),
    };
    let sort_dir_str = params.dir.clone().unwrap_or_else(|| "desc".to_string());
    let dir_param = if sort_field_str.is_empty() {
        String::new()
    } else {
        sort_dir_str.clone()
    };
    let preserved = super::pagination::join_params(&[
        super::pagination::encode_param("status", params.status.as_deref().unwrap_or("")),
        super::pagination::encode_param("sort", &sort_field_str),
        super::pagination::encode_param("dir", &dir_param),
    ]);
    let pos = if page.prev.is_some() {
        params.pos.unwrap_or(0)
    } else {
        0
    };
    let prev = page.prev.as_ref().map(|id| id.as_uuid().to_string());
    let next = page.next.as_ref().map(|id| id.as_uuid().to_string());
    let mut pagination = PrevNextPager::from_cursors(
        page.total,
        per_page,
        pos,
        page.sessions.len(),
        prev.as_deref(),
        next.as_deref(),
        base_url.to_string(),
        &preserved,
    );
    if status != crate::identity::search::SessionStatusFilter::All {
        pagination = pagination.without_total();
    }
    (pagination, sort_field_str, sort_dir_str)
}

pub async fn admin_sessions_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    DedupQuery(params): DedupQuery<SessionsListParams>,
) -> Response {
    let now_micros = state.clock.now().as_micros();
    let status = params.status();
    let status_filter = match status {
        crate::identity::search::SessionStatusFilter::Expired => "expired",
        crate::identity::search::SessionStatusFilter::All => "all",
        crate::identity::search::SessionStatusFilter::Active => "active",
    }
    .to_string();

    let realm_name = target.0.name().to_string();
    let row_target_query = String::new();
    let per_page = params.per_page_validated();

    match state
        .identity
        .session_page_by_cursor(
            target.id(),
            params.sort_dir(),
            status,
            &params.cursor(),
            per_page,
        )
        .await
    {
        Ok(page) => {
            let base_url = format!("/ui/admin/realms/{realm_name}/sessions");
            let (pagination, sort_field_str, sort_dir_str) =
                session_list_paging(&params, &page, per_page, status, &base_url);
            let rows: Vec<SessionRow> = page
                .sessions
                .into_iter()
                .map(|s| {
                    build_session_row(
                        &state,
                        target.id(),
                        &realm_name,
                        &row_target_query,
                        s,
                        now_micros,
                    )
                })
                .collect();
            render(&SessionListTemplate {
                sessions: rows,
                pagination,
                realm_name: realm_name.clone(),
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                list_url: base_url.clone(),
                is_global: false,
                status_filter,
                live_total: page.total,
                chrome: true,
                active: "sessions",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "session_page_by_cursor failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_session_revoke(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    htmx: super::templates::IsHtmx,
    AxumPath((_realm_name, sid)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let session_id = match sid.parse::<uuid::Uuid>() {
        Ok(u) => SessionId::new(u),
        Err(_) => return super::handlers_common::not_found("Session not found"),
    };

    match state
        .identity
        .revoke_session(target.id(), &session_id)
        .await
    {
        Ok(()) => {
            audit_session_event(&state, &session, &target.0, &session_id, "revoke");
            if htmx.0 {
                super::templates::htmx_toast_response("Session revoked.", "success")
            } else {
                Redirect::to(&format!("/ui/admin/realms/{}/sessions", target.0.name()))
                    .into_response()
            }
        }
        Err(IdentityError::SessionNotFound) => {
            super::handlers_common::not_found("Session not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_session failed");
            super::handlers_common::server_error()
        }
    }
}

fn audit_session_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    target_session_id: &SessionId,
    op: &'static str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "revoke" => AuditAction::SessionRevoked,
        _ => return,
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: target_realm.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "session".to_string(),
        resource_id: target_session_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "via": "ui" }),
        )),
    }) {
        tracing::warn!(error = %e, "session admin audit append failed");
    }
}
