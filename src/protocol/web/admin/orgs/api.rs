use super::*;

#[derive(Debug, Deserialize)]
pub struct UserSearchParams {
    #[serde(default)]
    pub q: String,
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_user_search_results.html")]
struct UserSearchResultsTemplate {
    users: Vec<User>,
    query: String,
}

pub async fn admin_api_user_search(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<UserSearchParams>,
) -> Response {
    let query = params.q.trim().to_string();
    let users = if query.len() < 2 {
        Vec::new()
    } else {
        state
            .identity
            .search_users(
                target.id(),
                &query,
                &crate::core::PageRequest::new(0, 10),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .map(|r| r.items)
            .unwrap_or_default()
    };

    render(&UserSearchResultsTemplate { users, query })
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/_user_search_options.html")]
struct RbacUserSearchOptionsTemplate {
    users: Vec<User>,
    query: String,
}

pub async fn admin_api_rbac_user_search(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<UserSearchParams>,
) -> Response {
    let query = params.q.trim().to_string();
    let users = if query.len() < 2 {
        Vec::new()
    } else {
        state
            .identity
            .search_users(
                target.id(),
                &query,
                &crate::core::PageRequest::new(0, 10),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .map(|r| r.items)
            .unwrap_or_default()
    };
    render(&RbacUserSearchOptionsTemplate { users, query })
}

pub async fn admin_api_nav_realms(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let system_id = crate::identity::keys::system_realm_id();
    let mut offset = 0u64;
    let batch = crate::core::MAX_PAGE_LIMIT;
    loop {
        let page = match state
            .identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list_realms failed in nav endpoint");
                return super::handlers_common::server_error();
            }
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.id() == &system_id {
                continue;
            }
            if !seen_names.insert(realm.name().to_string()) {
                tracing::warn!(
                    name = realm.name(),
                    "duplicate realm name in nav listing — skipping extra entry"
                );
                continue;
            }
            items.push(serde_json::json!({
                "name": realm.name(),
                "archived": realm.status() == RealmStatus::Archived,
            }));
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    axum::response::Json(serde_json::json!({ "realms": items })).into_response()
}

pub async fn admin_api_config_reload(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
) -> Response {
    if let Some(notify) = &state.reload_notify {
        let system = crate::identity::keys::system_realm_id();
        super::super::record_change(
            &state,
            &session,
            &system,
            crate::audit::AuditAction::ConfigUpdated,
            ("config", system.as_uuid()),
            &serde_json::json!({ "outcome": "reload_requested" }),
        );
        notify.notify_one();
        axum::response::Json(serde_json::json!({
            "status": "ok",
            "message": "configuration reload triggered"
        }))
        .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::response::Json(serde_json::json!({
                "status": "error",
                "message": "reload not available (no config file loaded)"
            })),
        )
            .into_response()
    }
}
