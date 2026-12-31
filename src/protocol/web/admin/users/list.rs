use super::*;

#[derive(Debug, Default, Deserialize)]
pub struct UserListParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub pos: Option<u64>,
}

impl UserListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn as_page_request(&self) -> crate::core::PageRequest {
        crate::core::PageRequest::from_page_number(
            self.page.unwrap_or(1),
            self.per_page_validated(),
        )
    }

    fn sort_field(&self) -> Option<crate::identity::search::UserSortField> {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::identity::search::UserSortField::from_param)
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or_default()
    }

    fn cursor(&self) -> crate::identity::search::UserPageCursor {
        use crate::identity::search::UserPageCursor;
        let parse = |raw: &Option<String>| {
            raw.as_deref()
                .and_then(|v| uuid::Uuid::parse_str(v).ok())
                .map(crate::core::UserId::new)
        };
        if let Some(id) = parse(&self.after) {
            UserPageCursor::After(id)
        } else if let Some(id) = parse(&self.before) {
            UserPageCursor::Before(id)
        } else {
            UserPageCursor::First
        }
    }
}

async fn user_list_page(
    state: &WebState,
    realm: &RealmId,
    params: &UserListParams,
    base_url: &str,
) -> Result<(Vec<User>, PrevNextPager, Option<Flash>), crate::identity::IdentityError> {
    let search_query = params.q.clone().unwrap_or_default();
    let preserved = super::pagination::join_params(&[
        super::pagination::encode_param("q", &search_query),
        super::pagination::encode_param("sort", params.sort.as_deref().unwrap_or("")),
        super::pagination::encode_param("dir", params.dir.as_deref().unwrap_or("")),
    ]);
    if !search_query.trim().is_empty() {
        let request = params.as_page_request();
        let page = match state
            .identity
            .search_users(
                realm,
                &search_query,
                &request,
                params.sort_field(),
                params.sort_dir(),
            )
            .await
        {
            Ok(page) => page,
            Err(crate::identity::IdentityError::InvalidInput { reason }) => {
                let empty: crate::core::PagedResult<User> =
                    crate::core::PagedResult::new(Vec::new(), 0, 0, request.limit);
                let pager = PrevNextPager::from_offsets(&empty, base_url, &preserved);
                let flash = Flash {
                    kind: "error",
                    message: format!("No search: {reason}."),
                };
                return Ok((Vec::new(), pager, Some(flash)));
            }
            Err(e) => return Err(e),
        };
        let pager = PrevNextPager::from_offsets(&page, base_url, &preserved);
        return Ok((page.items, pager, None));
    }
    let per_page = params.per_page_validated();
    let page = state
        .identity
        .user_page_by_cursor(
            realm,
            params
                .sort_field()
                .unwrap_or(crate::identity::search::UserSortField::Email),
            params.sort_dir(),
            &params.cursor(),
            per_page,
        )
        .await?;
    let pos = if page.has_prev {
        params.pos.unwrap_or(0)
    } else {
        0
    };
    let first = page.users.first().map(|u| u.id().as_uuid().to_string());
    let last = page.users.last().map(|u| u.id().as_uuid().to_string());
    let pager = PrevNextPager::from_cursors(
        page.total,
        per_page,
        pos,
        page.users.len(),
        first.as_deref().filter(|_| page.has_prev),
        last.as_deref().filter(|_| page.has_next),
        base_url,
        &preserved,
    );
    Ok((page.users, pager, None))
}

#[derive(Template)]
#[template(path = "ui/admin/users/list.html")]
struct UserListTemplate {
    users: Vec<User>,
    roles: Vec<AvailableRole>,
    pagination: PrevNextPager,
    search_query: String,
    realm_name: String,
    list_url: String,
    bulk_url: String,
    user_base_url: String,
    sort_field: String,
    sort_dir: String,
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

pub async fn admin_users_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    DedupQuery(params): DedupQuery<UserListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let realm_name = target.0.name().to_string();
    let user_base_url = format!("/ui/admin/realms/{realm_name}/users");
    match user_list_page(&state, target.id(), &params, &user_base_url).await {
        Ok((users, pagination, flash)) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let page = render(&UserListTemplate {
                users,
                roles: assignable_roles(&state, target.id(), &AssignableIn::Realm),
                pagination,
                search_query,
                bulk_url: format!("{user_base_url}/bulk-action"),
                list_url: user_base_url.clone(),
                user_base_url,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                realm_name,
                chrome: true,
                active: "users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: flash.or_else(|| super::templates::take_flash_cookie(&headers)),
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name_for(target.id()),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
            super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
        }
        Err(e) => {
            tracing::warn!(error = %e, "list_users failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_admin_user_create_alias() -> axum::response::Redirect {
    axum::response::Redirect::to("/ui/admin/realms/system/users/new")
}

pub async fn admin_admin_users_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
    DedupQuery(params): DedupQuery<UserListParams>,
) -> Response {
    let system_realm = crate::identity::keys::system_realm_id();
    let search_query = params.q.clone().unwrap_or_default();
    match user_list_page(&state, &system_realm, &params, "/ui/admin/admin-users").await {
        Ok((users, pagination, flash)) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let page = render(&UserListTemplate {
                users,
                roles: assignable_roles(
                    &state,
                    &RealmId::new(uuid::Uuid::nil()),
                    &AssignableIn::Realm,
                ),
                pagination,
                search_query,
                realm_name: String::new(),
                bulk_url: "/ui/admin/realms/system/users/bulk-action".to_string(),
                list_url: "/ui/admin/admin-users".to_string(),
                user_base_url: "/ui/admin/realms/system/users".to_string(),
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                chrome: true,
                active: "admin-users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: flash.or_else(|| super::templates::take_flash_cookie(&headers)),
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
            super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin_admin_users_list failed");
            super::handlers_common::server_error()
        }
    }
}
