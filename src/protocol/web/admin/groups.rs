use super::*;

#[derive(Debug, Default, Deserialize)]
pub struct GroupListParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
}

impl GroupListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn as_page_request(&self) -> crate::core::PageRequest {
        crate::core::PageRequest::from_page_number(
            self.page.unwrap_or(1),
            self.per_page_validated(),
        )
    }

    fn sort_field(&self) -> Option<crate::identity::search::GroupSortField> {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::identity::search::GroupSortField::from_param)
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or_default()
    }
}

#[derive(Template)]
#[template(path = "ui/admin/groups/list.html")]
struct GroupListTemplate {
    groups: Vec<Group>,
    pagination: PaginationView,
    search_query: String,
    sort_field: String,
    sort_dir: String,
    list_url: String,
    realm_name: String,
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

pub async fn admin_groups_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    DedupQuery(params): DedupQuery<GroupListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let sort_field = params.sort_field();
    let sort_dir = params.sort_dir();
    let realm_name = target.0.name().to_string();
    let has_search = search_query.len() >= 2;
    let has_sort = sort_field.is_some();

    let result = if has_search || has_sort {
        use crate::identity::search::{GroupSortField, SearchQuery, SortDir};
        state
            .rbac
            .list_groups(
                target.id(),
                &crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT),
            )
            .map(|page| {
                let matcher = SearchQuery::compile(&search_query);
                let mut filtered: Vec<Group> = page
                    .items
                    .into_iter()
                    .filter(|g| matcher.matches_any(&[g.name.as_str(), g.slug.as_str()]))
                    .collect();
                if let Some(field) = sort_field {
                    filtered.sort_by(|a, b| {
                        let ord = match field {
                            GroupSortField::Name => a.name.cmp(&b.name),
                            GroupSortField::Slug => a.slug.cmp(&b.slug),
                        };
                        if sort_dir == SortDir::Desc {
                            ord.reverse()
                        } else {
                            ord
                        }
                    });
                }
                let total = filtered.len() as u64;
                let per_page = params.per_page_validated();
                let per = per_page as usize;
                let offset = ((params.page.unwrap_or(1).saturating_sub(1)) as usize) * per;
                let start = offset.min(filtered.len());
                let end = (start + per).min(filtered.len());
                crate::core::PagedResult::new(
                    filtered[start..end].to_vec(),
                    total,
                    offset as u64,
                    per_page,
                )
            })
    } else {
        state
            .rbac
            .list_groups(target.id(), &params.as_page_request())
    };

    match result {
        Ok(page) => {
            let base_url = format!("/ui/admin/realms/{realm_name}/groups");
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let preserved = super::pagination::join_params(&[
                super::pagination::encode_param("q", &search_query),
                super::pagination::encode_param("sort", &sort_field_str),
                super::pagination::encode_param("dir", &sort_dir_str),
            ]);
            let pagination = PaginationView::new(&page, base_url.clone(), preserved);
            render(&GroupListTemplate {
                groups: page.items,
                pagination,
                search_query,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                list_url: base_url,
                realm_name,
                chrome: true,
                active: "groups",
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
            tracing::warn!(error = %e, "list_groups failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/groups/new.html")]
struct GroupNewTemplate {
    error: Option<String>,
    realm_name: String,
    form_name: String,
    form_slug: String,
    form_description: String,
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

pub async fn admin_group_create_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    render(&GroupNewTemplate {
        error: None,
        realm_name: target.0.name().to_string(),
        form_name: String::new(),
        form_slug: String::new(),
        form_description: String::new(),
        chrome: true,
        active: "groups",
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

#[derive(Debug, Deserialize)]
pub struct CreateGroupForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_group_create_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<CreateGroupForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let description = if form.description.trim().is_empty() {
        None
    } else {
        Some(form.description.clone())
    };

    let realm_name = target.0.name().to_string();

    match state.rbac.create_group(
        target.id(),
        &CreateGroupRequest {
            name: form.name.clone(),
            slug: form.slug.clone(),
            description,
        },
    ) {
        Ok(group) => {
            audit_group_event(&state, &session, &target.0, &group.id, "create", None);
            Redirect::to(&format!(
                "/ui/admin/realms/{}/groups/{}",
                realm_name,
                group.id.as_uuid()
            ))
            .into_response()
        }
        Err(e) => {
            let msg = match &e {
                crate::rbac::RbacError::DuplicateGroupSlug => {
                    "A group with that slug already exists.".to_string()
                }
                _ => format!("Unable to create group: {e}"),
            };
            tracing::warn!(error = %e, "create_group failed");
            render(&GroupNewTemplate {
                error: Some(msg),
                realm_name: realm_name.clone(),
                form_name: form.name,
                form_slug: form.slug,
                form_description: form.description,
                chrome: true,
                active: "groups",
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
    }
}

pub struct GroupMemberView {
    pub member_kind: &'static str,
    pub member_id_uuid: String,
    pub display_name: String,
    pub subtitle: String,
}

#[derive(Template)]
#[template(path = "ui/admin/groups/_member_row.html")]
struct GroupMemberRowTemplate {
    realm_name: String,
    group_id: String,
    m: GroupMemberView,
    csrf: Option<String>,
}

fn render_group_member_row_with_toast(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm: &RealmId,
    realm_name: &str,
    group_id: &GroupId,
    member: &GroupMember,
    message: &str,
    kind: &str,
) -> Response {
    let view = match member {
        GroupMember::User(uid) => match state.identity.get_user(realm, uid) {
            Ok(Some(u)) => GroupMemberView {
                member_kind: "user",
                member_id_uuid: uid.as_uuid().to_string(),
                display_name: u.display_name().to_string(),
                subtitle: u.email().to_string(),
            },
            _ => GroupMemberView {
                member_kind: "user",
                member_id_uuid: uid.as_uuid().to_string(),
                display_name: format!("user_{}", uid.as_uuid()),
                subtitle: "unknown user".to_string(),
            },
        },
        GroupMember::Group(gid) => match state.rbac.get_group(realm, gid) {
            Ok(Some(g)) => GroupMemberView {
                member_kind: "group",
                member_id_uuid: gid.as_uuid().to_string(),
                display_name: g.name,
                subtitle: g.slug,
            },
            _ => GroupMemberView {
                member_kind: "group",
                member_id_uuid: gid.as_uuid().to_string(),
                display_name: format!("group_{}", gid.as_uuid()),
                subtitle: "unknown group".to_string(),
            },
        },
    };
    let tmpl = GroupMemberRowTemplate {
        realm_name: realm_name.to_string(),
        group_id: group_id.as_uuid().to_string(),
        m: view,
        csrf: session.csrf.clone(),
    };
    let mut response = render(&tmpl);
    let json = format!(
        r#"{{"showToast":{{"message":"{}","kind":"{}"}}}}"#,
        message.replace('"', r#"\""#),
        kind.replace('"', r#"\""#),
    );
    if let Ok(val) = axum::http::HeaderValue::from_str(&json) {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("hx-trigger"),
            val,
        );
    }
    response
}

pub struct GroupRoleAssignmentView {
    pub assignment_id: String,
    pub role_label: String,
    pub scope_label: String,
}

#[derive(Template)]
#[template(path = "ui/admin/groups/detail.html")]
struct GroupDetailTemplate {
    group: Group,
    realm_name: String,
    group_id: String,
    members: Vec<GroupMemberView>,
    member_count: usize,
    role_assignments: Vec<GroupRoleAssignmentView>,
    role_count: usize,
    available_roles: Vec<AvailableRole>,
    available_orgs: Vec<AvailableOrg>,
    active_subtab: &'static str,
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
pub struct GroupDetailParams {
    #[serde(default)]
    pub tab: Option<String>,
}

pub async fn admin_group_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    Query(params): Query<GroupDetailParams>,
) -> Response {
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };

    let group = match state.rbac.get_group(target.id(), &group_id) {
        Ok(Some(g)) => g,
        Ok(None) => return super::handlers_common::not_found("Group not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_group failed");
            return super::handlers_common::server_error();
        }
    };

    let (members, member_count) = build_group_member_views(&state, target.id(), &group_id);

    let role_assignments_raw = state
        .rbac
        .list_group_assignments(target.id(), &group_id)
        .unwrap_or_default();
    let mut role_assignments = Vec::with_capacity(role_assignments_raw.len());
    for ra in &role_assignments_raw {
        role_assignments.push({
            let role_label = state
                .rbac
                .get_role(target.id(), &ra.role_id)
                .ok()
                .flatten()
                .map_or_else(|| "<unknown role>".to_string(), |r| r.name);
            let scope_label = match &ra.scope {
                RbacScope::Realm => "Realm".to_string(),
                RbacScope::Org { org_id } => state
                    .identity
                    .get_organization(target.id(), org_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(
                        || format!("Org: {}", org_id.as_uuid()),
                        |o| format!("Org: {}", o.slug()),
                    ),
            };
            GroupRoleAssignmentView {
                assignment_id: ra.id.as_uuid().to_string(),
                role_label,
                scope_label,
            }
        });
    }
    let role_count = role_assignments.len();

    let available_roles = build_realm_available_roles(&state, target.id());
    let available_orgs: Vec<AvailableOrg> = state
        .identity
        .list_organizations(target.id(), &crate::core::PageRequest::new(0, 200))
        .await
        .map(|p| {
            p.items
                .into_iter()
                .map(|o| AvailableOrg {
                    id: o.id().as_uuid().to_string(),
                    name: o.name().to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    let active_subtab: &'static str = match params.tab.as_deref() {
        Some("members") => "members",
        Some("roles") => "roles",
        Some("danger") => "danger",
        _ => "overview",
    };

    let group_id_str = group.id.as_uuid().to_string();
    render(&GroupDetailTemplate {
        group,
        realm_name: target.0.name().to_string(),
        group_id: group_id_str,
        members,
        member_count,
        role_assignments,
        role_count,
        available_roles,
        available_orgs,
        active_subtab,
        chrome: true,
        active: "groups",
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

fn group_member_user_ids(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    group_id: &GroupId,
) -> std::collections::HashSet<uuid::Uuid> {
    state
        .rbac
        .list_group_members(realm_id, group_id, None, usize::MAX)
        .map(|p| {
            p.items
                .into_iter()
                .filter_map(|m| match m {
                    GroupMember::User(uid) => Some(*uid.as_uuid()),
                    GroupMember::Group(_) => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

const MEMBER_ROWS: usize = 500;

fn build_group_member_views(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    group_id: &GroupId,
) -> (Vec<GroupMemberView>, usize) {
    let page = match state
        .rbac
        .list_group_members(realm_id, group_id, None, usize::MAX)
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "list_group_members failed");
            return (Vec::new(), 0);
        }
    };
    let count = page.items.len();
    let views = page
        .items
        .into_iter()
        .take(MEMBER_ROWS)
        .map(|m| match m {
            GroupMember::User(uid) => match state.identity.get_user(realm_id, &uid) {
                Ok(Some(u)) => GroupMemberView {
                    member_kind: "user",
                    member_id_uuid: uid.as_uuid().to_string(),
                    display_name: u.display_name().to_string(),
                    subtitle: u.email().to_string(),
                },
                _ => GroupMemberView {
                    member_kind: "user",
                    member_id_uuid: uid.as_uuid().to_string(),
                    display_name: format!("user_{}", uid.as_uuid()),
                    subtitle: "unknown user".to_string(),
                },
            },
            GroupMember::Group(gid) => match state.rbac.get_group(realm_id, &gid) {
                Ok(Some(g)) => GroupMemberView {
                    member_kind: "group",
                    member_id_uuid: gid.as_uuid().to_string(),
                    display_name: g.name,
                    subtitle: g.slug,
                },
                _ => GroupMemberView {
                    member_kind: "group",
                    member_id_uuid: gid.as_uuid().to_string(),
                    display_name: format!("group_{}", gid.as_uuid()),
                    subtitle: "unknown group".to_string(),
                },
            },
        })
        .collect();
    (views, count)
}

#[derive(Template)]
#[template(path = "ui/admin/groups/edit.html")]
struct GroupEditTemplate {
    group: Group,
    realm_name: String,
    error: Option<String>,
    form_name: String,
    form_slug: String,
    form_description: String,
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

pub async fn admin_group_edit_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
) -> Response {
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    match state.rbac.get_group(target.id(), &group_id) {
        Ok(Some(group)) => {
            let form_name = group.name.clone();
            let form_slug = group.slug.clone();
            let form_description = group.description.clone().unwrap_or_default();
            render(&GroupEditTemplate {
                group,
                realm_name: target.0.name().to_string(),
                error: None,
                form_name,
                form_slug,
                form_description,
                chrome: true,
                active: "groups",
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
        Ok(None) => super::handlers_common::not_found("Group not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_group failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateGroupForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_group_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<UpdateGroupForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let realm_name = target.0.name().to_string();
    let req = UpdateGroupRequest {
        name: Some(form.name.clone()),
        slug: Some(form.slug.clone()),
        description: Some(if form.description.trim().is_empty() {
            None
        } else {
            Some(form.description.clone())
        }),
    };
    match state.rbac.update_group(target.id(), &group_id, &req) {
        Ok(_) => {
            audit_group_event(&state, &session, &target.0, &group_id, "update", None);
            Redirect::to(&format!(
                "/ui/admin/realms/{}/groups/{}",
                realm_name,
                group_id.as_uuid()
            ))
            .into_response()
        }
        Err(e) => {
            let msg = match &e {
                crate::rbac::RbacError::DuplicateGroupSlug => {
                    "A group with that slug already exists.".to_string()
                }
                _ => format!("Unable to update group: {e}"),
            };
            tracing::warn!(error = %e, "update_group failed");
            let Ok(Some(group)) = state.rbac.get_group(target.id(), &group_id) else {
                return super::handlers_common::not_found("Group not found");
            };
            render(&GroupEditTemplate {
                group,
                realm_name: realm_name.clone(),
                error: Some(msg),
                form_name: form.name,
                form_slug: form.slug,
                form_description: form.description,
                chrome: true,
                active: "groups",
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
    }
}

pub async fn admin_group_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let realm_name = target.0.name().to_string();
    let removal = crate::rbac::AccessRemoval::Group(group_id.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    match state.rbac.delete_group(target.id(), &group_id) {
        Ok(()) => {
            audit_group_event(&state, &session, &target.0, &group_id, "delete", None);
            Redirect::to(&format!("/ui/admin/realms/{realm_name}/groups")).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "delete_group failed");
            super::templates::redirect_with_flash(
                &format!(
                    "/ui/admin/realms/{realm_name}/groups/{}",
                    group_id.as_uuid()
                ),
                &format!("Unable to delete group: {e}"),
                "error",
                secure,
            )
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/groups/_member_picker_rows.html")]
struct GroupMemberPickerRowsTemplate {
    realm_name: String,
    group_id: String,
    users: Vec<User>,
    query: String,
    next_cursor: Option<String>,
    csrf: Option<String>,
}

pub async fn admin_group_member_picker(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    Query(params): Query<MemberPickerParams>,
) -> Response {
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let query = params.q.trim().to_string();
    let exclude = group_member_user_ids(&state, target.id(), &group_id);
    let (users, next_cursor) = if query.is_empty() {
        match state
            .identity
            .list_users(target.id(), &params.as_page_request(20))
            .await
        {
            Ok(p) => {
                let nc = PaginationParams::next_cursor_from(&p);
                let filtered: Vec<User> = p
                    .items
                    .into_iter()
                    .filter(|u| !exclude.contains(u.id().as_uuid()))
                    .collect();
                (filtered, nc)
            }
            Err(e) => {
                tracing::warn!(error = %e, "group member picker list_users failed");
                (Vec::new(), None)
            }
        }
    } else {
        match state
            .identity
            .list_users(target.id(), &crate::core::PageRequest::new(0, 200))
            .await
        {
            Ok(p) => {
                let needle = query.to_ascii_lowercase();
                let filtered: Vec<User> = p
                    .items
                    .into_iter()
                    .filter(|u| !exclude.contains(u.id().as_uuid()))
                    .filter(|u| {
                        u.display_name().to_ascii_lowercase().contains(&needle)
                            || u.email().to_ascii_lowercase().contains(&needle)
                    })
                    .collect();
                (filtered, None)
            }
            Err(e) => {
                tracing::warn!(error = %e, "group member picker list_users failed");
                (Vec::new(), None)
            }
        }
    };
    render(&GroupMemberPickerRowsTemplate {
        realm_name: target.0.name().to_string(),
        group_id: group_id.as_uuid().to_string(),
        users,
        query,
        next_cursor,
        csrf: session.csrf.clone(),
    })
}

#[derive(Debug, Deserialize)]
pub struct AddGroupMemberForm {
    #[serde(default)]
    pub member_kind: String,
    #[serde(default)]
    pub member_id: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_group_member_add(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AddGroupMemberForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let realm_name = target.0.name().to_string();
    let Ok(member_uuid) = form.member_id.parse::<uuid::Uuid>() else {
        return super::templates::redirect_with_flash(
            &format!(
                "/ui/admin/realms/{realm_name}/groups/{}?tab=members",
                group_id.as_uuid()
            ),
            "Invalid member ID.",
            "error",
            secure,
        );
    };
    let member = match form.member_kind.as_str() {
        "group" => GroupMember::Group(GroupId::new(member_uuid)),
        _ => GroupMember::User(crate::core::UserId::new(member_uuid)),
    };
    let metadata = serde_json::json!({
        "via": "ui",
        "member_type": form.member_kind,
        "member_id": form.member_id,
    });
    match state.rbac.add_group_member(target.id(), &group_id, &member) {
        Ok(_) => {
            audit_group_event(
                &state,
                &session,
                &target.0,
                &group_id,
                "member_add",
                Some(metadata),
            );
            super::templates::redirect_with_flash(
                &format!(
                    "/ui/admin/realms/{realm_name}/groups/{}?tab=members",
                    group_id.as_uuid()
                ),
                "Member added.",
                "success",
                secure,
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "add_group_member failed");
            super::templates::redirect_with_flash(
                &format!(
                    "/ui/admin/realms/{realm_name}/groups/{}?tab=members",
                    group_id.as_uuid()
                ),
                &format!("Unable to add member: {e}"),
                "error",
                secure,
            )
        }
    }
}

pub async fn admin_group_member_remove(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid, kind, mid)): AxumPath<(String, String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let Ok(member_uuid) = mid.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("Member not found");
    };
    let member = match kind.as_str() {
        "group" => GroupMember::Group(GroupId::new(member_uuid)),
        "user" => GroupMember::User(crate::core::UserId::new(member_uuid)),
        _ => return super::handlers_common::not_found("Unknown member kind"),
    };
    let is_htmx = is_htmx_request(&headers);
    let realm_name = target.0.name().to_string();
    let metadata = serde_json::json!({
        "via": "ui",
        "member_type": kind,
        "member_id": mid,
    });
    let removal = crate::rbac::AccessRemoval::Member(group_id.clone(), member.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    match state
        .rbac
        .remove_group_member(target.id(), &group_id, &member)
    {
        Ok(()) => {
            audit_group_event(
                &state,
                &session,
                &target.0,
                &group_id,
                "member_remove",
                Some(metadata),
            );
            if is_htmx {
                super::templates::htmx_toast_response("Member removed", "success")
            } else {
                super::templates::redirect_with_flash(
                    &format!(
                        "/ui/admin/realms/{realm_name}/groups/{}?tab=members",
                        group_id.as_uuid()
                    ),
                    "Member removed.",
                    "success",
                    secure,
                )
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "remove_group_member failed");
            if is_htmx {
                render_group_member_row_with_toast(
                    &state,
                    &session,
                    target.id(),
                    &realm_name,
                    &group_id,
                    &member,
                    &format!("Unable to remove member: {e}"),
                    "error",
                )
            } else {
                super::templates::redirect_with_flash(
                    &format!(
                        "/ui/admin/realms/{realm_name}/groups/{}?tab=members",
                        group_id.as_uuid()
                    ),
                    &format!("Unable to remove member: {e}"),
                    "error",
                    secure,
                )
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct GroupAssignRoleForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub role_id: String,
    #[serde(default)]
    pub scope: String,
}

pub async fn admin_group_role_assign(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<GroupAssignRoleForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let realm_name = target.0.name().to_string();
    let detail_url = format!(
        "/ui/admin/realms/{realm_name}/groups/{}?tab=roles",
        group_id.as_uuid()
    );
    let Ok(role_uuid) = form.role_id.parse::<uuid::Uuid>() else {
        return super::templates::redirect_with_flash(
            &detail_url,
            "Invalid role ID.",
            "error",
            secure,
        );
    };
    let role_id = crate::rbac::RoleId::new(role_uuid);
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "group role assign: bad scope string");
            return super::templates::redirect_with_flash(
                &detail_url,
                "Invalid assignment scope.",
                "error",
                secure,
            );
        }
    };
    let req = crate::rbac::AssignRoleRequest {
        subject: crate::rbac::Subject::Group(group_id.clone()),
        role_id,
        scope,
        assigned_by: Some(session.user_id.clone()),
    };
    match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), target.id(), &req) {
        Ok(_) => {
            audit_group_role_event(
                &state,
                &session,
                target.id(),
                &group_id,
                true,
                &form.role_id,
            );
            super::templates::redirect_with_flash(&detail_url, "Role assigned.", "success", secure)
        }
        Err(e) => {
            tracing::warn!(error = %e, "group assign_role failed");
            super::templates::redirect_with_flash(
                &detail_url,
                &format!("Unable to assign role: {e}"),
                "error",
                secure,
            )
        }
    }
}

pub async fn admin_group_role_unassign(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, gid, aid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let group_id = match gid.parse::<uuid::Uuid>() {
        Ok(u) => GroupId::new(u),
        Err(_) => return super::handlers_common::not_found("Group not found"),
    };
    let realm_name = target.0.name().to_string();
    let detail_url = format!(
        "/ui/admin/realms/{realm_name}/groups/{}?tab=roles",
        group_id.as_uuid()
    );
    let Ok(assign_uuid) = aid.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("Assignment not found");
    };
    let assignment_id = crate::rbac::AssignmentId::new(assign_uuid);
    let removal = crate::rbac::AccessRemoval::Assignment(assignment_id.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    match state.rbac.unassign_role(target.id(), &assignment_id) {
        Ok(()) => {
            audit_group_role_event(&state, &session, target.id(), &group_id, false, &aid);
            super::templates::redirect_with_flash(&detail_url, "Role removed.", "success", secure)
        }
        Err(e) => {
            tracing::warn!(error = %e, "group unassign_role failed");
            super::templates::redirect_with_flash(
                &detail_url,
                &format!("Unable to remove role: {e}"),
                "error",
                secure,
            )
        }
    }
}

fn audit_group_role_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    group_id: &GroupId,
    assigned: bool,
    role: &str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = if assigned {
        AuditAction::RoleAssigned
    } else {
        AuditAction::RoleRevoked
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "group".to_string(),
        resource_id: group_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "via": "ui",
            "subject_type": "group",
            "role": role,
        }))),
    }) {
        tracing::warn!(error = %e, "group role audit append failed");
    }
}

fn audit_group_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    group_id: &GroupId,
    op: &'static str,
    extra_metadata: Option<serde_json::Value>,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::GroupCreated,
        "update" => AuditAction::GroupUpdated,
        "delete" => AuditAction::GroupDeleted,
        "member_add" => AuditAction::GroupMemberAdded,
        "member_remove" => AuditAction::GroupMemberRemoved,
        _ => return,
    };
    let metadata = extra_metadata.unwrap_or_else(|| serde_json::json!({ "via": "ui" }));
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: target_realm.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "group".to_string(),
        resource_id: group_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
    }) {
        tracing::warn!(error = %e, "group admin audit append failed");
    }
}

fn build_realm_available_roles(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<AvailableRole> {
    state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map(|p| p.items)
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let mut perms: Vec<String> = r
                .permissions
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            perms.sort_unstable();
            AvailableRole {
                id: r.id.as_uuid().to_string(),
                name: r.name,
                description: r.description.unwrap_or_default(),
                scope_kind: format!("{:?}", r.scope_kind),
                permissions: perms,
            }
        })
        .collect()
}
