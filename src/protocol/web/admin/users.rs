use super::*;
use crate::core::FormSecret;

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

async fn deliver_password_email(
    state: &WebState,
    realm_id: &crate::core::RealmId,
    user_id: &crate::core::UserId,
) -> Result<crate::identity::PasswordEmailKind, String> {
    use crate::protocol::password_email::{send_password_email, PasswordEmailError};

    let base = state
        .config
        .as_ref()
        .and_then(|c| c.onboarding.base_url.as_deref())
        .map_or_else(
            || state.fallback_base_url(),
            |b| b.trim_end_matches('/').to_string(),
        );
    send_password_email(
        &state.identity,
        state.email.as_deref(),
        &state.abuse_guards,
        state.audit.as_ref(),
        &base,
        realm_id,
        user_id,
    )
    .await
    .map_err(|e| {
        tracing::warn!(
            error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
            "deliver_password_email: no email sent"
        );
        match e {
            PasswordEmailError::NoTransport => {
                "No email transport is configured, so no email could be sent.".to_string()
            }
            PasswordEmailError::OutboundCap => {
                "The outbound email limit is reached. Try again later.".to_string()
            }
            PasswordEmailError::Identity(crate::identity::IdentityError::RateLimited) => {
                "Too many password emails for this address. Try again later.".to_string()
            }
            PasswordEmailError::Identity(
                crate::identity::IdentityError::AuthMethodNotAllowed { .. },
            ) => "This realm does not allow password sign-in.".to_string(),
            other => format!("The email could not be sent: {other}"),
        }
    })
}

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
#[allow(clippy::struct_excessive_bools)]
struct UserListTemplate {
    users: Vec<User>,
    pagination: PrevNextPager,
    search_query: String,
    realm_name: String,
    list_url: String,
    user_base_url: String,
    user_detail_qs: String,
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
    DedupQuery(params): DedupQuery<UserListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let realm_name = target.0.name().to_string();
    let user_base_url = format!("/ui/admin/realms/{realm_name}/users");
    match user_list_page(&state, target.id(), &params, &user_base_url).await {
        Ok((users, pagination, flash)) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            render(&UserListTemplate {
                users,
                pagination,
                search_query,
                list_url: user_base_url.clone(),
                user_base_url,
                user_detail_qs: String::new(),
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                realm_name,
                chrome: true,
                active: "users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name_for(target.id()),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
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
    DedupQuery(params): DedupQuery<UserListParams>,
) -> Response {
    let system_realm = crate::identity::keys::system_realm_id();
    let search_query = params.q.clone().unwrap_or_default();
    match user_list_page(&state, &system_realm, &params, "/ui/admin/admin-users").await {
        Ok((users, pagination, flash)) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            render(&UserListTemplate {
                users,
                pagination,
                search_query,
                realm_name: String::new(),
                list_url: "/ui/admin/admin-users".to_string(),
                user_base_url: "/ui/admin/realms/system/users".to_string(),
                user_detail_qs: "?admin_target=system".to_string(),
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                chrome: true,
                active: "admin-users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin_admin_users_list failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/users/new.html")]
struct UserNewTemplate {
    error: Option<String>,
    realm_name: String,
    form_email: String,
    form_display_name: String,
    form_first_name: String,
    form_last_name: String,
    password_policy_hint: String,
    attr_fields: Vec<(crate::identity::AttributeDefinition, String)>,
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

pub async fn admin_user_create_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    AxumPath(realm_name): AxumPath<String>,
) -> Response {
    let realm = state
        .identity
        .get_realm_by_name(&realm_name)
        .await
        .ok()
        .flatten();
    let password_policy_hint = realm
        .as_ref()
        .and_then(|r| r.config().password_policy.clone())
        .map(build_password_policy_hint)
        .unwrap_or_default();
    let attr_fields: Vec<(crate::identity::AttributeDefinition, String)> = realm
        .as_ref()
        .and_then(|r| r.config().attribute_definitions.as_ref())
        .map(|d| {
            d.users
                .iter()
                .map(|def| (def.clone(), String::new()))
                .collect()
        })
        .unwrap_or_default();

    render(&UserNewTemplate {
        error: None,
        realm_name,
        form_email: String::new(),
        form_display_name: String::new(),
        form_first_name: String::new(),
        form_last_name: String::new(),
        password_policy_hint,
        attr_fields,
        chrome: true,
        active: "users",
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

fn build_password_policy_hint(p: crate::identity::PasswordPolicy) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(len) = p.min_length {
        parts.push(format!("at least {len} characters"));
    } else {
        parts.push("at least 12 characters".to_string());
    }
    if p.require_uppercase == Some(true) {
        parts.push("one uppercase letter".to_string());
    }
    if p.require_number == Some(true) {
        parts.push("one number".to_string());
    }
    if p.require_special == Some(true) {
        parts.push("one special character".to_string());
    }
    if parts.is_empty() {
        return String::new();
    }
    format!("Requires {}", parts.join(", "))
}

#[derive(Debug, Deserialize)]
pub struct CreateUserForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub password: FormSecret,
    #[serde(
        default,
        rename = "attr_key",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_keys: Vec<String>,
    #[serde(
        default,
        rename = "attr_val",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_vals: Vec<String>,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for CreateUserForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(|e| e.into_response())?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        Ok(Self {
            email: super::handlers_common::form_scalar(&p, "email"),
            display_name: super::handlers_common::form_scalar(&p, "display_name"),
            first_name: super::handlers_common::form_scalar(&p, "first_name"),
            last_name: super::handlers_common::form_scalar(&p, "last_name"),
            password: FormSecret::new(super::handlers_common::form_scalar(&p, "password")),
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
            csrf: super::handlers_common::form_scalar(&p, "_csrf"),
        })
    }
}

#[allow(clippy::too_many_lines)]
pub async fn admin_user_create_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    form: CreateUserForm,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let password_policy_hint = target
        .0
        .config()
        .password_policy
        .clone()
        .map(build_password_policy_hint)
        .unwrap_or_default();

    let form_attributes: Vec<(String, String)> = form
        .attr_keys
        .iter()
        .zip(form.attr_vals.iter())
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let attr_defs = target
        .0
        .config()
        .attribute_definitions
        .as_ref()
        .map(|d| d.users.clone())
        .unwrap_or_default();

    let attributes: std::collections::BTreeMap<String, String> =
        form_attributes.iter().cloned().collect();

    let req = CreateUserRequest {
        email: form.email.clone(),
        display_name: form.display_name.clone(),
        first_name: form.first_name.clone(),
        last_name: form.last_name.clone(),
        attributes,
    };

    let admission = crate::identity::user_create_gate().admit().await;

    let attr_fields: Vec<(crate::identity::AttributeDefinition, String)> = attr_defs
        .into_iter()
        .map(|def| {
            let val = form_attributes
                .iter()
                .find(|(k, _)| k == &def.key)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            (def, val)
        })
        .collect();

    let render_error = |error: String| {
        render(&UserNewTemplate {
            error: Some(error),
            realm_name: target.0.name().to_string(),
            form_email: form.email.clone(),
            form_display_name: form.display_name.clone(),
            form_first_name: form.first_name.clone(),
            form_last_name: form.last_name.clone(),
            password_policy_hint: password_policy_hint.clone(),
            attr_fields: attr_fields.clone(),
            chrome: true,
            active: "users",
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
    };

    let _create_permit = match admission {
        Ok(permit) => permit,
        Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
            let secs = retry_after.as_secs().max(1);
            let mut page = render_error(format!(
                "The server is busy creating other users. Try again in {secs} s."
            ));
            *page.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            page.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(secs),
            );
            return page;
        }
        Err(e) => {
            tracing::warn!(error = %e, "user-create admission failed");
            return render_error("Unable to create user. Try again.".to_string());
        }
    };

    let is_system = crate::identity::keys::is_system_realm(target.id());
    let create_result = if is_system {
        state.identity.create_admin_user(&req).await
    } else {
        state.identity.create_user(target.id(), &req).await
    };

    match create_result {
        Ok(user) => {
            let pw = CleartextPassword::new(form.password.as_bytes().to_vec());
            if let Err(e) = state
                .identity
                .set_password(target.id(), user.id(), pw)
                .await
            {
                tracing::warn!(error = %e, "set initial password after create_user failed");
                let _ = state.identity.delete_user(target.id(), user.id()).await;
                return render_error(format!("Password error: {e}"));
            }

            let _ = state
                .identity
                .update_user(
                    target.id(),
                    user.id(),
                    &UpdateUserRequest {
                        email: None,
                        display_name: None,
                        status: Some(UserStatus::Active),
                        ..Default::default()
                    },
                )
                .await;

            if is_system {
                if let Err(e) = set_user_admin(&state, target.id(), user.id(), true) {
                    tracing::warn!(error = %e, "failed to assign realm.admin to new admin user");
                }
            }

            audit_user_event(&state, &session, &target.0, user.id(), "create");
            Redirect::to(&format!(
                "/ui/admin/realms/{}/users/{}",
                target.0.name(),
                user.id().as_uuid()
            ))
            .into_response()
        }
        Err(IdentityError::DuplicateEmail | IdentityError::EmailReserved) => {
            render_error("A user with that email already exists.".to_string())
        }
        Err(IdentityError::InvalidInput { reason }) => render_error(reason),
        Err(IdentityError::InvalidAttribute { reason }) => render_error(reason),
        Err(e) => {
            tracing::warn!(error = %e, "create_user failed");
            render_error(format!("Unable to create user: {e}"))
        }
    }
}

pub struct UserSessionRow {
    pub id: String,
    pub created_at: String,
    pub created_at_iso: String,
    pub expires_at: String,
    pub expires_at_iso: String,
    pub revoked: bool,
    pub expired: bool,
    pub device_label: String,
    pub ip_address: String,
}

pub struct WebAuthnCredRow {
    pub id_b64url: String,
    pub id_short: String,
    pub algorithm: i64,
    pub discoverable: bool,
}

pub struct OrgMembershipRow {
    pub org_id: String,
    pub org_name: String,
    pub org_slug: String,
    pub role: String,
}

#[derive(Template)]
#[template(path = "ui/admin/users/detail.html")]
#[allow(clippy::struct_excessive_bools)]
struct UserDetailTemplate {
    user: User,
    realm_name: String,
    user_id: String,
    sessions: Vec<UserSessionRow>,
    mfa_enabled: bool,
    webauthn_credentials: Vec<WebAuthnCredRow>,
    org_memberships: Vec<OrgMembershipRow>,
    flash_message: Option<String>,
    is_user_admin: bool,
    role_assignments: Vec<UserRoleAssignmentRow>,
    available_roles: Vec<AvailableRole>,
    available_orgs: Vec<AvailableOrg>,
    created_at_display: String,
    created_at_iso: String,
    updated_at_display: String,
    updated_at_iso: String,
    extra_permissions: Vec<UserPermissionGrantRow>,
    role_inherited_groups: Vec<RoleInheritedGroup>,
    available_permissions: Vec<String>,
    effective_permissions: Vec<String>,
    role_perms_json: String,
    attributes: Vec<(String, String)>,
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
#[template(path = "ui/admin/users/_roles_tab.html")]
struct UserRolesTabTemplate {
    realm_name: String,
    user_id: String,
    role_assignments: Vec<UserRoleAssignmentRow>,
    available_roles: Vec<AvailableRole>,
    available_orgs: Vec<AvailableOrg>,
    role_perms_json: String,
    csrf: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/users/_permissions_tab.html")]
struct UserPermissionsTabTemplate {
    realm_name: String,
    user_id: String,
    extra_permissions: Vec<UserPermissionGrantRow>,
    role_inherited_groups: Vec<RoleInheritedGroup>,
    available_permissions: Vec<String>,
    available_orgs: Vec<AvailableOrg>,
    csrf: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct UserDetailParams {
    pub flash: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn admin_user_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    Query(params): Query<UserDetailParams>,
) -> Response {
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return super::handlers_common::not_found_authed(&state, &session, "User not found");
        }
    };

    let user = match state.identity.get_user(target.id(), &uid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return super::handlers_common::not_found_authed(&state, &session, "User not found");
        }
        Err(e) => {
            tracing::warn!(error = %e, "get_user failed");
            return super::handlers_common::server_error();
        }
    };

    let raw_sessions = state
        .identity
        .list_sessions_by_user(target.id(), &uid, &crate::core::PageRequest::new(0, 10))
        .await
        .unwrap_or_default();
    let now_micros = state.clock.now().as_micros();
    let sessions: Vec<UserSessionRow> = raw_sessions
        .items
        .iter()
        .map(|s| UserSessionRow {
            id: s.id().as_uuid().to_string(),
            created_at: format_ts(s.created_at()),
            created_at_iso: super::super::format_ts_iso(s.created_at()),
            expires_at: format_ts(s.expires_at()),
            expires_at_iso: super::super::format_ts_iso(s.expires_at()),
            revoked: s.is_revoked(),
            expired: s.expires_at().as_micros() <= now_micros,
            device_label: s.device_label().unwrap_or("Unknown device").to_string(),
            ip_address: s.ip_address().unwrap_or("\u{2014}").to_string(),
        })
        .collect();

    let mfa_enabled = state
        .identity
        .mfa_enabled(target.id(), &uid)
        .await
        .unwrap_or(false);

    let raw_creds = state
        .identity
        .list_webauthn_credentials(target.id(), &uid)
        .await
        .unwrap_or_default();
    let webauthn_credentials: Vec<WebAuthnCredRow> = raw_creds
        .iter()
        .map(|c| {
            let id_b64url = c.credential_id_b64url();
            let id_short = if id_b64url.len() > 16 {
                format!("{}...", &id_b64url[..16])
            } else {
                id_b64url.clone()
            };
            WebAuthnCredRow {
                id_b64url,
                id_short,
                algorithm: c.algorithm(),
                discoverable: c.discoverable(),
            }
        })
        .collect();

    let memberships = state
        .identity
        .list_user_organizations(target.id(), &uid, None, 50)
        .await
        .unwrap_or_default();
    let mut org_memberships = Vec::with_capacity(memberships.items.len());
    for m in &memberships.items {
        let (org_name, org_slug) = match state
            .identity
            .get_organization(target.id(), m.org_id())
            .await
        {
            Ok(Some(o)) => (o.name().to_string(), o.slug().to_string()),
            _ => ("(unknown)".to_string(), String::new()),
        };
        org_memberships.push(OrgMembershipRow {
            org_id: m.org_id().as_uuid().to_string(),
            org_name,
            org_slug,
            role: format!("{:?}", m.role()),
        });
    }

    let flash_message = params.flash.as_deref().map(|f| match f {
        "reset_sent" => "Password email sent.".to_string(),
        "reset_send_failed" => {
            "Password email could NOT be sent — check the email transport configuration \
             and the server log."
                .to_string()
        }
        "mfa_disabled" => "MFA has been disabled for this user.".to_string(),
        "session_revoked" => "Session revoked.".to_string(),
        "webauthn_revoked" => "WebAuthn credential revoked.".to_string(),
        "role_assigned" => "Role assigned.".to_string(),
        "role_unassigned" => "Role removed.".to_string(),
        "permission_granted" => "Permission granted.".to_string(),
        "permission_revoked" => "Permission revoked.".to_string(),
        other => other.to_string(),
    });

    let is_user_admin = check_user_admin(&state, target.id(), &uid);
    let created_at_display = format_ts(user.created_at());
    let created_at_iso = super::super::format_ts_iso(user.created_at());
    let updated_at_display = format_ts(user.updated_at());
    let updated_at_iso = super::super::format_ts_iso(user.updated_at());

    let role_assignments = build_role_assignment_rows(&state, target.id(), &uid).await;
    let role_inherited_groups = build_role_inherited_groups(&role_assignments);

    let available_roles: Vec<AvailableRole> = state
        .rbac
        .list_roles(target.id(), None, 200)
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
                description: r.description.unwrap_or_default(),
                scope_kind: format!("{:?}", r.scope_kind),
                name: r.name,
                permissions: perms,
            }
        })
        .collect();

    let role_perms_map: std::collections::HashMap<&str, &[String]> = available_roles
        .iter()
        .map(|r| (r.id.as_str(), r.permissions.as_slice()))
        .collect();
    let role_perms_json = escape_json_for_script(
        &serde_json::to_string(&role_perms_map).unwrap_or_else(|_| "{}".to_string()),
    );

    let available_orgs = build_available_orgs(&state, target.id()).await;

    let extra_permissions = build_permission_grant_rows(&state, target.id(), &uid).await;

    let effective_permissions: Vec<String> = state
        .rbac
        .resolve_permissions(&uid, target.id(), None, None)
        .map(|r| r.permissions.into_iter().map(|p| p.into_string()).collect())
        .unwrap_or_default();

    let direct_grant_set: std::collections::HashSet<&str> = extra_permissions
        .iter()
        .map(|p| p.permission.as_str())
        .collect();
    let mut role_inherited_permissions: Vec<String> = effective_permissions
        .iter()
        .filter(|p| !direct_grant_set.contains(p.as_str()))
        .cloned()
        .collect();
    role_inherited_permissions.sort_unstable();
    let role_inherited_set: std::collections::HashSet<&str> = role_inherited_permissions
        .iter()
        .map(String::as_str)
        .collect();

    let available_permissions: Vec<String> = collect_realm_permissions(&state, target.id())
        .into_iter()
        .filter(|p| !role_inherited_set.contains(p.as_str()))
        .collect();

    let attributes: Vec<(String, String)> = user
        .attributes()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    render(&UserDetailTemplate {
        user_id: uid.as_uuid().to_string(),
        user,
        realm_name: target.0.name().to_string(),
        sessions,
        mfa_enabled,
        webauthn_credentials,
        org_memberships,
        flash_message,
        is_user_admin,
        role_assignments,
        available_roles,
        available_orgs,
        created_at_display,
        created_at_iso,
        updated_at_display,
        updated_at_iso,
        extra_permissions,
        role_inherited_groups,
        available_permissions,
        effective_permissions,
        role_perms_json,
        attributes,
        chrome: true,
        active: "users",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn admin_user_send_reset(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    htmx: super::templates::IsHtmx,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let user = match state.identity.get_user(target.id(), &uid) {
        Ok(Some(u)) => u,
        Ok(None) => return super::handlers_common::not_found("User not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_user failed");
            return super::handlers_common::server_error();
        }
    };

    let user_email = user.email().to_string();
    let delivery = deliver_password_email(&state, target.id(), &uid).await;
    match &delivery {
        Ok(_) => {
            tracing::info!(user_id = %uid, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin triggered password reset");
        }
        Err(reason) => {
            tracing::warn!(user_id = %uid, reason = %reason, "admin password reset was not delivered");
        }
    }

    if htmx.0 {
        let fragment = match &delivery {
            Ok(kind) => format!(
                r#"<span class="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-sm font-medium bg-success/[0.12] text-success-fg">
              <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              {} sent to {}
            </span>"#,
                match kind {
                    crate::identity::PasswordEmailKind::Setup => "Set-password email",
                    crate::identity::PasswordEmailKind::Reset => "Reset email",
                },
                html_escape(&user_email)
            ),
            Err(reason) => format!(
                r#"<span class="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-sm font-medium bg-danger/[0.12] text-danger-fg">
              <svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              Email NOT sent — {}
            </span>"#,
                html_escape(reason)
            ),
        };
        let status = if delivery.is_ok() {
            axum::http::StatusCode::OK
        } else {
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        };
        return axum::response::Response::builder()
            .status(status)
            .header("Content-Type", "text/html; charset=utf-8")
            .body(axum::body::Body::from(fragment))
            .unwrap_or_else(|_| super::handlers_common::server_error());
    }

    let flash = if delivery.is_ok() {
        "reset_sent"
    } else {
        "reset_send_failed"
    };
    Redirect::to(&format!(
        "/ui/admin/realms/{}/users/{user_id}?flash={flash}",
        target.0.name()
    ))
    .into_response()
}

pub async fn admin_user_disable_mfa(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    match state.identity.disable_mfa(target.id(), &uid).await {
        Ok(()) => {
            tracing::info!(user_id = %uid, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin disabled MFA");
        }
        Err(e) => {
            tracing::warn!(error = %e, "disable_mfa failed");
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/users/{user_id}?flash=mfa_disabled",
        target.0.name()
    ))
    .into_response()
}

#[derive(askama::Template)]
#[template(path = "ui/admin/mfa_codes_reset.html")]
struct AdminMfaCodesResetTemplate {
    codes: Vec<String>,
    user_id: String,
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

pub async fn admin_user_reset_mfa_codes(
    State(state): State<Arc<WebState>>,
    RequireAdmin(admin_session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&admin_session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let uid_str = uid.as_uuid().to_string();

    let realm_id = target.id().clone();
    let identity = state.identity.clone();
    let result = identity.regenerate_recovery_codes(&realm_id, &uid).await;

    match result {
        Ok(codes) => {
            tracing::info!(user_id = %uid_str, admin = %crate::identity::email::mask_email_address(&admin_session.user_email), "admin reset MFA recovery codes");
            let tmpl = AdminMfaCodesResetTemplate {
                codes,
                user_id: user_id.clone(),
                realm_name: target.0.name().to_string(),
                chrome: true,
                active: "admin",
                user_email: Some(admin_session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: None,
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            };
            render(&tmpl)
        }
        Err(IdentityError::MfaNotEnabled) => Redirect::to(&format!(
            "/ui/admin/realms/{}/users/{user_id}?flash=mfa_not_enabled",
            target.0.name()
        ))
        .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "admin reset_mfa_codes failed");
            Redirect::to(&format!(
                "/ui/admin/realms/{}/users/{user_id}?flash=mfa_reset_error",
                target.0.name()
            ))
            .into_response()
        }
    }
}

pub async fn admin_user_revoke_session(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id, session_id)): AxumPath<(String, String, String)>,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let sid = match session_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::SessionId::new(u),
        Err(_) => return super::handlers_common::not_found("Session not found"),
    };

    match state.identity.revoke_session(target.id(), &sid).await {
        Ok(()) => {
            tracing::info!(session_id = %session_id, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin revoked session");
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_session failed");
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/users/{user_id}?flash=session_revoked",
        target.0.name()
    ))
    .into_response()
}

pub async fn admin_user_revoke_webauthn(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id, cred_id_b64)): AxumPath<(String, String, String)>,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let Ok(cred_id_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cred_id_b64)
    else {
        return super::handlers_common::not_found("Invalid credential ID");
    };

    match state
        .identity
        .revoke_webauthn_credential(target.id(), &uid, &cred_id_bytes)
        .await
    {
        Ok(()) => {
            tracing::info!(user_id = %uid, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin revoked WebAuthn credential");
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_webauthn_credential failed");
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/users/{user_id}?flash=webauthn_revoked",
        target.0.name()
    ))
    .into_response()
}

#[derive(Template)]
#[template(path = "ui/admin/users/edit.html")]
#[allow(clippy::struct_excessive_bools)]
struct UserEditTemplate {
    user: User,
    realm_name: String,
    error: Option<String>,
    form_email: String,
    form_display_name: String,
    form_first_name: String,
    form_last_name: String,
    form_status: String,
    is_user_admin: bool,
    org_memberships: Vec<UserOrgView>,
    form_attributes: Vec<(String, String)>,
    attr_fields: Vec<(crate::identity::AttributeDefinition, String)>,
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

pub struct UserOrgView {
    pub org_name: String,
    pub org_id: String,
    pub role: OrganizationRole,
}

pub async fn admin_user_edit_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
) -> Response {
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return super::handlers_common::not_found_authed(&state, &session, "User not found")
        }
    };

    match state.identity.get_user(target.id(), &uid) {
        Ok(Some(user)) => {
            let is_user_admin = check_user_admin(&state, target.id(), &uid);
            let org_memberships = resolve_user_org_memberships(&state, target.id(), &uid).await;
            let form_attributes: Vec<(String, String)> = user
                .attributes()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let attr_defs = target
                .0
                .config()
                .attribute_definitions
                .as_ref()
                .map(|d| d.users.clone())
                .unwrap_or_default();
            let attr_fields: Vec<(crate::identity::AttributeDefinition, String)> = attr_defs
                .into_iter()
                .map(|def| {
                    let val = form_attributes
                        .iter()
                        .find(|(k, _)| k == &def.key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    (def, val)
                })
                .collect();
            render(&UserEditTemplate {
                form_email: user.email().to_string(),
                form_display_name: user.display_name().to_string(),
                form_first_name: user.first_name().to_string(),
                form_last_name: user.last_name().to_string(),
                form_status: format!("{:?}", user.status()),
                user,
                realm_name: target.0.name().to_string(),
                error: None,
                is_user_admin,
                org_memberships,
                form_attributes,
                attr_fields,
                chrome: true,
                active: "users",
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
        Ok(None) => super::handlers_common::not_found_authed(&state, &session, "User not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_user failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EditUserForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub admin: Option<String>,
    #[serde(
        default,
        rename = "attr_key",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_keys: Vec<String>,
    #[serde(
        default,
        rename = "attr_val",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_vals: Vec<String>,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for EditUserForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(|e| e.into_response())?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        let admin_val = super::handlers_common::form_scalar(&p, "admin");
        Ok(Self {
            email: super::handlers_common::form_scalar(&p, "email"),
            display_name: super::handlers_common::form_scalar(&p, "display_name"),
            first_name: super::handlers_common::form_scalar(&p, "first_name"),
            last_name: super::handlers_common::form_scalar(&p, "last_name"),
            status: super::handlers_common::form_scalar(&p, "status"),
            admin: if admin_val.is_empty() {
                None
            } else {
                Some(admin_val)
            },
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
            csrf: super::handlers_common::form_scalar(&p, "_csrf"),
        })
    }
}

pub async fn admin_user_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    form: EditUserForm,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let status = parse_user_status(&form.status);
    let attributes: std::collections::BTreeMap<String, String> = form
        .attr_keys
        .iter()
        .zip(form.attr_vals.iter())
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let req = UpdateUserRequest {
        email: Some(form.email.clone()),
        display_name: Some(form.display_name.clone()),
        first_name: Some(form.first_name.clone()),
        last_name: Some(form.last_name.clone()),
        status,
        attributes: Some(attributes),
        required_actions: None,
        email_otp_enabled: None,
    };

    match state.identity.update_user(target.id(), &uid, &req).await {
        Ok(_updated) => {
            let want_admin = form.admin.is_some();
            let has_admin = check_user_admin(&state, target.id(), &uid);
            if want_admin != has_admin {
                match set_user_admin(&state, target.id(), &uid, want_admin) {
                    Ok(()) => {
                        audit_role_event(
                            &state,
                            &session,
                            target.id(),
                            &uid,
                            want_admin,
                            "hearth",
                            "admin",
                            "admin",
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, user_id = %uid, want_admin, "admin role toggle failed");
                    }
                }
            }
            audit_user_event(&state, &session, &target.0, &uid, "update");
            Redirect::to(&format!(
                "/ui/admin/realms/{}/users/{}",
                target.0.name(),
                uid.as_uuid()
            ))
            .into_response()
        }
        Err(IdentityError::DuplicateEmail | IdentityError::EmailReserved) => {
            render_edit_error(
                &state,
                &session,
                &target.0,
                &uid,
                "A user with that email already exists.",
                &form,
            )
            .await
        }
        Err(IdentityError::InvalidInput { reason }) => {
            render_edit_error(&state, &session, &target.0, &uid, &reason, &form).await
        }
        Err(IdentityError::InvalidAttribute { reason }) => {
            render_edit_error(&state, &session, &target.0, &uid, &reason, &form).await
        }
        Err(IdentityError::UserNotFound) => super::handlers_common::not_found("User not found"),
        Err(e) => {
            tracing::warn!(error = %e, "update_user failed");
            render_edit_error(
                &state,
                &session,
                &target.0,
                &uid,
                "Unable to update user right now.",
                &form,
            )
            .await
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteUserForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_user_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteUserForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    match state.identity.delete_user(target.id(), &uid).await {
        Ok(()) => {
            audit_user_event(&state, &session, &target.0, &uid, "delete");
            Redirect::to(&format!("/ui/admin/realms/{}/users", target.0.name())).into_response()
        }
        Err(IdentityError::UserNotFound) => super::handlers_common::not_found("User not found"),
        Err(e) => {
            tracing::warn!(error = %e, "delete_user failed");
            super::handlers_common::server_error()
        }
    }
}

fn parse_user_status(s: &str) -> Option<UserStatus> {
    match s {
        "Active" => Some(UserStatus::Active),
        "Disabled" => Some(UserStatus::Disabled),
        "PendingVerification" => Some(UserStatus::PendingVerification),
        _ => None,
    }
}

async fn render_edit_error(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target: &Realm,
    uid: &crate::core::UserId,
    msg: &str,
    form: &EditUserForm,
) -> Response {
    let user = state.identity.get_user(target.id(), uid).ok().flatten();

    match user {
        Some(ref user) => {
            let is_user_admin = check_user_admin(state, target.id(), uid);
            let org_memberships = resolve_user_org_memberships(state, target.id(), uid).await;
            let form_attributes: Vec<(String, String)> = form
                .attr_keys
                .iter()
                .zip(form.attr_vals.iter())
                .filter(|(k, v)| !k.is_empty() && !v.is_empty())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let attr_defs = target
                .config()
                .attribute_definitions
                .as_ref()
                .map(|d| d.users.clone())
                .unwrap_or_default();
            let attr_fields: Vec<(crate::identity::AttributeDefinition, String)> = attr_defs
                .into_iter()
                .map(|def| {
                    let val = form_attributes
                        .iter()
                        .find(|(k, _)| k == &def.key)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    (def, val)
                })
                .collect();
            render(&UserEditTemplate {
                user: user.clone(),
                realm_name: target.name().to_string(),
                error: Some(msg.to_string()),
                form_email: form.email.clone(),
                form_display_name: form.display_name.clone(),
                form_first_name: form.first_name.clone(),
                form_last_name: form.last_name.clone(),
                form_status: form.status.clone(),
                is_user_admin,
                org_memberships,
                form_attributes,
                attr_fields,
                chrome: true,
                active: "users",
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
        None => super::handlers_common::not_found("User not found"),
    }
}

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
    #[allow(dead_code)]
    realm_query_suffix: String,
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

async fn resolve_user_org_memberships(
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

fn resolve_user_email(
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

#[allow(clippy::too_many_lines)]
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
                base_url.clone(),
                &preserved,
            );
            if status != crate::identity::search::SessionStatusFilter::All {
                pagination = pagination.without_total();
            }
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
                realm_query_suffix: String::new(),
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

fn build_session_row(
    state: &Arc<WebState>,
    realm_id: &crate::core::RealmId,
    realm_name: &str,
    target_query: &str,
    s: Session,
    now_micros: i64,
) -> SessionRow {
    let user_email = resolve_user_email(state, realm_id, s.user_id());
    let device_label = s.device_label().unwrap_or("Unknown device").to_string();
    let ip_address = s.ip_address().unwrap_or("\u{2014}").to_string();
    let is_active = !s.is_revoked() && s.expires_at().as_micros() > now_micros;
    SessionRow {
        created_at_display: format_ts(s.created_at()),
        created_at_iso: super::super::format_ts_iso(s.created_at()),
        expires_at_display: format_ts(s.expires_at()),
        expires_at_iso: super::super::format_ts_iso(s.expires_at()),
        session: s,
        user_email,
        device_label,
        ip_address,
        realm_name: realm_name.to_string(),
        realm_target_query: target_query.to_string(),
        is_active,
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

struct AdminConsentRow {
    client_id: String,
    client_name: String,
    client_logo_url: Option<String>,
    scopes: Vec<String>,
    granted_at: String,
    granted_at_iso: String,
    updated_at: String,
    updated_at_iso: String,
}

#[derive(Template)]
#[template(path = "ui/admin/users/consents.html")]
#[allow(clippy::struct_excessive_bools)]
struct AdminUserConsentsTemplate {
    target_user_id: String,
    target_user_email: String,
    consents: Vec<AdminConsentRow>,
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

pub async fn admin_user_consents_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target_realm: TargetRealm,
    AxumPath((_realm_name, user_id_str)): AxumPath<(String, String)>,
) -> Response {
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("User not found");
    };
    let user_id = crate::core::UserId::new(uuid);

    let target_user = match state.identity.get_user(target_realm.id(), &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return super::handlers_common::not_found("User not found"),
        Err(e) => {
            tracing::warn!(error = %e, "admin_user_consents_list: get_user failed");
            return super::handlers_common::server_error();
        }
    };

    let rows = state
        .identity
        .list_consents_by_user(target_realm.id(), &user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| AdminConsentRow {
            client_id: e.record.client_id.as_uuid().to_string(),
            client_name: e.client_name,
            client_logo_url: e.client_logo_url,
            scopes: e.record.granted_scopes,
            granted_at: format_ts_admin(e.record.granted_at),
            granted_at_iso: super::super::format_ts_iso(e.record.granted_at),
            updated_at: format_ts_admin(e.record.updated_at),
            updated_at_iso: super::super::format_ts_iso(e.record.updated_at),
        })
        .collect();

    let mut tmpl = AdminUserConsentsTemplate {
        target_user_id: user_id.as_uuid().to_string(),
        target_user_email: target_user.email().to_string(),
        consents: rows,
        realm_name: target_realm.0.name().to_string(),
        chrome: true,
        active: "users",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: None,
        inline_theme_css: None,
    };
    tmpl.realm_theme_url = state.realm_theme_url();
    render(&tmpl)
}

pub async fn admin_user_consent_revoke(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target_realm: TargetRealm,
    AxumPath((_realm_name, user_id_str, client_id_str)): AxumPath<(String, String, String)>,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let Ok(uuid_u) = user_id_str.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("User not found");
    };
    let Ok(uuid_c) = client_id_str.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("Client not found");
    };
    let user_id = crate::core::UserId::new(uuid_u);
    let client_id = ClientId::new(uuid_c);

    match state
        .identity
        .revoke_consent(
            target_realm.id(),
            &user_id,
            &client_id,
            &crate::audit::Actor::User(session.user_id.clone()),
        )
        .await
    {
        Ok(_) => Redirect::to(&format!(
            "/ui/admin/realms/{}/users/{}/applications",
            target_realm.0.name(),
            user_id.as_uuid()
        ))
        .into_response(),
        Err(IdentityError::ConsentNotFound) => {
            super::handlers_common::not_found("Consent not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin revoke_consent failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnlyForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn format_ts_admin(ts: crate::core::Timestamp) -> String {
    format_ts(ts)
}

fn escape_json_for_script(json: &str) -> String {
    json.replace("</", r"<\/")
}

#[derive(Deserialize)]
pub struct AssignRoleForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    role_id: String,
    scope: String,
}

#[derive(Deserialize)]
pub struct UnassignRoleForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

#[derive(Deserialize)]
pub struct GrantPermissionForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    permission: String,
    scope: String,
}

#[derive(Deserialize)]
pub struct RevokePermissionForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    permission: String,
    scope: String,
}

pub(super) async fn render_roles_tab(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user_id: &crate::core::UserId,
) -> Response {
    let user_id_str = user_id.as_uuid().to_string();
    let role_assignments = build_role_assignment_rows(state, realm_id, user_id).await;
    let available_roles: Vec<AvailableRole> = state
        .rbac
        .list_roles(realm_id, None, 200)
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
                description: r.description.unwrap_or_default(),
                scope_kind: format!("{:?}", r.scope_kind),
                name: r.name,
                permissions: perms,
            }
        })
        .collect();
    let role_perms_map: std::collections::HashMap<&str, &[String]> = available_roles
        .iter()
        .map(|r| (r.id.as_str(), r.permissions.as_slice()))
        .collect();
    let role_perms_json = escape_json_for_script(
        &serde_json::to_string(&role_perms_map).unwrap_or_else(|_| "{}".to_string()),
    );
    let available_orgs = build_available_orgs(state, realm_id).await;
    render(&UserRolesTabTemplate {
        realm_name: realm_name.to_string(),
        user_id: user_id_str,
        role_assignments,
        available_roles,
        available_orgs,
        role_perms_json,
        csrf: session.csrf.clone(),
    })
}

pub(super) async fn render_permissions_tab(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user_id: &crate::core::UserId,
) -> Response {
    let user_id_str = user_id.as_uuid().to_string();
    let extra_permissions = build_permission_grant_rows(state, realm_id, user_id).await;
    let role_assignments = build_role_assignment_rows(state, realm_id, user_id).await;
    let role_inherited_groups = build_role_inherited_groups(&role_assignments);
    let effective_permissions: Vec<String> = state
        .rbac
        .resolve_permissions(user_id, realm_id, None, None)
        .map(|r| r.permissions.into_iter().map(|p| p.into_string()).collect())
        .unwrap_or_default();
    let direct_grant_set: std::collections::HashSet<&str> = extra_permissions
        .iter()
        .map(|p| p.permission.as_str())
        .collect();
    let mut role_inherited_permissions: Vec<String> = effective_permissions
        .into_iter()
        .filter(|p| !direct_grant_set.contains(p.as_str()))
        .collect();
    role_inherited_permissions.sort_unstable();
    let role_inherited_set: std::collections::HashSet<&str> = role_inherited_permissions
        .iter()
        .map(String::as_str)
        .collect();
    let available_permissions: Vec<String> = collect_realm_permissions(state, realm_id)
        .into_iter()
        .filter(|p| !role_inherited_set.contains(p.as_str()))
        .collect();
    let available_orgs = build_available_orgs(state, realm_id).await;
    render(&UserPermissionsTabTemplate {
        realm_name: realm_name.to_string(),
        user_id: user_id_str,
        extra_permissions,
        role_inherited_groups,
        available_permissions,
        available_orgs,
        csrf: session.csrf.clone(),
    })
}

pub async fn admin_user_assign_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AssignRoleForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let realm_name = target.0.name();
    let Ok(role_uuid) = form.role_id.parse::<uuid::Uuid>() else {
        return if is_htmx_request(&headers) {
            super::templates::htmx_toast_response("Invalid role ID", "error")
        } else {
            Redirect::to(&format!(
                "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_role"
            ))
            .into_response()
        };
    };
    let role_id = crate::rbac::RoleId::new(role_uuid);
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "invalid scope in assign_role form");
            return if is_htmx_request(&headers) {
                super::templates::htmx_toast_response("Invalid scope", "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_scope"
                ))
                .into_response()
            };
        }
    };
    let req = crate::rbac::AssignRoleRequest {
        subject: crate::rbac::Subject::User(uid.clone()),
        role_id,
        scope,
        assigned_by: Some(session.user_id.clone()),
    };
    match state.rbac.assign_role(target.id(), &req) {
        Ok(_) => {
            audit_role_event(
                &state,
                &session,
                target.id(),
                &uid,
                true,
                "user",
                &uid.as_uuid().to_string(),
                &form.role_id,
            );
            if is_htmx_request(&headers) {
                render_roles_tab(&state, &session, target.id(), target.0.name(), &uid).await
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=role_assigned"
                ))
                .into_response()
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "assign_role failed");
            if is_htmx_request(&headers) {
                super::templates::htmx_toast_response(&format!("{e}"), "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=assign_role_failed"
                ))
                .into_response()
            }
        }
    }
}

pub async fn admin_user_unassign_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id, assignment_id)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<UnassignRoleForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let Ok(assign_uuid) = assignment_id.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("Assignment not found");
    };
    let aid = crate::rbac::AssignmentId::new(assign_uuid);
    let realm_name = target.0.name();
    match state.rbac.unassign_role(target.id(), &aid) {
        Ok(()) => {
            audit_role_event(
                &state,
                &session,
                target.id(),
                &uid,
                false,
                "user",
                &uid.as_uuid().to_string(),
                &assignment_id,
            );
            if is_htmx_request(&headers) {
                render_roles_tab(&state, &session, target.id(), target.0.name(), &uid).await
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=role_unassigned"
                ))
                .into_response()
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "unassign_role failed");
            if is_htmx_request(&headers) {
                super::templates::htmx_toast_response(&format!("{e}"), "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=unassign_role_failed"
                ))
                .into_response()
            }
        }
    }
}

pub async fn admin_user_grant_permission(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<GrantPermissionForm>,
) -> Response {
    use crate::core::Timestamp;
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_name = target.0.name();
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let permission = match crate::rbac::Permission::new(form.permission.trim().to_string()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "invalid permission in grant form");
            return if is_htmx_request(&headers) {
                super::templates::htmx_toast_response(
                    "Invalid permission string (use dot-separated segments, e.g. users.read)",
                    "error",
                )
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_permission"
                ))
                .into_response()
            };
        }
    };
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "invalid scope in grant_permission form");
            return if is_htmx_request(&headers) {
                super::templates::htmx_toast_response("Invalid scope", "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_scope"
                ))
                .into_response()
            };
        }
    };
    let grant = crate::rbac::UserPermissionGrant {
        realm_id: target.id().clone(),
        user_id: uid.clone(),
        permission,
        scope,
        granted_at: Timestamp::from_micros(0),
        granted_by: Some(session.user_id.clone()),
    };
    match state.rbac.grant_user_permission(target.id(), &grant) {
        Ok(_) => {
            use crate::audit::{AuditAction, CreateAuditEvent};
            if let Err(e) = state.audit.append(&CreateAuditEvent {
                realm_id: target.id().clone(),
                actor: session.user_id.as_uuid().to_string(),
                action: AuditAction::UserPermissionGranted,
                resource_type: "user".to_string(),
                resource_id: uid.as_uuid().to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                    "via": "ui",
                    "permission": grant.permission.as_str(),
                    "scope": form.scope,
                }))),
            }) {
                tracing::warn!(error = %e, "permission grant audit append failed");
            }
            if is_htmx_request(&headers) {
                render_permissions_tab(&state, &session, target.id(), target.0.name(), &uid).await
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=permission_granted"
                ))
                .into_response()
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "grant_user_permission failed");
            if is_htmx_request(&headers) {
                super::templates::htmx_toast_response(&format!("{e}"), "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=grant_permission_failed"
                ))
                .into_response()
            }
        }
    }
}

pub async fn admin_user_revoke_permission(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<RevokePermissionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_name = target.0.name();
    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let permission = match crate::rbac::Permission::new(form.permission.clone()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "invalid permission in revoke form");
            return if is_htmx_request(&headers) {
                super::templates::htmx_toast_response("Invalid permission string", "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_permission"
                ))
                .into_response()
            };
        }
    };
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "invalid scope in revoke_permission form");
            return if is_htmx_request(&headers) {
                super::templates::htmx_toast_response("Invalid scope", "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=invalid_scope"
                ))
                .into_response()
            };
        }
    };
    match state
        .rbac
        .revoke_user_permission(target.id(), &uid, &permission, &scope)
    {
        Ok(()) => {
            use crate::audit::{AuditAction, CreateAuditEvent};
            if let Err(e) = state.audit.append(&CreateAuditEvent {
                realm_id: target.id().clone(),
                actor: session.user_id.as_uuid().to_string(),
                action: AuditAction::UserPermissionRevoked,
                resource_type: "user".to_string(),
                resource_id: uid.as_uuid().to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                    "via": "ui",
                    "permission": permission.as_str(),
                    "scope": form.scope,
                }))),
            }) {
                tracing::warn!(error = %e, "permission revoke audit append failed");
            }
            if is_htmx_request(&headers) {
                render_permissions_tab(&state, &session, target.id(), target.0.name(), &uid).await
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=permission_revoked"
                ))
                .into_response()
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_user_permission failed");
            if is_htmx_request(&headers) {
                super::templates::htmx_toast_response(&format!("{e}"), "error")
            } else {
                Redirect::to(&format!(
                    "/ui/admin/realms/{realm_name}/users/{user_id}?flash=revoke_permission_failed"
                ))
                .into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct BulkActionForm {
    #[serde(default)]
    pub ids: String,
    #[serde(default)]
    pub bulk_action: String,
    #[serde(default)]
    pub role_id: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[allow(clippy::too_many_lines)]
pub async fn admin_users_bulk_action(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<BulkActionForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let user_ids: Vec<crate::core::UserId> = form
        .ids
        .split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.trim().parse::<uuid::Uuid>().ok())
        .map(crate::core::UserId::new)
        .collect();

    if user_ids.is_empty() {
        return Redirect::to(&format!(
            "/ui/admin/realms/{realm_name}/users?flash=no_users_selected"
        ))
        .into_response();
    }

    match form.bulk_action.as_str() {
        "deactivate" => {
            let req = UpdateUserRequest {
                email: None,
                display_name: None,
                first_name: None,
                last_name: None,
                attributes: None,
                status: Some(UserStatus::Disabled),
                required_actions: None,
                email_otp_enabled: None,
            };
            for uid in &user_ids {
                if let Err(e) = state.identity.update_user(target.id(), uid, &req).await {
                    tracing::warn!(error = %e, user_id = %uid.as_uuid(), "bulk deactivate failed");
                }
            }
            Redirect::to(&format!(
                "/ui/admin/realms/{realm_name}/users?flash=bulk_deactivated"
            ))
            .into_response()
        }
        "send_invite" => {
            let mut failed = 0usize;
            for uid in &user_ids {
                match state.identity.get_user(target.id(), uid) {
                    Ok(Some(user)) => {
                        if let Err(reason) =
                            deliver_password_email(&state, target.id(), user.id()).await
                        {
                            failed += 1;
                            tracing::warn!(reason = %reason, user_id = %uid.as_uuid(), "bulk send_invite failed");
                        }
                    }
                    Ok(None) => {
                        failed += 1;
                    }
                    Err(e) => {
                        failed += 1;
                        tracing::warn!(error = %e, user_id = %uid.as_uuid(), "get_user for bulk invite failed");
                    }
                }
            }
            let flash = if failed == 0 {
                "bulk_invited"
            } else {
                "bulk_invite_failed"
            };
            Redirect::to(&format!(
                "/ui/admin/realms/{realm_name}/users?flash={flash}"
            ))
            .into_response()
        }
        "assign_role" => {
            let role_uuid = match form.role_id.parse::<uuid::Uuid>() {
                Ok(u) => u,
                Err(_) => {
                    return Redirect::to(&format!(
                        "/ui/admin/realms/{realm_name}/users?flash=invalid_role"
                    ))
                    .into_response();
                }
            };
            let role_id = crate::rbac::RoleId::new(role_uuid);
            for uid in &user_ids {
                let req = crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(uid.clone()),
                    role_id: role_id.clone(),
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: Some(session.user_id.clone()),
                };
                if let Err(e) = state.rbac.assign_role(target.id(), &req) {
                    tracing::warn!(error = %e, user_id = %uid.as_uuid(), "bulk assign_role failed");
                }
            }
            Redirect::to(&format!(
                "/ui/admin/realms/{realm_name}/users?flash=bulk_role_assigned"
            ))
            .into_response()
        }
        _ => Redirect::to(&format!(
            "/ui/admin/realms/{realm_name}/users?flash=unknown_action"
        ))
        .into_response(),
    }
}

#[derive(Template)]
#[template(path = "ui/admin/users/import.html")]
struct UserImportTemplate {
    error: Option<String>,
    realm_name: String,
    list_url: String,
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

pub async fn admin_users_import_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
) -> Response {
    render(&UserImportTemplate {
        error: None,
        realm_name: realm_name.clone(),
        list_url: format!("/ui/admin/realms/{realm_name}/users"),
        chrome: true,
        active: "users",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn admin_users_import_template_csv(
    RequireAdmin(_session): RequireAdmin,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let csv = "email,name,role\nexample@company.com,Jane Doe,admin\n";
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("Content-Type", "text/csv; charset=utf-8")
        .header(
            "Content-Disposition",
            "attachment; filename=\"users_template.csv\"",
        )
        .body(axum::body::Body::from(csv))
        .unwrap_or_else(|_| super::handlers_common::server_error())
}

struct ImportSummary {
    created: usize,
    updated: usize,
    skipped: usize,
    errors: Vec<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn admin_users_import_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csv_bytes: Option<Vec<u8>> = None;
    let mut col_email = String::new();
    let mut col_name = String::new();
    let mut col_role = String::new();
    let mut csrf_token = String::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name().unwrap_or("") {
            "csv_file" => {
                csv_bytes = field.bytes().await.ok().map(|b| b.to_vec());
            }
            "col_email" => {
                col_email = field.text().await.unwrap_or_default();
            }
            "col_name" => {
                col_name = field.text().await.unwrap_or_default();
            }
            "col_role" => {
                col_role = field.text().await.unwrap_or_default();
            }
            "_csrf" => {
                csrf_token = field.text().await.unwrap_or_default();
            }
            _ => {}
        }
    }

    if let Err(resp) = verify_csrf_form_field(&session, &csrf_token) {
        return resp;
    }

    let bytes = match csv_bytes {
        Some(b) if !b.is_empty() => b,
        _ => {
            return render(&UserImportTemplate {
                error: Some("No file uploaded.".to_string()),
                realm_name: realm_name.clone(),
                list_url: format!("/ui/admin/realms/{realm_name}/users"),
                chrome: true,
                active: "users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name_for(target.id()),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
        }
    };

    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            return render(&UserImportTemplate {
                error: Some("File is not valid UTF-8.".to_string()),
                realm_name: realm_name.clone(),
                list_url: format!("/ui/admin/realms/{realm_name}/users"),
                chrome: true,
                active: "users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name_for(target.id()),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
        }
    };

    if col_email.is_empty() {
        return render(&UserImportTemplate {
            error: Some("Email column mapping is required.".to_string()),
            realm_name: realm_name.clone(),
            list_url: format!("/ui/admin/realms/{realm_name}/users"),
            chrome: true,
            active: "users",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name_for(target.id()),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        });
    }

    let summary = match process_csv_import_admitted(
        Arc::clone(&state),
        target.id().clone(),
        text,
        col_email,
        col_name,
        col_role,
    )
    .await
    {
        Ok(summary) => summary,
        Err(refusal) => {
            let page = render(&UserImportTemplate {
                error: Some(refusal.message()),
                realm_name: realm_name.clone(),
                list_url: format!("/ui/admin/realms/{realm_name}/users"),
                chrome: true,
                active: "users",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name_for(target.id()),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
            return refusal.respond(page);
        }
    };
    let flash = format!(
        "import_done:created={},updated={},skipped={},errors={}",
        summary.created,
        summary.updated,
        summary.skipped,
        summary.errors.len()
    );

    Redirect::to(&format!(
        "/ui/admin/realms/{realm_name}/users?flash={flash}"
    ))
    .into_response()
}

enum CsvImportRefusal {
    Busy(std::time::Duration),
    Failed,
}

impl CsvImportRefusal {
    fn message(&self) -> String {
        match self {
            Self::Busy(retry_after) => format!(
                "The server is busy creating other users. Try the import again in {} s.",
                retry_after.as_secs().max(1)
            ),
            Self::Failed => "The import failed. Try again.".to_string(),
        }
    }

    fn respond(self, mut page: Response) -> Response {
        match self {
            Self::Busy(retry_after) => {
                *page.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                page.headers_mut().insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from(retry_after.as_secs().max(1)),
                );
            }
            Self::Failed => *page.status_mut() = StatusCode::INTERNAL_SERVER_ERROR,
        }
        page
    }
}

async fn process_csv_import_admitted(
    state: Arc<WebState>,
    realm_id: crate::core::RealmId,
    text: String,
    col_email: String,
    col_name: String,
    col_role: String,
) -> Result<ImportSummary, CsvImportRefusal> {
    match crate::identity::user_create_gate()
        .admitted(process_csv_import(
            &state, &realm_id, &text, &col_email, &col_name, &col_role,
        ))
        .await
    {
        Ok(summary) => Ok(summary),
        Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
            Err(CsvImportRefusal::Busy(retry_after))
        }
        Err(e) => {
            tracing::error!(error = %e, "CSV user import task failed");
            Err(CsvImportRefusal::Failed)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn process_csv_import(
    state: &Arc<WebState>,
    realm_id: &crate::core::RealmId,
    text: &str,
    col_email: &str,
    col_name: &str,
    col_role: &str,
) -> ImportSummary {
    let mut summary = ImportSummary {
        created: 0,
        updated: 0,
        skipped: 0,
        errors: Vec::new(),
    };

    let mut lines = text.lines();
    let header_line = match lines.next() {
        Some(l) => l,
        None => return summary,
    };

    let headers: Vec<&str> = header_line.split(',').map(str::trim).collect();
    let idx_email = headers.iter().position(|h| *h == col_email);
    let idx_name = if col_name.is_empty() {
        None
    } else {
        headers.iter().position(|h| *h == col_name)
    };
    let idx_role = if col_role.is_empty() {
        None
    } else {
        headers.iter().position(|h| *h == col_role)
    };

    let email_idx = match idx_email {
        Some(i) => i,
        None => {
            summary
                .errors
                .push(format!("Column '{col_email}' not found in CSV header."));
            return summary;
        }
    };

    for (line_num, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(headers.len(), ',').map(str::trim).collect();
        let email = match fields.get(email_idx) {
            Some(e) if !e.is_empty() => (*e).to_owned(),
            _ => {
                summary
                    .errors
                    .push(format!("Row {}: missing email.", line_num + 2));
                summary.skipped += 1;
                continue;
            }
        };
        let name = idx_name
            .and_then(|i| fields.get(i))
            .copied()
            .unwrap_or("")
            .to_string();
        let role_slug = idx_role
            .and_then(|i| fields.get(i))
            .copied()
            .unwrap_or("")
            .to_string();

        let existing = state
            .identity
            .search_users(
                realm_id,
                &email,
                &crate::core::PageRequest::new(0, 1),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .ok()
            .and_then(|mut r| {
                r.items.retain(|u| u.email().eq_ignore_ascii_case(&email));
                r.items.into_iter().next()
            });

        if let Some(user) = existing {
            if !name.is_empty() {
                let req = UpdateUserRequest {
                    display_name: Some(name.clone()),
                    first_name: None,
                    last_name: None,
                    attributes: None,
                    status: None,
                    email: None,
                    required_actions: None,
                    email_otp_enabled: None,
                };
                if let Err(e) = state.identity.update_user(realm_id, user.id(), &req).await {
                    tracing::warn!(
                        error = %e,
                        email = %crate::identity::email::mask_email_address(&email),
                        "import update failed"
                    );
                    summary
                        .errors
                        .push(format!("Row {}: update failed — {e}.", line_num + 2));
                    continue;
                }
            }
            assign_role_by_slug(state, realm_id, user.id(), &role_slug);
            summary.updated += 1;
        } else {
            let req = CreateUserRequest {
                email: email.clone(),
                display_name: if name.is_empty() {
                    String::new()
                } else {
                    name.clone()
                },
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            };
            match state.identity.create_user(realm_id, &req).await {
                Ok(user) => {
                    assign_role_by_slug(state, realm_id, user.id(), &role_slug);
                    summary.created += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        email = %crate::identity::email::mask_email_address(&email),
                        "import create_user failed"
                    );
                    summary
                        .errors
                        .push(format!("Row {}: create failed — {e}.", line_num + 2));
                }
            }
        }
    }

    summary
}

pub async fn admin_admin_users_import_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    render(&UserImportTemplate {
        error: None,
        realm_name: String::new(),
        list_url: "/ui/admin/admin-users".to_string(),
        chrome: true,
        active: "admin-users",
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

pub async fn admin_admin_users_import_template_csv(
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    let csv = "email,name,role\nexample@company.com,Jane Doe,admin\n";
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("Content-Type", "text/csv; charset=utf-8")
        .header(
            "Content-Disposition",
            "attachment; filename=\"users_template.csv\"",
        )
        .body(axum::body::Body::from(csv))
        .unwrap_or_else(|_| super::handlers_common::server_error())
}

pub async fn admin_admin_users_import_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let system_realm = crate::identity::keys::system_realm_id();

    let mut csv_bytes: Option<Vec<u8>> = None;
    let mut col_email = String::new();
    let mut col_name = String::new();
    let mut col_role = String::new();
    let mut csrf_token = String::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name().unwrap_or("") {
            "csv_file" => {
                csv_bytes = field.bytes().await.ok().map(|b| b.to_vec());
            }
            "col_email" => {
                col_email = field.text().await.unwrap_or_default();
            }
            "col_name" => {
                col_name = field.text().await.unwrap_or_default();
            }
            "col_role" => {
                col_role = field.text().await.unwrap_or_default();
            }
            "_csrf" => {
                csrf_token = field.text().await.unwrap_or_default();
            }
            _ => {}
        }
    }

    if let Err(resp) = verify_csrf_form_field(&session, &csrf_token) {
        return resp;
    }

    let render_error = |error: String| {
        render(&UserImportTemplate {
            error: Some(error),
            realm_name: String::new(),
            list_url: "/ui/admin/admin-users".to_string(),
            chrome: true,
            active: "admin-users",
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
    };

    let bytes = match csv_bytes {
        Some(b) if !b.is_empty() => b,
        _ => return render_error("No file uploaded.".to_string()),
    };

    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => return render_error("File is not valid UTF-8.".to_string()),
    };

    if col_email.is_empty() {
        return render_error("Email column mapping is required.".to_string());
    }

    let summary = match process_csv_import_admitted(
        Arc::clone(&state),
        system_realm.clone(),
        text,
        col_email,
        col_name,
        col_role,
    )
    .await
    {
        Ok(summary) => summary,
        Err(refusal) => {
            let page = render_error(refusal.message());
            return refusal.respond(page);
        }
    };
    let flash = format!(
        "import_done:created={},updated={},skipped={},errors={}",
        summary.created,
        summary.updated,
        summary.skipped,
        summary.errors.len()
    );

    Redirect::to(&format!("/ui/admin/admin-users?flash={flash}")).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRequiredActionsBody {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn admin_api_user_required_actions_patch(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    axum::Json(body): axum::Json<PatchRequiredActionsBody>,
) -> Response {
    use crate::audit::{AuditAction, CreateAuditEvent};
    use crate::identity::{RequiredAction, UpdateUserRequest};

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
    };

    let mut add_actions: Vec<RequiredAction> = Vec::new();
    for s in &body.add {
        match serde_json::from_value::<RequiredAction>(serde_json::Value::String(s.clone())) {
            Ok(a) => add_actions.push(a),
            Err(_) => {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({ "error": format!("unknown action type: {s}") })),
                )
                    .into_response();
            }
        }
    }
    let mut remove_actions: Vec<RequiredAction> = Vec::new();
    for s in &body.remove {
        match serde_json::from_value::<RequiredAction>(serde_json::Value::String(s.clone())) {
            Ok(a) => remove_actions.push(a),
            Err(_) => {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({ "error": format!("unknown action type: {s}") })),
                )
                    .into_response();
            }
        }
    }

    let user = match state.identity.get_user(target.id(), &uid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "get_user failed in required_actions_patch");
            return super::handlers_common::server_error();
        }
    };

    let mut actions: Vec<RequiredAction> = user.required_actions().to_vec();
    for a in &add_actions {
        if !actions.contains(a) {
            actions.push(*a);
        }
    }
    actions.retain(|a| !remove_actions.contains(a));

    let updated = match state
        .identity
        .update_user(
            target.id(),
            &uid,
            &UpdateUserRequest {
                required_actions: Some(actions),
                ..Default::default()
            },
        )
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "update_user failed in required_actions_patch");
            return super::handlers_common::server_error();
        }
    };

    let admin_id = session.user_id.as_uuid().to_string();
    for a in &add_actions {
        if let Err(e) = state.audit.append(&CreateAuditEvent {
            realm_id: target.id().clone(),
            actor: admin_id.clone(),
            action: AuditAction::RequiredActionAssigned,
            resource_type: "user".to_string(),
            resource_id: uid.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                "admin_id": admin_id,
            }))),
        }) {
            tracing::warn!(error = %e, "required_action_assigned audit append failed");
        }
    }
    for a in &remove_actions {
        if let Err(e) = state.audit.append(&CreateAuditEvent {
            realm_id: target.id().clone(),
            actor: admin_id.clone(),
            action: AuditAction::RequiredActionRemoved,
            resource_type: "user".to_string(),
            resource_id: uid.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                "admin_id": admin_id,
            }))),
        }) {
            tracing::warn!(error = %e, "required_action_removed audit append failed");
        }
    }

    axum::Json(updated).into_response()
}

fn assign_role_by_slug(
    state: &Arc<WebState>,
    realm_id: &crate::core::RealmId,
    user_id: &crate::core::UserId,
    role_slug: &str,
) {
    if role_slug.is_empty() {
        return;
    }
    let Ok(page) = state.rbac.list_roles(realm_id, None, 500) else {
        return;
    };
    let roles = page.items;
    let Some(role) = roles
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(role_slug))
    else {
        return;
    };
    let req = crate::rbac::AssignRoleRequest {
        subject: crate::rbac::Subject::User(user_id.clone()),
        role_id: role.id.clone(),
        scope: crate::rbac::Scope::Realm,
        assigned_by: None,
    };
    if let Err(e) = state.rbac.assign_role(realm_id, &req) {
        tracing::warn!(error = %e, role_slug = %role_slug, "import assign_role failed");
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;

    #[test]
    fn create_user_form_password_is_zeroized_and_redacted() {
        let form: CreateUserForm =
            serde_urlencoded::from_str("email=a%40b.test&password=CANARY-pw").expect("form parses");
        crate::core::secrets::assert_zeroize_on_drop(&form.password);
        assert_eq!(form.password.expose(), "CANARY-pw");
        let dbg = format!("{form:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }
}
