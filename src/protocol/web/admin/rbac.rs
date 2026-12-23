use super::orgs::{org_redirect_flash, render_member_row_with_toast};
use super::*;

#[derive(Template)]
#[template(path = "ui/admin/rbac/debug.html")]
struct RbacDebugTemplate {
    realm_name: String,
    user_id_input: String,
    org_id_input: String,
    scope_input: String,
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    realm_uuid: String,
    error: Option<String>,
    has_result: bool,
    resolved_user: Option<(String, String)>,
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
pub struct RbacDebugQuery {
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub scope: String,
}

pub async fn admin_permissions_resolve_alias(
    AxumPath(realm_name): AxumPath<String>,
    raw_query: axum::extract::RawQuery,
) -> axum::response::Redirect {
    let target = match raw_query.0 {
        Some(q) if !q.is_empty() => {
            format!("/ui/admin/realms/{realm_name}/rbac/debug?{q}")
        }
        _ => format!("/ui/admin/realms/{realm_name}/rbac/debug"),
    };
    axum::response::Redirect::to(&target)
}

pub async fn admin_rbac_debug(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(q): Query<RbacDebugQuery>,
) -> Response {
    let user_id_input = q.user_id.trim().to_string();
    let org_id_input = q.org_id.trim().to_string();
    let scope_input = q.scope.trim().to_string();

    let mut roles: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    let mut permissions: Vec<String> = Vec::new();
    let mut error: Option<String> = None;
    let mut has_result = false;
    let mut resolved_user: Option<(String, String)> = None;

    if !user_id_input.is_empty() {
        let org_id_result: Option<Result<crate::core::OrganizationId, ()>> =
            if org_id_input.is_empty() {
                None
            } else {
                let raw = org_id_input
                    .strip_prefix("org_")
                    .unwrap_or(org_id_input.as_str());
                Some(
                    raw.parse::<uuid::Uuid>()
                        .map(crate::core::OrganizationId::new)
                        .map_err(|_| ()),
                )
            };

        if let Some(Err(())) = org_id_result {
            error = Some("Invalid org UUID — enter a valid org_<uuid> or leave blank".to_string());
        } else {
            let uuid = user_id_input
                .strip_prefix("user_")
                .unwrap_or(user_id_input.as_str())
                .parse::<uuid::Uuid>();
            match uuid {
                Err(_) => error = Some("Invalid user UUID".to_string()),
                Ok(u) => {
                    let user_id = crate::core::UserId::new(u);
                    let org_id = org_id_result.and_then(Result::ok);
                    let scope = if scope_input.is_empty() {
                        None
                    } else {
                        Some(scope_input.clone())
                    };
                    match state.rbac.resolve_permissions(
                        &user_id,
                        target.id(),
                        org_id.as_ref(),
                        scope.as_deref(),
                    ) {
                        Ok(resolved) => {
                            has_result = true;
                            roles = resolved.roles;
                            groups = resolved.groups;
                            permissions = resolved
                                .permissions
                                .into_iter()
                                .map(crate::rbac::Permission::into_string)
                                .collect();
                            if let Ok(Some(user)) = state.identity.get_user(target.id(), &user_id) {
                                resolved_user = Some((
                                    user.display_name().to_string(),
                                    user.email().to_string(),
                                ));
                            }
                        }
                        Err(e) => error = Some(format!("Resolution failed: {e}")),
                    }
                }
            }
        }
    }

    render(&RbacDebugTemplate {
        realm_name: target.0.name().to_string(),
        user_id_input,
        org_id_input,
        scope_input,
        roles,
        groups,
        permissions,
        realm_uuid: target.id().as_uuid().to_string(),
        error,
        has_result,
        resolved_user,
        chrome: true,
        active: "rbac_debug",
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
pub struct TokenPreviewForm {
    #[serde(default)]
    pub user_id: String,
}

pub async fn admin_rbac_token_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    axum::extract::Query(form): axum::extract::Query<TokenPreviewForm>,
) -> Response {
    use axum::response::IntoResponse;
    use serde_json::{json, to_string_pretty};

    let user_id_str = form.user_id.trim().to_string();
    let uuid_result = user_id_str
        .strip_prefix("user_")
        .unwrap_or(user_id_str.as_str())
        .parse::<uuid::Uuid>();

    let json_text = match uuid_result {
        Err(_) => {
            let v = json!({"error": "Invalid user UUID"});
            to_string_pretty(&v).unwrap_or_default()
        }
        Ok(u) => {
            let uid = crate::core::UserId::new(u);
            match state
                .rbac
                .resolve_permissions(&uid, target.id(), None, None)
            {
                Err(e) => {
                    let v = json!({"error": format!("Resolution failed: {e}")});
                    to_string_pretty(&v).unwrap_or_default()
                }
                Ok(resolved) => {
                    let permissions: Vec<String> = resolved
                        .permissions
                        .into_iter()
                        .map(crate::rbac::Permission::into_string)
                        .collect();
                    let v = json!({
                        "sub": u.to_string(),
                        "oid": null,
                        "realm": target.id().as_uuid().to_string(),
                        "roles": resolved.roles,
                        "groups": resolved.groups,
                        "permissions": permissions,
                        "_note": "Mock preview — iss/aud/exp/iat omitted"
                    });
                    to_string_pretty(&v).unwrap_or_default()
                }
            }
        }
    };

    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        json_text,
    )
        .into_response()
}

struct ScopeRow {
    name: String,
    description: String,
    permissions: String,
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/scopes.html")]
struct RbacScopesTemplate {
    scopes: Vec<ScopeRow>,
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

pub async fn admin_rbac_scopes(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_name = state
        .identity
        .get_realm(target.id())
        .await
        .ok()
        .flatten()
        .map(|r| r.name().to_string());

    let scopes = realm_name
        .as_deref()
        .and_then(|name| {
            state
                .config
                .as_ref()
                .and_then(|cfg| cfg.realms.as_ref())
                .and_then(|realms| realms.get(name))
        })
        .and_then(|r| r.scopes.as_ref())
        .map(|bundles| {
            bundles
                .iter()
                .map(|b| ScopeRow {
                    name: b.name.clone(),
                    description: b.description.clone().unwrap_or_default(),
                    permissions: b
                        .permissions
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    render(&RbacScopesTemplate {
        scopes,
        realm_name: target.0.name().to_string(),
        chrome: true,
        active: "rbac_scopes",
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

#[derive(Template)]
#[template(path = "ui/admin/realms/_admin_picker_rows.html")]
struct RealmAdminPickerRowsTemplate {
    realm_name: String,
    users: Vec<crate::identity::User>,
    query: String,
    csrf: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RealmAdminPickerParams {
    #[serde(default)]
    pub q: String,
}

pub async fn admin_realm_admin_picker(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<RealmAdminPickerParams>,
) -> Response {
    let realm_id = target.id().clone();
    let query = params.q.trim().to_string();

    let users = if query.len() >= 2 {
        state
            .identity
            .search_users(
                &realm_id,
                &query,
                &crate::core::PageRequest::new(0, 20),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .map(|r| r.items)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    render(&RealmAdminPickerRowsTemplate {
        realm_name: target.0.name().to_string(),
        users,
        query,
        csrf: session.csrf.clone(),
    })
}

#[derive(Debug, Deserialize)]
pub struct MemberAssignRoleForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub role_id: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberUnassignRoleForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberGrantPermForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub permission: String,
    pub scope: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberRevokePermForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub permission: String,
    pub scope: String,
}

pub async fn admin_org_member_assign_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<MemberAssignRoleForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };
    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let Ok(role_uuid) = form.role_id.parse::<uuid::Uuid>() else {
        return super::templates::htmx_toast_response("Invalid role ID", "error");
    };
    let role_id = crate::rbac::RoleId::new(role_uuid);
    let scope = crate::rbac::Scope::Org {
        org_id: org_id.clone(),
    };
    let req = crate::rbac::AssignRoleRequest {
        subject: crate::rbac::Subject::User(user_id.clone()),
        role_id,
        scope,
        assigned_by: Some(session.user_id.clone()),
    };
    match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), target.id(), &req) {
        Ok(_) => {
            audit_role_event(
                &state,
                &session,
                target.id(),
                &user_id,
                true,
                "org",
                &oid,
                &form.role_id,
            );
            if is_htmx_request(&headers) {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        "Role assigned",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Role assigned", "success")
                }
            } else {
                org_redirect_flash(&org_id, target.0.name(), "Role assigned", "success", secure)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "org member assign_role failed");
            super::templates::htmx_toast_response(&format!("{e}"), "error")
        }
    }
}

pub async fn admin_org_member_unassign_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid, aid)): AxumPath<(String, String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<MemberUnassignRoleForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };
    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let holder = crate::rbac::Subject::User(user_id.clone());
    match super::remove_held_role(&state, &session, target.id(), &holder, &aid) {
        Ok(()) => {
            if is_htmx_request(&headers) {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        "Role removed",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Role removed", "success")
                }
            } else {
                org_redirect_flash(&org_id, target.0.name(), "Role removed", "success", secure)
            }
        }
        Err(super::RoleNotRemoved::OwnRights) => own_admin_refusal(&headers),
        Err(super::RoleNotRemoved::NotHeld) => {
            super::handlers_common::not_found("Assignment not found")
        }
        Err(super::RoleNotRemoved::Failed(e)) => {
            tracing::warn!(error = %e, "org member unassign_role failed");
            super::templates::htmx_toast_response(&format!("{e}"), "error")
        }
    }
}

pub async fn admin_org_member_grant_perm(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<MemberGrantPermForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };
    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let permission = match crate::rbac::Permission::new(form.permission.trim().to_string()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "invalid permission in org member grant form");
            return super::templates::htmx_toast_response("Invalid permission string", "error");
        }
    };
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(_) => crate::rbac::Scope::Org {
            org_id: org_id.clone(),
        },
    };
    let grant = crate::rbac::UserPermissionGrant {
        realm_id: target.id().clone(),
        user_id: user_id.clone(),
        permission,
        scope,
        granted_at: state.clock.now(),
        granted_by: Some(session.user_id.clone()),
    };
    match state.rbac.grant_user_permission(target.id(), &grant) {
        Ok(_) => {
            super::record_change(
                &state,
                &session,
                target.id(),
                crate::audit::AuditAction::UserPermissionGranted,
                ("user", user_id.as_uuid()),
                &serde_json::json!({
                    "permission": grant.permission.as_str(),
                    "scope": grant.scope,
                }),
            );
            if is_htmx_request(&headers) {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        "Permission granted",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Permission granted", "success")
                }
            } else {
                org_redirect_flash(
                    &org_id,
                    target.0.name(),
                    "Permission granted",
                    "success",
                    secure,
                )
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "org member grant_perm failed");
            super::templates::htmx_toast_response(&format!("{e}"), "error")
        }
    }
}

pub async fn admin_org_member_revoke_perm(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<MemberRevokePermForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };
    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };
    let permission = match crate::rbac::Permission::new(form.permission.clone()) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "invalid permission in org member revoke form");
            return super::templates::htmx_toast_response("Invalid permission string", "error");
        }
    };
    let scope = match parse_rbac_scope(&form.scope) {
        Ok(s) => s,
        Err(_) => crate::rbac::Scope::Org {
            org_id: org_id.clone(),
        },
    };
    let removal =
        crate::rbac::AccessRemoval::Permission(user_id.clone(), permission.clone(), scope.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    match state
        .rbac
        .revoke_user_permission(target.id(), &user_id, &permission, &scope)
    {
        Ok(()) => {
            super::record_change(
                &state,
                &session,
                target.id(),
                crate::audit::AuditAction::UserPermissionRevoked,
                ("user", user_id.as_uuid()),
                &serde_json::json!({ "permission": permission.as_str(), "scope": scope }),
            );
            if is_htmx_request(&headers) {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        "Permission revoked",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Permission revoked", "success")
                }
            } else {
                org_redirect_flash(
                    &org_id,
                    target.0.name(),
                    "Permission revoked",
                    "success",
                    secure,
                )
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "org member revoke_perm failed");
            super::templates::htmx_toast_response(&format!("{e}"), "error")
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/permissions.html")]
struct RbacPermissionsTemplate {
    permissions: Vec<PermissionRow>,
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

struct PermissionRow {
    name: String,
    description: String,
    declared: bool,
    seed_bundled: bool,
    roles: Vec<String>,
}

pub async fn admin_rbac_permissions(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_name = state
        .identity
        .get_realm(target.id())
        .await
        .ok()
        .flatten()
        .map(|r| r.name().to_string());

    let yaml_perms: Vec<(String, String)> = realm_name
        .as_deref()
        .and_then(|name| {
            state
                .config
                .as_ref()
                .and_then(|cfg| cfg.realms.as_ref())
                .and_then(|realms| realms.get(name))
        })
        .and_then(|r| r.permissions.as_ref())
        .map(|perms| {
            perms
                .iter()
                .map(|p| (p.name.clone(), p.description.clone().unwrap_or_default()))
                .collect()
        })
        .unwrap_or_default();

    let roles_page = state
        .rbac
        .list_roles(target.id(), None, usize::MAX)
        .unwrap_or_default();

    let mut by_name: std::collections::BTreeMap<String, PermissionRow> =
        std::collections::BTreeMap::new();

    for (name, description) in yaml_perms {
        by_name.insert(
            name.clone(),
            PermissionRow {
                name,
                description,
                declared: true,
                seed_bundled: false,
                roles: Vec::new(),
            },
        );
    }

    for role in &roles_page.items {
        for perm in &role.permissions {
            let entry = by_name
                .entry(perm.as_str().to_string())
                .or_insert_with(|| PermissionRow {
                    name: perm.as_str().to_string(),
                    description: String::new(),
                    declared: false,
                    seed_bundled: false,
                    roles: Vec::new(),
                });
            entry.roles.push(role.name.clone());
        }
    }

    let permissions: Vec<PermissionRow> = by_name
        .into_values()
        .map(|mut row| {
            row.roles.sort();
            row.roles.dedup();
            if let Some(d) = crate::rbac::seed_permission_description(&row.name) {
                if row.description.is_empty() {
                    row.description = d.to_string();
                }
                row.seed_bundled = true;
            }
            row
        })
        .collect();

    render(&RbacPermissionsTemplate {
        permissions,
        realm_name: target.0.name().to_string(),
        chrome: true,
        active: "rbac_permissions",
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

#[derive(Template)]
#[template(path = "ui/admin/rbac/role_new.html")]
struct RoleNewTemplate {
    error: Option<String>,
    realm_name: String,
    form_name: String,
    form_description: String,
    form_scope_kind: String,
    form_permissions: String,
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

impl RoleNewTemplate {
    fn blank(realm_name: String, session: &super::auth::UiSession, state: &Arc<WebState>) -> Self {
        Self {
            error: None,
            realm_name,
            form_name: String::new(),
            form_description: String::new(),
            form_scope_kind: "realm".to_string(),
            form_permissions: String::new(),
            chrome: true,
            active: "rbac_roles",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }
    }
}

pub async fn admin_role_create_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    render(&RoleNewTemplate::blank(
        target.0.name().to_string(),
        &session,
        &state,
    ))
}

#[derive(Debug, Deserialize)]
pub struct RoleCreateForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub scope_kind: String,
    #[serde(default)]
    pub permissions: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn parse_permissions_field(raw: &str) -> Result<Vec<Permission>, String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|p| Permission::new(p).map_err(|e| format!("Invalid permission '{p}': {e}")))
        .collect()
}

fn parse_scope_kind(s: &str) -> RoleScopeKind {
    match s {
        "organization" => RoleScopeKind::Organization,
        "any" => RoleScopeKind::Any,
        _ => RoleScopeKind::Realm,
    }
}

pub async fn admin_role_create_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<RoleCreateForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_name = target.0.name().to_string();

    let permissions = match parse_permissions_field(&form.permissions) {
        Ok(p) => p,
        Err(msg) => {
            let mut tpl = RoleNewTemplate::blank(realm_name, &session, &state);
            tpl.error = Some(msg);
            tpl.form_name.clone_from(&form.name);
            tpl.form_description.clone_from(&form.description);
            tpl.form_scope_kind.clone_from(&form.scope_kind);
            tpl.form_permissions.clone_from(&form.permissions);
            return render(&tpl);
        }
    };

    let req = CreateRoleRequest {
        name: form.name.clone(),
        description: if form.description.is_empty() {
            None
        } else {
            Some(form.description.clone())
        },
        permissions,
        parent_roles: Vec::new(),
        scope_kind: parse_scope_kind(&form.scope_kind),
    };

    match state.rbac.create_role(target.id(), &req) {
        Ok(role) => {
            super::record_change(
                &state,
                &session,
                target.id(),
                crate::audit::AuditAction::RoleCreated,
                ("role", role.id.as_uuid()),
                &serde_json::json!({ "name": role.name, "permissions": role.permissions }),
            );
            Redirect::to(&format!(
                "/ui/admin/realms/{}/rbac/roles/{}",
                realm_name,
                role.id.as_uuid(),
            ))
            .into_response()
        }
        Err(crate::rbac::RbacError::DuplicateRoleName) => {
            let mut tpl = RoleNewTemplate::blank(realm_name, &session, &state);
            tpl.error = Some("A role with that name already exists in this realm.".to_string());
            tpl.form_name.clone_from(&form.name);
            tpl.form_description.clone_from(&form.description);
            tpl.form_scope_kind.clone_from(&form.scope_kind);
            tpl.form_permissions.clone_from(&form.permissions);
            render(&tpl)
        }
        Err(crate::rbac::RbacError::InvalidRoleName { reason }) => {
            let mut tpl = RoleNewTemplate::blank(realm_name, &session, &state);
            tpl.error = Some(reason);
            tpl.form_name.clone_from(&form.name);
            tpl.form_description.clone_from(&form.description);
            tpl.form_scope_kind.clone_from(&form.scope_kind);
            tpl.form_permissions.clone_from(&form.permissions);
            render(&tpl)
        }
        Err(e) => {
            tracing::warn!(error = %e, "create_role failed");
            let mut tpl = RoleNewTemplate::blank(realm_name, &session, &state);
            tpl.error = Some("Unable to create role right now.".to_string());
            render(&tpl)
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/role_detail.html")]
struct RoleDetailTemplate {
    role: Role,
    scope: String,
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

pub async fn admin_role_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, rid)): AxumPath<(String, String)>,
) -> Response {
    let role_id = match rid.parse::<uuid::Uuid>() {
        Ok(u) => RoleId::new(u),
        Err(_) => return super::handlers_common::not_found("Role not found"),
    };
    match state.rbac.get_role(target.id(), &role_id) {
        Ok(Some(role)) => {
            let scope = match role.scope_kind {
                RoleScopeKind::Organization => "organization".to_string(),
                RoleScopeKind::Any => "any".to_string(),
                RoleScopeKind::Realm => "realm".to_string(),
            };
            render(&RoleDetailTemplate {
                role,
                scope,
                realm_name: target.0.name().to_string(),
                chrome: true,
                active: "rbac_roles",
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
        Ok(None) => super::handlers_common::not_found("Role not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_role failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/role_edit.html")]
struct RoleEditTemplate {
    role: Role,
    error: Option<String>,
    realm_name: String,
    form_name: String,
    form_description: String,
    form_scope_kind: String,
    form_permissions: String,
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

impl RoleEditTemplate {
    fn from_role(
        role: Role,
        realm_name: String,
        session: &super::auth::UiSession,
        state: &Arc<WebState>,
    ) -> Self {
        let form_permissions = role
            .permissions
            .iter()
            .map(|p| p.as_str().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let form_scope_kind = match role.scope_kind {
            RoleScopeKind::Organization => "organization".to_string(),
            RoleScopeKind::Any => "any".to_string(),
            RoleScopeKind::Realm => "realm".to_string(),
        };
        let form_name = role.name.clone();
        let form_description = role.description.clone().unwrap_or_default();
        Self {
            role,
            error: None,
            realm_name,
            form_name,
            form_description,
            form_scope_kind,
            form_permissions,
            chrome: true,
            active: "rbac_roles",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }
    }
}

pub async fn admin_role_edit_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, rid)): AxumPath<(String, String)>,
) -> Response {
    let role_id = match rid.parse::<uuid::Uuid>() {
        Ok(u) => RoleId::new(u),
        Err(_) => return super::handlers_common::not_found("Role not found"),
    };
    match state.rbac.get_role(target.id(), &role_id) {
        Ok(Some(role)) => render(&RoleEditTemplate::from_role(
            role,
            target.0.name().to_string(),
            &session,
            &state,
        )),
        Ok(None) => super::handlers_common::not_found("Role not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_role failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RoleEditForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub scope_kind: String,
    #[serde(default)]
    pub permissions: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_role_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, rid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<RoleEditForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let role_id = match rid.parse::<uuid::Uuid>() {
        Ok(u) => RoleId::new(u),
        Err(_) => return super::handlers_common::not_found("Role not found"),
    };

    let realm_name = target.0.name().to_string();

    let permissions = match parse_permissions_field(&form.permissions) {
        Ok(p) => p,
        Err(msg) => {
            return match state.rbac.get_role(target.id(), &role_id) {
                Ok(Some(role)) => {
                    let mut tpl = RoleEditTemplate::from_role(role, realm_name, &session, &state);
                    tpl.error = Some(msg);
                    tpl.form_name.clone_from(&form.name);
                    tpl.form_description.clone_from(&form.description);
                    tpl.form_scope_kind.clone_from(&form.scope_kind);
                    tpl.form_permissions.clone_from(&form.permissions);
                    render(&tpl)
                }
                _ => super::handlers_common::server_error(),
            };
        }
    };

    let removal = crate::rbac::AccessRemoval::RolePermissions(role_id.clone(), permissions.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    let req = UpdateRoleRequest {
        name: if form.name.is_empty() {
            None
        } else {
            Some(form.name.clone())
        },
        description: Some(if form.description.is_empty() {
            None
        } else {
            Some(form.description.clone())
        }),
        permissions: Some(permissions),
        parent_roles: None,
        scope_kind: Some(parse_scope_kind(&form.scope_kind)),
        status: None,
    };

    match state.rbac.update_role(target.id(), &role_id, &req) {
        Ok(role) => {
            super::record_change(
                &state,
                &session,
                target.id(),
                crate::audit::AuditAction::RoleUpdated,
                ("role", role_id.as_uuid()),
                &serde_json::json!({ "name": role.name, "permissions": role.permissions }),
            );
            Redirect::to(&format!(
                "/ui/admin/realms/{}/rbac/roles/{}",
                realm_name,
                role_id.as_uuid(),
            ))
            .into_response()
        }
        Err(crate::rbac::RbacError::RoleNotFound) => {
            super::handlers_common::not_found("Role not found")
        }
        Err(
            e @ (crate::rbac::RbacError::DuplicateRoleName
            | crate::rbac::RbacError::YamlManaged { .. }),
        ) => {
            let message = match e {
                crate::rbac::RbacError::DuplicateRoleName => {
                    "A role with that name already exists in this realm.".to_string()
                }
                other => other.to_string(),
            };
            match state.rbac.get_role(target.id(), &role_id) {
                Ok(Some(role)) => {
                    let mut tpl = RoleEditTemplate::from_role(role, realm_name, &session, &state);
                    tpl.error = Some(message);
                    tpl.form_name.clone_from(&form.name);
                    tpl.form_description.clone_from(&form.description);
                    tpl.form_scope_kind.clone_from(&form.scope_kind);
                    tpl.form_permissions.clone_from(&form.permissions);
                    render(&tpl)
                }
                _ => super::handlers_common::server_error(),
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_role failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_role_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, rid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let role_id = match rid.parse::<uuid::Uuid>() {
        Ok(u) => RoleId::new(u),
        Err(_) => return super::handlers_common::not_found("Role not found"),
    };

    let realm_name = target.0.name().to_string();

    let removal = crate::rbac::AccessRemoval::Role(role_id.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
    match state.rbac.delete_role(target.id(), &role_id, true) {
        Ok(()) => {
            super::record_change(
                &state,
                &session,
                target.id(),
                crate::audit::AuditAction::RoleDeleted,
                ("role", role_id.as_uuid()),
                &serde_json::json!({}),
            );
            Redirect::to(&format!("/ui/admin/realms/{realm_name}/rbac/roles")).into_response()
        }
        Err(crate::rbac::RbacError::RoleNotFound) => {
            super::handlers_common::not_found("Role not found")
        }
        Err(e @ crate::rbac::RbacError::YamlManaged { .. }) => {
            super::templates::redirect_with_flash(
                &format!(
                    "/ui/admin/realms/{realm_name}/rbac/roles/{}",
                    role_id.as_uuid()
                ),
                &e.to_string(),
                "error",
                state.is_secure_request(&headers),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "delete_role failed");
            super::handlers_common::server_error()
        }
    }
}

struct RoleRow {
    id: String,
    name: String,
    scope: String,
    permissions: Vec<String>,
    description: String,
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/roles.html")]
struct RbacRolesTemplate {
    roles: Vec<RoleRow>,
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

pub async fn admin_rbac_roles(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let page = state
        .rbac
        .list_roles(target.id(), None, usize::MAX)
        .unwrap_or_default();

    let roles = page
        .items
        .into_iter()
        .map(|r| {
            let mut permissions: Vec<String> = r
                .permissions
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            permissions.sort();
            permissions.dedup();
            RoleRow {
                id: r.id.as_uuid().to_string(),
                name: r.name.clone(),
                scope: match r.scope_kind {
                    RoleScopeKind::Realm => "realm".to_string(),
                    RoleScopeKind::Organization => "organization".to_string(),
                    RoleScopeKind::Any => "any".to_string(),
                },
                permissions,
                description: r.description.clone().unwrap_or_default(),
            }
        })
        .collect();

    render(&RbacRolesTemplate {
        roles,
        realm_name: target.0.name().to_string(),
        chrome: true,
        active: "rbac_roles",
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

struct ClaimMappingRow {
    claim: String,
    source: String,
    include_in_access_token: bool,
    include_in_id_token: bool,
    include_in_userinfo: bool,
    first_party_only: bool,
    required_scopes: Vec<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/realms/claims/view.html")]
struct RealmClaimsTemplate {
    realm_name: String,
    mappings: Vec<ClaimMappingRow>,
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

fn claim_source_label(source: &ClaimSource) -> String {
    match source {
        ClaimSource::RolesFromAssignments => "roles_from_assignments".to_string(),
        ClaimSource::GroupsFromMemberships => "groups_from_memberships".to_string(),
        ClaimSource::EffectivePermissions => "effective_permissions".to_string(),
        ClaimSource::OrgContext => "org_context".to_string(),
        ClaimSource::CanonicalUserField { field } => format!("user.{field:?}").to_lowercase(),
        ClaimSource::UserAttribute { attribute } => format!("attribute:{attribute}"),
        ClaimSource::RoleSubset { prefix } => format!("role_subset:{prefix}"),
        ClaimSource::Constant { value } => format!("constant:{value}"),
        ClaimSource::Omit => "omit".to_string(),
    }
}

pub async fn admin_realm_claims(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_id = target.id().clone();

    let Ok(Some(realm)) = state.identity.get_realm(&realm_id).await else {
        return super::handlers_common::not_found_authed(&state, &session, "Realm not found.");
    };

    let mappings = state
        .config
        .as_ref()
        .and_then(|cfg| cfg.realms.as_ref())
        .and_then(|realms| realms.get(realm.name()))
        .and_then(|r| r.claims.as_ref().map(|profile| (r, profile)))
        .map(|(r, profile)| {
            let managed = r.managed_client_ids(realm.name(), &mut Vec::new());
            profile
                .mappings
                .iter()
                .filter_map(|m| m.to_domain(&managed).ok())
                .map(|m| ClaimMappingRow {
                    claim: m.claim.clone(),
                    source: claim_source_label(&m.source),
                    include_in_access_token: m.include_in_access_token,
                    include_in_id_token: m.include_in_id_token,
                    include_in_userinfo: m.include_in_userinfo,
                    first_party_only: m.first_party_only,
                    required_scopes: m.required_scopes.clone().unwrap_or_default(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    render(&RealmClaimsTemplate {
        realm_name: realm.name().to_string(),
        mappings,
        chrome: true,
        active: "realms",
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
