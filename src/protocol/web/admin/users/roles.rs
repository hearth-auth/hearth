use super::*;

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
        .map(|r| {
            r.permissions
                .into_iter()
                .map(crate::rbac::Permission::into_string)
                .collect()
        })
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
    match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), target.id(), &req) {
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
    let removal = crate::rbac::AccessRemoval::Assignment(aid.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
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
    let removal =
        crate::rbac::AccessRemoval::Permission(uid.clone(), permission.clone(), scope.clone());
    if let Err(refusal) = refuse_own_admin_loss(&state, &session, target.id(), &removal, &headers) {
        return refusal;
    }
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
