use super::*;

#[derive(Debug, Deserialize)]
pub struct AddMemberForm {
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_add_member(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AddMemberForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let user_id = match form.user_id.trim().parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return org_redirect_flash(
                &org_id,
                target.0.name(),
                "Invalid user selection",
                "error",
                secure,
            );
        }
    };

    let role = parse_org_role(&form.role);

    match state
        .identity_as(&session)
        .add_member(target.id(), &org_id, &user_id, role)
        .await
    {
        Ok(_) => {
            mirror_org_member_added(&state, &session, target.id(), &org_id, &user_id, role);
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Member added successfully",
                "success",
                secure,
            )
        }
        Err(IdentityError::AlreadyMember) => org_redirect_flash(
            &org_id,
            target.0.name(),
            "User is already a member",
            "error",
            secure,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "add_member failed");
            org_redirect_flash(
                &org_id,
                target.0.name(),
                &format!("The member was not added: {e}."),
                "error",
                secure,
            )
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_member_picker_rows.html")]
struct MemberPickerRowsTemplate {
    realm_name: String,
    org_id: String,
    users: Vec<User>,
    query: String,
    next_cursor: Option<String>,
    csrf: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MemberPickerParams {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub cursor: Option<String>,
}

impl MemberPickerParams {
    pub(crate) fn as_page_request(&self, per_page: u32) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        crate::core::PageRequest::new(offset, per_page)
    }
}

pub async fn admin_org_member_picker(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    Query(params): Query<MemberPickerParams>,
) -> Response {
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let query = params.q.trim().to_string();
    let (users, next_cursor) = if query.len() >= 2 {
        match state
            .identity
            .search_users(
                target.id(),
                &query,
                &params.as_page_request(20),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
        {
            Ok(r) => {
                let nc = PaginationParams::next_cursor_from(&r);
                (r.items, nc)
            }
            Err(e) => {
                tracing::warn!(error = %e, "member picker search_users failed");
                (Vec::new(), None)
            }
        }
    } else {
        match state
            .identity
            .list_users(target.id(), &params.as_page_request(20))
            .await
        {
            Ok(p) => {
                let nc = PaginationParams::next_cursor_from(&p);
                (p.items, nc)
            }
            Err(e) => {
                tracing::warn!(error = %e, "member picker list_users failed");
                (Vec::new(), None)
            }
        }
    };

    let org_id_str = org_id.as_uuid().to_string();

    render(&MemberPickerRowsTemplate {
        realm_name: target.0.name().to_string(),
        org_id: org_id_str,
        users,
        query,
        next_cursor,
        csrf: session.csrf.clone(),
    })
}

pub async fn admin_org_remove_member(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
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

    let is_htmx = is_htmx_request(&headers);

    let prior_role = state
        .identity
        .get_membership(target.id(), &org_id, &user_id)
        .await
        .ok()
        .flatten()
        .map(|m| m.role());

    match state
        .identity_as(&session)
        .remove_member(target.id(), &org_id, &user_id)
        .await
    {
        Ok(()) => {
            if let Some(role) = prior_role {
                mirror_org_member_removed(&state, &session, target.id(), &org_id, &user_id, role);
            }
            if is_htmx {
                super::templates::htmx_toast_response("Member removed", "success")
            } else {
                org_redirect_flash(
                    &org_id,
                    target.0.name(),
                    "Member removed",
                    "success",
                    secure,
                )
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "remove_member failed");
            let msg = format!("{e}");
            if is_htmx {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    return render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        &msg,
                        "error",
                    )
                    .await;
                }
                super::templates::htmx_toast_response(&msg, "error")
            } else {
                org_redirect_flash(&org_id, target.0.name(), &msg, "error", secure)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateRoleForm {
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_update_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<UpdateRoleForm>,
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

    let new_role = parse_org_role(&form.role);
    let is_htmx = is_htmx_request(&headers);
    let old_role = state
        .identity
        .get_membership(target.id(), &org_id, &user_id)
        .await
        .ok()
        .flatten()
        .map(|m| m.role());

    match state
        .identity_as(&session)
        .update_member_role(target.id(), &org_id, &user_id, new_role)
        .await
    {
        Ok(_) => {
            if let Some(old) = old_role {
                mirror_org_role_changed(
                    &state,
                    &session,
                    target.id(),
                    &org_id,
                    &user_id,
                    old,
                    new_role,
                );
            } else {
                mirror_org_member_added(&state, &session, target.id(), &org_id, &user_id, new_role);
            }
            if is_htmx {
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
                        "Role updated",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Role updated", "success")
                }
            } else {
                org_redirect_flash(&org_id, target.0.name(), "Role updated", "success", secure)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_member_role failed");
            let msg = format!("{e}");
            if is_htmx {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    return render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        &msg,
                        "error",
                    )
                    .await;
                }
                super::templates::htmx_toast_response(&msg, "error")
            } else {
                org_redirect_flash(&org_id, target.0.name(), &msg, "error", secure)
            }
        }
    }
}
