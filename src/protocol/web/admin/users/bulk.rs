use super::{
    deliver_password_email, Arc, IntoResponse, RealmId, Redirect, Response, UpdateUserRequest,
    UserStatus, WebState,
};

pub(super) async fn bulk_deactivate_users(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user_ids: &[crate::core::UserId],
) -> Response {
    let req = UpdateUserRequest {
        email: None,
        display_name: None,
        first_name: None,
        last_name: None,
        attributes: None,
        status: Some(UserStatus::Disabled),
        add_required_actions: Vec::new(),
        remove_required_actions: Vec::new(),
        email_otp_enabled: None,
    };
    let identity = state.identity_as(session);
    let operators = state.operators(&identity, realm_id, session);
    for uid in user_ids {
        if let Err(e) = operators.update_user(uid, &req).await {
            tracing::warn!(error = %e, user_id = %uid.as_uuid(), "bulk deactivate failed");
        }
    }
    Redirect::to(&format!(
        "/ui/admin/realms/{realm_name}/users?flash=bulk_deactivated"
    ))
    .into_response()
}

pub(super) async fn bulk_send_invites(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user_ids: &[crate::core::UserId],
) -> Response {
    let mut failed = 0usize;
    for uid in user_ids {
        match state.identity.get_user(realm_id, uid) {
            Ok(Some(user)) => {
                if let Err(reason) =
                    deliver_password_email(state, session, realm_id, user.id()).await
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

pub(super) fn bulk_assign_role(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user_ids: &[crate::core::UserId],
    role_id: &str,
) -> Response {
    let Ok(role_uuid) = role_id.parse::<uuid::Uuid>() else {
        return Redirect::to(&format!(
            "/ui/admin/realms/{realm_name}/users?flash=invalid_role"
        ))
        .into_response();
    };
    let role_id = crate::rbac::RoleId::new(role_uuid);
    for uid in user_ids {
        let req = crate::rbac::AssignRoleRequest {
            subject: crate::rbac::Subject::User(uid.clone()),
            role_id: role_id.clone(),
            scope: crate::rbac::Scope::Realm,
            assigned_by: Some(session.user_id.clone()),
        };
        match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), realm_id, &req) {
            Ok(_) => super::audit_role_event(
                state,
                session,
                realm_id,
                uid,
                true,
                "realm",
                &realm_id.as_uuid().to_string(),
                &role_id.as_uuid().to_string(),
            ),
            Err(e) => {
                tracing::warn!(error = %e, user_id = %uid.as_uuid(), "bulk assign_role failed");
            }
        }
    }
    Redirect::to(&format!(
        "/ui/admin/realms/{realm_name}/users?flash=bulk_role_assigned"
    ))
    .into_response()
}
