use super::*;

pub(super) async fn send_invitation_email(
    state: &Arc<WebState>,
    session: &auth::UiSession,
    realm: &Realm,
    org_id: &OrganizationId,
    email: &str,
    token: &str,
) -> InviteDelivery {
    let mut delivery = InviteDelivery::NoTransport;
    if let Some(ref email_service) = state.email {
        let org_name = state
            .identity
            .get_organization(realm.id(), org_id)
            .await
            .ok()
            .flatten()
            .map_or_else(|| "your organization".to_string(), |o| o.name().to_string());
        let accept_url = format!(
            "{}/ui/realms/{}/accept-invitation?token={token}",
            state.public_base_url(),
            realm.name()
        );
        let config = realm.config();
        if let Err(e) = email_service.send_invitation_email(
            email,
            &accept_url,
            &org_name,
            &session.user_email,
            config.email_branding.as_ref(),
            config.email_templates.get("invitation"),
        ) {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "failed to send invitation email"
            );
            delivery = InviteDelivery::TransportFailed;
        } else {
            delivery = InviteDelivery::Delivered;
        }
    }
    delivery
}

#[derive(Debug, Deserialize)]
pub struct InviteForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<InviteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let role = parse_org_role(&form.role);

    match state
        .identity_as(&session)
        .create_invitation(
            target.id(),
            &CreateInvitationRequest {
                org_id: org_id.clone(),
                email: form.email.clone(),
                role,
                invited_by: session.user_id.clone(),
            },
        )
        .await
    {
        Ok((_invitation, token)) => {
            let delivery =
                send_invitation_email(&state, &session, &target.0, &org_id, &form.email, &token)
                    .await;
            let (msg, kind) = invite_flash(&form.email, "sent", delivery);
            org_redirect_flash(&org_id, target.0.name(), &msg, kind, secure)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&form.email),
                "create_invitation failed"
            );
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to create invitation",
                "error",
                secure,
            )
        }
    }
}

pub async fn admin_org_revoke_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let invitation_id = match iid.parse::<uuid::Uuid>() {
        Ok(u) => InvitationId::new(u),
        Err(_) => return super::handlers_common::not_found("Invitation not found"),
    };

    match state
        .identity_as(&session)
        .revoke_invitation(target.id(), &invitation_id)
        .await
    {
        Ok(()) => {}
        Err(e) => {
            tracing::warn!(error = %e, "revoke_invitation failed");
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/organizations/{}",
        target.0.name(),
        org_id.as_uuid()
    ))
    .into_response()
}

pub async fn admin_org_resend_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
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

    let invitation_id = match iid.parse::<uuid::Uuid>() {
        Ok(u) => InvitationId::new(u),
        Err(_) => return super::handlers_common::not_found("Invitation not found"),
    };

    let existing = match state
        .identity
        .list_invitations(target.id(), &org_id, None, WHOLE_LIST)
        .await
    {
        Ok(page) => page
            .items
            .into_iter()
            .find(|i| i.id().as_uuid() == invitation_id.as_uuid()),
        Err(e) => {
            tracing::warn!(error = %e, "list_invitations failed during resend");
            return org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to load invitation",
                "error",
                secure,
            );
        }
    };

    let Some(existing) = existing else {
        return super::handlers_common::not_found("Invitation not found");
    };

    let email = existing.email().to_string();
    let role = existing.role();

    if let Err(e) = state
        .identity_as(&session)
        .revoke_invitation(target.id(), &invitation_id)
        .await
    {
        tracing::debug!(error = %e, "revoke_invitation during resend (non-fatal)");
    }

    match state
        .identity_as(&session)
        .create_invitation(
            target.id(),
            &CreateInvitationRequest {
                org_id: org_id.clone(),
                email: email.clone(),
                role,
                invited_by: session.user_id.clone(),
            },
        )
        .await
    {
        Ok((_invitation, token)) => {
            let delivery =
                send_invitation_email(&state, &session, &target.0, &org_id, &email, &token).await;
            let (msg, kind) = invite_flash(&email, "resent", delivery);
            org_redirect_flash(&org_id, target.0.name(), &msg, kind, secure)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&email),
                "resend create_invitation failed"
            );
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to resend invitation",
                "error",
                secure,
            )
        }
    }
}
