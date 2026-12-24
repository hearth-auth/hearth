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

struct InvitationsPage {
    url: String,
    secure: bool,
}

impl InvitationsPage {
    fn new(
        org_id: &OrganizationId,
        realm_name: &str,
        shown: &OrgDetailParams,
        secure: bool,
    ) -> Self {
        let url = format!(
            "/ui/admin/realms/{realm_name}/organizations/{}?tab=invitations&page={}&per_page={}",
            org_id.as_uuid(),
            shown.page.unwrap_or(1),
            shown.per_page.unwrap_or(DEFAULT_PER_PAGE),
        );
        Self { url, secure }
    }

    fn with(&self, message: &str, kind: &str) -> Response {
        super::templates::redirect_with_flash(&self.url, message, kind, self.secure)
    }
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
    Query(shown): Query<OrgDetailParams>,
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
    let back = InvitationsPage::new(&org_id, target.0.name(), &shown, secure);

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
            back.with(&msg, kind)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&form.email),
                "create_invitation failed"
            );
            back.with("Failed to create invitation", "error")
        }
    }
}

pub async fn admin_org_revoke_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
    Query(shown): Query<OrgDetailParams>,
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
    let back = InvitationsPage::new(&org_id, target.0.name(), &shown, secure);

    let invitation_id = match iid.parse::<uuid::Uuid>() {
        Ok(u) => InvitationId::new(u),
        Err(_) => return super::handlers_common::not_found("Invitation not found"),
    };

    match state
        .identity_as(&session)
        .revoke_invitation(target.id(), &invitation_id)
        .await
    {
        Ok(()) => back.with("Invitation revoked", "success"),
        Err(e) => {
            tracing::warn!(error = %e, "revoke_invitation failed");
            back.with("The invitation could not be revoked", "error")
        }
    }
}

pub async fn admin_org_resend_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
    Query(shown): Query<OrgDetailParams>,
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
    let back = InvitationsPage::new(&org_id, target.0.name(), &shown, secure);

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
            return back.with("Failed to load invitation", "error");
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
            back.with(&msg, kind)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&email),
                "resend create_invitation failed"
            );
            back.with("Failed to resend invitation", "error")
        }
    }
}
