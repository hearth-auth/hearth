use super::*;
use crate::core::FormSecret;
use crate::protocol::web::scope_rows::{ScopeRow, ScopeTexts};

mod bulk;
mod create;
mod detail;
mod edit;
mod import;
mod list;
mod required_actions;
mod roles;
mod sessions;

pub use create::{admin_user_create_form, admin_user_create_submit, CreateUserForm};
pub use edit::{
    admin_user_delete, admin_user_edit_form, admin_user_edit_submit, DeleteUserForm, EditUserForm,
    UserOrgView,
};
pub use import::{
    admin_admin_users_import_form, admin_admin_users_import_submit,
    admin_admin_users_import_template_csv, admin_users_import_form, admin_users_import_submit,
    admin_users_import_template_csv,
};
pub use list::{
    admin_admin_user_create_alias, admin_admin_users_list, admin_users_list, UserListParams,
};
pub use required_actions::{admin_api_user_required_actions_patch, PatchRequiredActionsBody};
pub use roles::{
    admin_user_assign_role, admin_user_grant_permission, admin_user_revoke_permission,
    admin_user_unassign_role, AssignRoleForm, GrantPermissionForm, RevokePermissionForm,
    UnassignRoleForm,
};
pub use sessions::{admin_session_revoke, admin_sessions_list, SessionRow, SessionsListParams};
use sessions::{resolve_user_email, resolve_user_org_memberships};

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

pub(super) async fn deliver_password_email(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &crate::core::RealmId,
    user_id: &crate::core::UserId,
) -> Result<crate::identity::PasswordEmailKind, String> {
    use crate::protocol::password_email::{send_password_email, PasswordEmailError};

    let base = state.public_base_url();
    send_password_email(
        &state.identity_as(session),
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
struct UserDetailTemplate {
    user: User,
    realm_name: String,
    user_id: String,
    sessions: Vec<UserSessionRow>,
    mfa_enabled: bool,
    can_turn_off_email_codes: bool,
    webauthn_credentials: Vec<WebAuthnCredRow>,
    org_memberships: Vec<OrgMembershipRow>,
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

fn back_to_user(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    target: &TargetRealm,
    user_id: &str,
    message: &str,
    kind: &str,
) -> Response {
    let url = format!("/ui/admin/realms/{}/users/{user_id}", target.0.name());
    super::templates::redirect_with_flash(&url, message, kind, state.is_secure_request(headers))
}

pub async fn admin_user_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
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

    let sessions = detail::user_session_rows(&state, target.id(), &uid).await;

    let mfa_enabled = state
        .identity
        .mfa_enabled(target.id(), &uid)
        .await
        .unwrap_or(false);

    let webauthn_credentials = detail::webauthn_cred_rows(&state, target.id(), &uid).await;

    let org_memberships = detail::user_org_membership_rows(&state, target.id(), &uid).await;

    let is_user_admin = check_user_admin(&state, target.id(), &uid);
    let created_at_display = format_ts(user.created_at());
    let created_at_iso = super::super::format_ts_iso(user.created_at());
    let updated_at_display = format_ts(user.updated_at());
    let updated_at_iso = super::super::format_ts_iso(user.updated_at());

    let role_assignments = build_role_assignment_rows(&state, target.id(), &uid).await;
    let role_inherited_groups = build_role_inherited_groups(&role_assignments);

    let available_roles = assignable_roles(&state, target.id(), &AssignableIn::Either);
    let role_perms_json = detail::role_perms_json(&available_roles);

    let available_orgs = build_available_orgs(&state, target.id()).await;

    let extra_permissions = build_permission_grant_rows(&state, target.id(), &uid).await;

    let effective_permissions = detail::effective_permission_names(&state, &target.0, &uid);

    let available_permissions = detail::grantable_permissions(
        &state,
        target.id(),
        &extra_permissions,
        &effective_permissions,
    );

    let attributes = detail::user_attribute_pairs(&user);
    let can_turn_off_email_codes = !user.email_codes_off()
        && (user.email_otp_enabled() || target.0.config().asks_everyone_for_email_codes());

    let page = render(&UserDetailTemplate {
        user_id: uid.as_uuid().to_string(),
        user,
        realm_name: target.0.name().to_string(),
        sessions,
        mfa_enabled,
        can_turn_off_email_codes,
        webauthn_credentials,
        org_memberships,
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
        flash: super::templates::take_flash_cookie(&headers),
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

pub async fn admin_user_send_reset(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    htmx: super::templates::IsHtmx,
    headers: axum::http::HeaderMap,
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
    let delivery = deliver_password_email(&state, &session, target.id(), &uid).await;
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

    let (message, kind) = if delivery.is_ok() {
        ("Password email sent.", "success")
    } else {
        (
            "Password email could NOT be sent — check the email transport configuration and the \
             server log.",
            "error",
        )
    };
    back_to_user(&state, &headers, &target, &user_id, message, kind)
}

pub async fn admin_user_disable_mfa(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    match state
        .identity_as(&session)
        .disable_mfa(target.id(), &uid)
        .await
    {
        Ok(()) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                target.id(),
                &uid,
                crate::identity::email::SignInChange::TotpRemoved,
            )
            .await;
            tracing::info!(user_id = %uid, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin disabled MFA");
        }
        Err(e) => {
            tracing::warn!(error = %e, "disable_mfa failed");
            return back_to_user(
                &state,
                &headers,
                &target,
                &user_id,
                "MFA could not be disabled.",
                "error",
            );
        }
    }

    back_to_user(
        &state,
        &headers,
        &target,
        &user_id,
        "MFA has been disabled for this user.",
        "success",
    )
}

pub async fn admin_user_turn_off_email_codes(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let Ok(uid) = user_id.parse::<uuid::Uuid>().map(crate::core::UserId::new) else {
        return super::handlers_common::not_found("User not found");
    };

    let off = crate::identity::UpdateUserRequest {
        email_otp_enabled: Some(false),
        email_codes_off: Some(true),
        remove_required_actions: vec![crate::identity::RequiredAction::EnrollEmailOtp],
        ..Default::default()
    };
    if let Err(e) = state
        .identity_as(&session)
        .update_user(target.id(), &uid, &off)
        .await
    {
        tracing::warn!(error = %e, "turning e-mail codes off failed");
        return back_to_user(
            &state,
            &headers,
            &target,
            &user_id,
            "E-mail codes could not be turned off.",
            "error",
        );
    }
    detail::audit_email_codes_off(&state, &session, target.id(), &uid);
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        target.id(),
        &uid,
        crate::identity::email::SignInChange::EmailOtpRemoved,
    )
    .await;
    back_to_user(
        &state,
        &headers,
        &target,
        &user_id,
        "E-mail codes have been turned off for this user.",
        "success",
    )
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
    headers: axum::http::HeaderMap,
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
    let identity = state.identity_as(&admin_session);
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
        Err(IdentityError::MfaNotEnabled) => back_to_user(
            &state,
            &headers,
            &target,
            &user_id,
            "This user has no MFA, so there are no recovery codes to reset.",
            "error",
        ),
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            super::super::handlers::kdf_shed_html_response(
                &state,
                retry_after,
                Some(format!(
                    "/ui/admin/realms/{}/users/{user_id}",
                    target.0.name()
                )),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "admin reset_mfa_codes failed");
            back_to_user(
                &state,
                &headers,
                &target,
                &user_id,
                "The recovery codes could not be reset.",
                "error",
            )
        }
    }
}

pub async fn admin_user_revoke_session(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id, session_id)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let sid = match session_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::SessionId::new(u),
        Err(_) => return super::handlers_common::not_found("Session not found"),
    };

    match state
        .identity_as(&session)
        .revoke_session(target.id(), &sid)
        .await
    {
        Ok(()) => {
            tracing::info!(session_id = %session_id, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin revoked session");
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_session failed");
            return back_to_user(
                &state,
                &headers,
                &target,
                &user_id,
                "The session could not be revoked.",
                "error",
            );
        }
    }

    back_to_user(
        &state,
        &headers,
        &target,
        &user_id,
        "Session revoked.",
        "success",
    )
}

pub async fn admin_user_revoke_webauthn(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id, cred_id_b64)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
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
        .identity_as(&session)
        .revoke_webauthn_credential(target.id(), &uid, &cred_id_bytes)
        .await
    {
        Ok(()) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                target.id(),
                &uid,
                crate::identity::email::SignInChange::PasskeyRemoved,
            )
            .await;
            tracing::info!(user_id = %uid, admin = %crate::identity::email::mask_email_address(&session.user_email), "admin revoked WebAuthn credential");
        }
        Err(e) => {
            tracing::warn!(error = %e, "revoke_webauthn_credential failed");
            return back_to_user(
                &state,
                &headers,
                &target,
                &user_id,
                "The WebAuthn credential could not be revoked.",
                "error",
            );
        }
    }

    back_to_user(
        &state,
        &headers,
        &target,
        &user_id,
        "WebAuthn credential revoked.",
        "success",
    )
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

struct AdminConsentRow {
    client_id: String,
    client_name: String,
    client_logo_url: Option<String>,
    scopes: Vec<ScopeRow>,
    granted_at: String,
    granted_at_iso: String,
    updated_at: String,
    updated_at_iso: String,
}

#[derive(Template)]
#[template(path = "ui/admin/users/consents.html")]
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

    let texts = ScopeTexts::read(&state, target_realm.id())
        .await
        .unwrap_or_default();
    let entries = match state
        .identity
        .list_consents_by_user(target_realm.id(), &user_id)
        .await
    {
        Ok(entries) => entries,
        Err(e) => return super::handlers_common::lookup_failed(&e),
    };
    let rows = entries
        .into_iter()
        .map(|e| AdminConsentRow {
            client_id: e.record.client_id.as_uuid().to_string(),
            client_name: e.client_name,
            client_logo_url: e.client_logo_url,
            scopes: texts.consented(&e.scopes_by_resource),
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
    let mut resp = render(&tmpl);
    for row in &tmpl.consents {
        super::super::security::allow_image(&mut resp, row.client_logo_url.as_deref());
    }
    resp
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
        .identity_as(&session)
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

pub async fn admin_users_bulk_action(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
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

    let secure = state.is_secure_request(&headers);
    let list = format!("/ui/admin/realms/{realm_name}/users");
    let show = |outcome: Flash| {
        super::templates::redirect_with_flash(&list, &outcome.message, outcome.kind, secure)
    };
    if user_ids.is_empty() {
        return show(Flash::error("No users were selected."));
    }

    let outcome = match form.bulk_action.as_str() {
        "deactivate" => {
            if user_ids.iter().any(|uid| {
                crate::protocol::admin_auth::is_own_operator_account(
                    target.id(),
                    &session.user_id,
                    uid,
                )
            }) {
                return super::handlers_common::bad_request(crate::protocol::admin_auth::OWN_ADMIN);
            }
            bulk::deactivate(&state, &session, target.id(), &user_ids).await
        }
        "send_invite" => bulk::send_invites(&state, &session, target.id(), &user_ids).await,
        "assign_role" => bulk::assign_role(&state, &session, target.id(), &user_ids, &form.role_id),
        "export" => return bulk::export(&state, &session, &target.0, &user_ids).await,
        _ => Flash::error("Choose an action."),
    };
    show(outcome)
}

#[cfg(test)]
mod secret_field_tests;
