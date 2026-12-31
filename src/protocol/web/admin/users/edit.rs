use std::time::Duration;

use super::*;

#[derive(Template)]
#[template(path = "ui/admin/users/edit.html")]
struct UserEditTemplate {
    user: User,
    realm_name: String,
    opened: String,
    error: Option<String>,
    form_email: String,
    form_display_name: String,
    form_first_name: String,
    form_last_name: String,
    form_status: String,
    sign_in: SignInHint,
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

#[derive(Clone, Copy, Default)]
struct SignInHint {
    unproven: bool,
    may_set_password: bool,
}

async fn sign_in_hint(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
) -> Result<SignInHint, IdentityError> {
    let unproven = !state
        .identity
        .unproven_sign_in_methods(realm_id, uid)
        .await?
        .is_empty();
    let none = state
        .identity
        .sign_in_methods(realm_id, uid)
        .await?
        .is_empty();
    Ok(SignInHint {
        unproven,
        may_set_password: unproven || none,
    })
}

async fn sign_in_hint_or_none(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
) -> SignInHint {
    sign_in_hint(state, realm_id, uid)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "looking up the user's sign-in methods failed");
            SignInHint::default()
        })
}

fn user_version(user: &User, is_user_admin: bool) -> String {
    super::handlers_common::version_of(&(
        user.email(),
        user.display_name(),
        user.first_name(),
        user.last_name(),
        user.status(),
        user.attributes(),
        is_user_admin,
    ))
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
            let sign_in = sign_in_hint_or_none(&state, target.id(), &uid).await;
            render(&UserEditTemplate {
                opened: user_version(&user, is_user_admin),
                sign_in,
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
    pub password: FormSecret,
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
    #[serde(default)]
    pub opened: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl EditUserForm {
    fn attributes(&self) -> std::collections::BTreeMap<String, String> {
        self.attr_keys
            .iter()
            .zip(self.attr_vals.iter())
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for EditUserForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        let admin_val = super::handlers_common::form_scalar(&p, "admin");
        Ok(Self {
            email: super::handlers_common::form_scalar(&p, "email"),
            display_name: super::handlers_common::form_scalar(&p, "display_name"),
            first_name: super::handlers_common::form_scalar(&p, "first_name"),
            last_name: super::handlers_common::form_scalar(&p, "last_name"),
            status: super::handlers_common::form_scalar(&p, "status"),
            password: FormSecret::new(super::handlers_common::form_scalar(&p, "password")),
            admin: if admin_val.is_empty() {
                None
            } else {
                Some(admin_val)
            },
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
            opened: super::handlers_common::form_scalar(&p, "opened"),
            csrf: super::handlers_common::form_scalar(&p, "_csrf"),
        })
    }
}

fn check_admin_rights_kept(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
    form: &EditUserForm,
) -> Result<(), String> {
    let stays_active = parse_user_status(&form.status).is_none_or(|s| s == UserStatus::Active);
    let own = crate::protocol::admin_auth::is_own_operator_account(realm_id, &session.user_id, uid);
    if own && (form.admin.is_none() || !stays_active) {
        return Err(crate::protocol::admin_auth::OWN_ADMIN.to_string());
    }
    if form.admin.is_none() && check_user_admin(state, realm_id, uid) {
        return check_admin_ends_with_the_role(state, realm_id, uid);
    }
    Ok(())
}

pub async fn admin_user_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    mut form: EditUserForm,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let loaded = state.identity.get_user(target.id(), &uid);
    let has_admin = check_user_admin(&state, target.id(), &uid);
    if let Err(refusal) = super::handlers_common::opened_record(
        loaded,
        |user| user_version(user, has_admin),
        &form.opened,
        "User not found",
    ) {
        return refusal;
    }

    let status = parse_user_status(&form.status);
    if let Err(reason) = check_admin_rights_kept(&state, &session, target.id(), &uid, &form) {
        return render_edit_error(&state, &session, &target.0, &uid, &reason, &form).await;
    }
    let req = UpdateUserRequest {
        email: Some(form.email.clone()),
        display_name: Some(form.display_name.clone()),
        first_name: Some(form.first_name.clone()),
        last_name: Some(form.last_name.clone()),
        status,
        attributes: Some(form.attributes()),
        add_required_actions: Vec::new(),
        remove_required_actions: Vec::new(),
        email_otp_enabled: None,
        email_codes_off: None,
    };

    let sign_in = match sign_in_hint(&state, target.id(), &uid).await {
        Ok(hint) => hint,
        Err(IdentityError::UserNotFound) => {
            return super::handlers_common::not_found("User not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "looking up the user's sign-in methods failed");
            return super::handlers_common::server_error();
        }
    };
    let still_waits = status.is_none_or(|status| status == UserStatus::PendingVerification);
    let hashes = !form.password.is_empty();
    let saved = async {
        if let Err((refusal, retry_after)) =
            check_password(&state, target.id(), &uid, &form, sign_in, still_waits).await
        {
            let page = render_edit_error(&state, &session, &target.0, &uid, &refusal, &form).await;
            return shed_after(page, retry_after);
        }
        let identity = state.identity_as(&session);
        let operators = state.operators(&identity, target.id(), &session);
        match operators.update_user(&uid, &req).await {
            Ok(updated) => {
                finish_user_edit(
                    &state,
                    &session,
                    &target.0,
                    &updated,
                    &mut form,
                    sign_in.unproven && !still_waits,
                    state.is_secure_request(&headers),
                )
                .await
            }
            Err(IdentityError::UserNotFound) => super::handlers_common::not_found("User not found"),
            Err(e @ (IdentityError::OperatorTurnTaken | IdentityError::NoLongerOperator)) => {
                let reason = e.to_string();
                render_edit_error(&state, &session, &target.0, &uid, &reason, &form).await
            }
            Err(e) => {
                let msg = edit_error_message(e);
                render_edit_error(&state, &session, &target.0, &uid, &msg, &form).await
            }
        }
    };
    if !hashes {
        return saved.await;
    }
    match crate::identity::gate_for_realm(target.id())
        .admitted(saved)
        .await
    {
        Ok(answer) => answer,
        Err(e) => {
            let reason = format!("Nothing is saved: {e}");
            let page = render_edit_error(&state, &session, &target.0, &uid, &reason, &form).await;
            shed_after(page, retry_after_of(&e.into()))
        }
    }
}

async fn finish_user_edit(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm: &Realm,
    updated: &User,
    form: &mut EditUserForm,
    removes_sign_in: bool,
    secure: bool,
) -> Response {
    let uid = updated.id();
    let want_admin = form.admin.is_some();
    let has_admin = check_user_admin(state, realm.id(), uid);
    form.opened = user_version(updated, has_admin);
    if want_admin != has_admin {
        match set_user_admin(state, session, realm.id(), uid, want_admin) {
            Ok(()) => {
                audit_role_event(
                    state,
                    session,
                    realm.id(),
                    uid,
                    want_admin,
                    "hearth",
                    "admin",
                    "admin",
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, user_id = %uid, want_admin, "admin role toggle failed");
                let reason = format!("The admin rights were not changed: {e}");
                return render_edit_error(state, session, realm, uid, &reason, form).await;
            }
        }
    }
    if !form.password.is_empty() {
        let password = CleartextPassword::new(form.password.as_bytes().to_vec());
        let set = state
            .identity_as(session)
            .set_password(realm.id(), uid, password)
            .await;
        if let Err(e) = set {
            let msg = format!("The changes are saved, but the password is not set: {e}");
            form.opened = user_version(updated, want_admin);
            let page = render_edit_error(state, session, realm, uid, &msg, form).await;
            return shed_after(page, retry_after_of(&e));
        }
    }
    let url = format!("/ui/admin/realms/{}/users/{}", realm.name(), uid.as_uuid());
    if !removes_sign_in {
        return Redirect::to(&url).into_response();
    }
    let message = if form.password.is_empty() {
        "Saved. The sign-in methods set before the address was verified are removed: send a \
         password email, or set a password under Edit."
    } else {
        "Saved. The sign-in methods set before the address was verified are removed, and the new \
         password is set."
    };
    super::templates::redirect_with_flash(&url, message, "success", secure)
}

fn edit_error_message(error: IdentityError) -> String {
    match error {
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            "A user with that email already exists.".to_string()
        }
        IdentityError::InvalidInput { reason } | IdentityError::InvalidAttribute { reason } => {
            reason
        }
        e => {
            tracing::warn!(error = %e, "update_user failed");
            "Unable to update user right now.".to_string()
        }
    }
}

async fn check_password(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
    form: &EditUserForm,
    sign_in: SignInHint,
    still_waits: bool,
) -> Result<(), (String, Option<Duration>)> {
    let refused = |reason: &str| Err((reason.to_string(), None));
    if form.password.is_empty() {
        return Ok(());
    }
    if !sign_in.may_set_password {
        return refused(
            "This user already has a password or another way to sign in. Send a password email \
             instead.",
        );
    }
    if still_waits {
        return refused("Choose another status to set a password for this user.");
    }
    let password = CleartextPassword::new(form.password.as_bytes().to_vec());
    state
        .identity
        .check_new_password(realm_id, uid, password)
        .await
        .map_err(|e| {
            let retry_after = retry_after_of(&e);
            let reason = match retry_after {
                Some(_) => format!("Nothing is saved: {e}"),
                None => format!("Nothing is saved, because the new password is refused: {e}"),
            };
            (reason, retry_after)
        })
}

fn retry_after_of(error: &IdentityError) -> Option<Duration> {
    match error {
        IdentityError::KdfOverloaded { retry_after } => Some(*retry_after),
        _ => None,
    }
}

fn shed_after(page: Response, retry_after: Option<Duration>) -> Response {
    match retry_after {
        Some(retry_after) => {
            super::create::user_create_overloaded_page(page, retry_after.as_secs().max(1))
        }
        None => page,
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

    if crate::protocol::admin_auth::is_own_operator_account(target.id(), &session.user_id, &uid) {
        return super::handlers_common::bad_request(crate::protocol::admin_auth::OWN_ADMIN);
    }

    let identity = state.identity_as(&session);
    let operators = state.operators(&identity, target.id(), &session);
    match operators.delete_user(&uid).await {
        Ok(()) => {
            Redirect::to(&format!("/ui/admin/realms/{}/users", target.0.name())).into_response()
        }
        Err(IdentityError::UserNotFound) => super::handlers_common::not_found("User not found"),
        Err(e @ (IdentityError::OperatorTurnTaken | IdentityError::NoLongerOperator)) => {
            super::handlers_common::bad_request(&e.to_string())
        }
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
            let sign_in = sign_in_hint_or_none(state, target.id(), uid).await;
            render(&UserEditTemplate {
                opened: form.opened.clone(),
                sign_in,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_shed_answers_with_503_and_retry_after() {
        let page = || StatusCode::OK.into_response();
        let shed = IdentityError::KdfOverloaded {
            retry_after: Duration::from_secs(3),
        };
        let answer = shed_after(page(), retry_after_of(&shed));
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.headers()["retry-after"], "3");

        let refused = shed_after(page(), retry_after_of(&IdentityError::PasswordReused));
        assert_eq!(refused.status(), StatusCode::OK);
    }
}
