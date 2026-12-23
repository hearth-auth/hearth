use super::*;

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
        .and_then(|r| {
            r.config()
                .password_policy
                .as_ref()
                .map(build_password_policy_hint)
        })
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

fn build_password_policy_hint(p: &crate::identity::PasswordPolicy) -> String {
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
            .map_err(axum::response::IntoResponse::into_response)?;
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

fn user_create_attr_fields(
    realm: &Realm,
    form_attributes: &[(String, String)],
) -> Vec<(crate::identity::AttributeDefinition, String)> {
    realm
        .config()
        .attribute_definitions
        .as_ref()
        .map(|d| d.users.clone())
        .unwrap_or_default()
        .into_iter()
        .map(|def| {
            let val = form_attributes
                .iter()
                .find(|(k, _)| k == &def.key)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            (def, val)
        })
        .collect()
}

pub(super) fn user_create_overloaded_page(mut page: Response, retry_after_secs: u64) -> Response {
    *page.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    page.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(retry_after_secs),
    );
    page
}

fn user_create_error_message(error: IdentityError) -> String {
    match error {
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            "A user with that email already exists.".to_string()
        }
        IdentityError::InvalidInput { reason } | IdentityError::InvalidAttribute { reason } => {
            reason
        }
        e => {
            tracing::warn!(error = %e, "create_user failed");
            format!("Unable to create user: {e}")
        }
    }
}

async fn finish_user_create(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target: &TargetRealm,
    user: &User,
    password: &FormSecret,
    is_system: bool,
    render_error: &impl Fn(String) -> Response,
) -> Response {
    let pw = CleartextPassword::new(password.as_bytes().to_vec());
    if let Err(e) = state
        .identity_as(session)
        .set_password(target.id(), user.id(), pw)
        .await
    {
        tracing::warn!(error = %e, "set initial password after create_user failed");
        let _ = state
            .identity_as(session)
            .delete_user(target.id(), user.id())
            .await;
        return render_error(format!("Password error: {e}"));
    }

    let _ = state
        .identity_as(session)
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
        match set_user_admin(state, session, target.id(), user.id(), true) {
            Ok(()) => super::audit_role_event(
                state,
                session,
                target.id(),
                user.id(),
                true,
                "hearth",
                "admin",
                "admin",
            ),
            Err(e) => {
                tracing::warn!(error = %e, "failed to assign realm.admin to new admin user");
            }
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/users/{}",
        target.0.name(),
        user.id().as_uuid()
    ))
    .into_response()
}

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
        .as_ref()
        .map(build_password_policy_hint)
        .unwrap_or_default();

    let form_attributes: Vec<(String, String)> = form
        .attr_keys
        .iter()
        .zip(form.attr_vals.iter())
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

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

    let attr_fields = user_create_attr_fields(&target.0, &form_attributes);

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
            let page = render_error(format!(
                "The server is busy creating other users. Try again in {secs} s."
            ));
            return user_create_overloaded_page(page, secs);
        }
        Err(e) => {
            tracing::warn!(error = %e, "user-create admission failed");
            return render_error("Unable to create user. Try again.".to_string());
        }
    };

    let is_system = crate::identity::keys::is_system_realm(target.id());
    let create_result = if is_system {
        state.identity_as(&session).create_admin_user(&req).await
    } else {
        state
            .identity_as(&session)
            .create_user(target.id(), &req)
            .await
    };

    match create_result {
        Ok(user) => {
            finish_user_create(
                &state,
                &session,
                &target,
                &user,
                &form.password,
                is_system,
                &render_error,
            )
            .await
        }
        Err(e) => render_error(user_create_error_message(e)),
    }
}
