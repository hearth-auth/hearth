use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use super::super::templates::{render, Flash};
use super::super::WebState;

#[derive(Template)]
#[template(path = "ui/dashboard.html")]
struct DashboardTemplate {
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
    config_warnings: Vec<crate::config::EnvVarWarning>,
    orphaned_realms: Vec<crate::config::reconcile::OrphanRecord>,
    user_count: usize,
    realm_count: usize,
    app_count: usize,
    org_count: usize,
    greeting_name: String,
    offer_setup: bool,
}

pub async fn dashboard(
    State(state): State<Arc<WebState>>,
    session: super::auth::UiSession,
) -> Response {
    let is_admin = is_admin(&state, &session);
    let config_warnings = if is_admin {
        state.config_warnings.clone()
    } else {
        Vec::new()
    };

    let (user_count, realm_count, app_count, org_count) = if is_admin {
        let probe = crate::core::PageRequest::new(0, 1);
        let realm_count = state
            .identity
            .list_realms(&probe)
            .await
            .map_or(0, |p| usize::try_from(p.total).unwrap_or(usize::MAX));

        let system_id = crate::identity::keys::system_realm_id();
        let mut user_count = 0usize;
        let mut app_count = 0usize;
        let mut org_count = 0usize;

        user_count += state
            .identity
            .list_users(&system_id, &probe)
            .await
            .map_or(0, |p| usize::try_from(p.total).unwrap_or(usize::MAX));

        if let Ok(realms_page) = state
            .identity
            .list_realms(&crate::core::PageRequest::new(
                0,
                crate::core::MAX_PAGE_LIMIT,
            ))
            .await
        {
            for realm in realms_page.items {
                user_count += state
                    .identity
                    .list_users(realm.id(), &probe)
                    .await
                    .map_or(0, |p| usize::try_from(p.total).unwrap_or(usize::MAX));
                app_count += state
                    .identity
                    .list_clients(realm.id(), &probe)
                    .await
                    .map_or(0, |p| usize::try_from(p.total).unwrap_or(usize::MAX));
                org_count += state
                    .identity
                    .list_organizations(realm.id(), &probe)
                    .await
                    .map_or(0, |p| usize::try_from(p.total).unwrap_or(usize::MAX));
            }
        }

        (user_count, realm_count, app_count, org_count)
    } else {
        (0, 0, 0, 0)
    };

    let greeting_name = greeting_name_for(&session);

    render(&DashboardTemplate {
        chrome: true,
        active: "dashboard",
        user_email: Some(session.user_email.clone()),
        is_admin,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        config_warnings,
        orphaned_realms: if is_admin {
            state.orphaned_realms.clone()
        } else {
            Vec::new()
        },
        user_count,
        realm_count,
        app_count,
        org_count,
        greeting_name,
        offer_setup: is_admin && state.onboarding.is_wizard_needed().unwrap_or(false),
    })
}

fn greeting_name_for(session: &super::auth::UiSession) -> String {
    let display = session.user_display_name.trim();
    if !display.is_empty() && display != session.user_email {
        return display.to_string();
    }
    session
        .user_email
        .split_once('@')
        .map(|(local, _)| local)
        .filter(|s| !s.is_empty())
        .unwrap_or(&session.user_email)
        .to_string()
}

pub(crate) fn is_admin(state: &WebState, session: &super::auth::UiSession) -> bool {
    session.realm_id == crate::identity::keys::system_realm_id()
        && crate::protocol::admin_auth::holds_admin(
            state.rbac.as_ref(),
            &session.realm_id,
            &session.user_id,
        )
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn logout_submit(
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    session: super::auth::UiSession,
    Form(form): Form<LogoutForm>,
) -> Response {
    if let Err(resp) = super::auth::verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let secure = state.is_secure_request(&headers);

    let redirect_realm: Option<String> =
        if session.realm_id == crate::identity::keys::system_realm_id() {
            Some(super::auth::SYSTEM_REALM_SENTINEL.to_string())
        } else {
            state
                .identity
                .get_realm(&session.realm_id)
                .await
                .ok()
                .flatten()
                .map(|r| r.name().to_string())
        };

    let frames = match state
        .identity
        .sign_out(&session.realm_id, &session.session_id)
        .await
    {
        Ok(frames) => frames,
        Err(e) => {
            tracing::warn!(error = %e, "logout: sign_out failed");
            return super::handlers_common::lookup_failed(&e);
        }
    };

    let login_url = super::auth::login_url_for_realm(redirect_realm.as_deref());
    let mut response = if frames.is_empty() {
        Redirect::to(&login_url).into_response()
    } else {
        crate::protocol::web::signed_out_page::front_channel_page(&frames, Some(&login_url))
    };
    for cookie in super::auth::clearing_cookies(secure) {
        append_cookie(&mut response, &cookie);
    }
    if let Some(ref name) = redirect_realm {
        append_cookie(&mut response, &super::auth::last_realm_cookie(name, secure));
    }
    response
}

pub(in crate::protocol::web) fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(v) = header::HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
}
