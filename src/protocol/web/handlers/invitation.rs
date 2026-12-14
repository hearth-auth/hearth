use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;

use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::realm_resolution::{resolve_pre_auth_realm, PreAuthRealm};
use super::verify_email::{render_link_confirm, LinkConfirmCopy, LinkConfirmForm};

#[derive(Template)]
#[template(path = "ui/accept_invitation.html")]
#[allow(clippy::struct_excessive_bools)]
struct AcceptInvitationTemplate {
    success: bool,
    org_name: String,
    error_message: String,
    login_url: String,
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

const INVITATION_COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Accept invitation",
    message: "Accept the invitation to join the organization.",
    button_label: "Accept invitation",
};

pub async fn accept_invitation_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    accept_invitation_impl(state, &headers, None, None).await
}

pub async fn accept_invitation_page_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    accept_invitation_impl(state, &headers, Some(realm_name), None).await
}

pub async fn accept_invitation_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    accept_invitation_impl(state, &headers, None, Some(&form)).await
}

pub async fn accept_invitation_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    accept_invitation_impl(state, &headers, Some(realm_name), Some(&form)).await
}

#[allow(clippy::needless_pass_by_value)]
async fn accept_invitation_impl(
    state: Arc<WebState>,
    headers: &HeaderMap,
    path_realm: Option<String>,
    form: Option<&LinkConfirmForm>,
) -> Response {
    let render_result = |success: bool,
                         org_name: String,
                         error_message: String,
                         login_url: String,
                         realm_theme: Option<String>| {
        render(&AcceptInvitationTemplate {
            success,
            org_name,
            error_message,
            login_url,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: realm_theme,
            inline_theme_css: state.inline_theme_css(),
        })
    };

    let (realm, action_prefix) =
        match resolve_pre_auth_realm(&state, path_realm, form.is_some()).await {
            PreAuthRealm::Ok {
                realm,
                action_prefix,
            } => (realm, action_prefix),
            PreAuthRealm::Handled(resp) => return resp,
        };
    let realm_theme = state.realm_theme_url_for(realm.id());
    let login_url = format!("{action_prefix}/login");

    let token = match form {
        None => link_token::read(headers),
        Some(form) => {
            link_token::confirmed_token(&state, headers, &form.link_binding, &form.csrf, true)
        }
    };
    let Some(token) = token else {
        return render_status(
            &AcceptInvitationTemplate {
                success: false,
                org_name: String::new(),
                error_message: "This invitation link is missing or invalid.".to_string(),
                login_url,
                chrome: false,
                active: "",
                user_email: None,
                is_admin: false,
                flash: None,
                csrf: None,
                narrow: true,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: realm_theme,
                inline_theme_css: state.inline_theme_css(),
            },
            StatusCode::BAD_REQUEST,
        );
    };
    if form.is_none() {
        return render_link_confirm(
            &state,
            headers,
            &token,
            INVITATION_COPY,
            format!("{action_prefix}/accept-invitation"),
            realm_theme,
            true,
        );
    }

    link_token::mark_spent(
        match state.identity.accept_invitation(realm.id(), &token).await {
            Ok(membership) => {
                let org_name = state
                    .identity
                    .get_organization(realm.id(), membership.org_id())
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| "the organization".to_string(), |o| o.name().to_string());
                render_result(true, org_name, String::new(), login_url, realm_theme)
            }
            Err(_) => render_result(
                false,
                String::new(),
                "This invitation has expired or is invalid.".to_string(),
                login_url,
                realm_theme,
            ),
        },
    )
}
