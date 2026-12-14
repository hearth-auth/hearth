use askama::Template;
use axum::http::StatusCode;
use axum::response::Response;

use crate::identity::Realm;

use super::super::realm_resolver::{self, Resolved};
use super::super::templates::{render_status, Flash};
use super::super::WebState;

pub(in crate::protocol::web) fn not_found_response(body: &str) -> Response {
    let tmpl = crate::protocol::web::handlers_common::NotFoundTemplate::new(body.to_string());
    render_status(&tmpl, StatusCode::NOT_FOUND)
}

pub(in crate::protocol::web) fn internal_error_response() -> Response {
    let tmpl = crate::protocol::web::handlers_common::ServerErrorTemplate::new();
    render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Template)]
#[template(path = "ui/realm_required.html")]
struct RealmRequiredTemplate {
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

impl RealmRequiredTemplate {
    fn new(product_name: String, logo_url: String) -> Self {
        Self {
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Debug)]
pub(in crate::protocol::web) enum RealmSource {
    Path(Option<String>),
    Admin,
}

pub(in crate::protocol::web) async fn resolve_for_source(
    state: &WebState,
    source: RealmSource,
    is_mutation: bool,
) -> PreAuthRealm {
    match source {
        RealmSource::Path(path_realm) => {
            resolve_pre_auth_realm(state, path_realm, is_mutation).await
        }
        RealmSource::Admin => resolve_admin_realm(state).await,
    }
}

#[allow(clippy::large_enum_variant)]
pub(in crate::protocol::web) enum PreAuthRealm {
    Ok { realm: Realm, action_prefix: String },
    Handled(Response),
}

#[allow(clippy::needless_pass_by_value)]
pub(in crate::protocol::web) async fn resolve_pre_auth_realm(
    state: &WebState,
    path_realm: Option<String>,
    is_mutation: bool,
) -> PreAuthRealm {
    let path_realm_present = path_realm.is_some();
    match realm_resolver::resolve(state, path_realm.as_deref()).await {
        Resolved::Realm(realm) => {
            let action_prefix = if path_realm_present {
                format!("/ui/realms/{}", realm.name())
            } else {
                "/ui".to_string()
            };
            PreAuthRealm::Ok {
                realm,
                action_prefix,
            }
        }
        Resolved::NotFound => PreAuthRealm::Handled(not_found_response("Realm not found.")),
        Resolved::MustChoose(_realms) => {
            let _ = is_mutation;
            PreAuthRealm::Handled(realm_required_response(state))
        }
        Resolved::Storage => PreAuthRealm::Handled(internal_error_response()),
    }
}

pub(in crate::protocol::web) async fn resolve_admin_realm(state: &WebState) -> PreAuthRealm {
    let system = crate::identity::keys::system_realm_id();
    match state.identity.get_realm(&system).await {
        Ok(Some(realm)) => PreAuthRealm::Ok {
            realm,
            action_prefix: "/ui/admin".to_string(),
        },
        Ok(None) => {
            tracing::error!(
                "admin realm missing from storage — system realm seeding failed at startup"
            );
            PreAuthRealm::Handled(internal_error_response())
        }
        Err(e) => {
            tracing::error!(error = %e, "admin realm lookup failed");
            PreAuthRealm::Handled(internal_error_response())
        }
    }
}

fn realm_required_response(state: &WebState) -> Response {
    let tmpl = RealmRequiredTemplate::new(state.product_name.clone(), state.logo_url.clone());
    render_status(&tmpl, StatusCode::BAD_REQUEST)
}
