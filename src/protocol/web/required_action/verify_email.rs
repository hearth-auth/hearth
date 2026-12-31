use std::sync::Arc;

use askama::Template;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::{IdentityError, RequiredAction, User};

use super::super::templates::render;
use super::super::WebState;
use super::super::{auth, link_token};
use super::clear_persisted_action;

#[derive(Template)]
#[template(path = "ui/required_action/verify_email.html")]
struct VerifyEmailPageTemplate {
    user_email: Option<String>,
    notice: Option<&'static str>,
    chrome: bool,
    active: &'static str,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub(super) async fn auto_clear_verified_email(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) {
    if !clear_persisted_action(state, realm, user_id, RequiredAction::VerifyEmail).await {
        return;
    }

    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user_id.as_uuid().to_string(),
            action: AuditAction::RequiredActionAutoCleared,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": "VERIFY_EMAIL",
                "reason": "email_already_verified"
            }))),
        },
    );
}

pub(super) async fn send_verification_link(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user: &User,
    asked: bool,
) -> Result<(), IdentityError> {
    let link = state
        .identity
        .request_verification_link(realm_id, user.id(), asked)
        .await?;
    let realm = state.identity.get_realm(realm_id).await?;
    if let (Some(token), Some(realm)) = (link, realm) {
        super::super::handlers::send_verification_email_off_path(
            state,
            &realm,
            user.email().to_string(),
            &format!("{token}&realm={}", realm_id.as_uuid()),
            "/required-action/VERIFY_EMAIL/confirm",
        );
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct LinkRealm {
    realm: Option<String>,
}

pub(super) async fn page_for_any_browser(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    link: &LinkRealm,
) -> Option<Response> {
    let token = link_token::read(headers)?;
    let realm = auth::last_realm_value(
        &state.identity,
        &RealmId::new(link.realm.as_ref()?.parse().ok()?),
    )
    .await;
    let sign_in = auth::login_url_for_realm(Some(&realm));
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &token)
        .finish();
    let page = format!(
        "{}/verify-email?{query}",
        sign_in.trim_end_matches("/login")
    );
    Some(link_token::mark_spent(Redirect::to(&page).into_response()))
}

pub(super) fn render_verify_email_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    user: &User,
    notice: Option<&'static str>,
) -> Response {
    let tmpl = VerifyEmailPageTemplate {
        user_email: Some(user.email().to_string()),
        notice,
        chrome: false,
        active: "",
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: super::ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

pub(super) async fn record_email_verified(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) {
    if !clear_persisted_action(state, realm, user_id, RequiredAction::VerifyEmail).await {
        return;
    }

    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user_id.as_uuid().to_string(),
            action: AuditAction::RequiredActionCompleted,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "action_type": "VERIFY_EMAIL" }),
            )),
        },
    );
}
