use std::sync::Arc;

use askama::Template;
use axum::http::HeaderMap;
use axum::response::Response;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::{IdentityError, RequiredAction, UpdateUserRequest, User};

use super::super::templates::render;
use super::super::WebState;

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
    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                remove_required_actions: vec![RequiredAction::VerifyEmail],
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(
            error = %e,
            "verify_email_page: auto-clear failed to update required_actions"
        );
    }

    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionAutoCleared,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "action_type": "VERIFY_EMAIL",
            "reason": "email_already_verified"
        }))),
    }) {
        tracing::warn!(error = %e, "verify_email_page: auto-clear audit append failed");
    }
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
            &token,
            "/required-action/VERIFY_EMAIL/confirm",
        );
    }
    Ok(())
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
    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                remove_required_actions: vec![RequiredAction::VerifyEmail],
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(
            error = %e,
            "verify_email_confirm: failed to clear VERIFY_EMAIL from user record"
        );
    }

    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "VERIFY_EMAIL" }),
        )),
    }) {
        tracing::warn!(error = %e, "verify_email_confirm: audit append failed");
    }
}
