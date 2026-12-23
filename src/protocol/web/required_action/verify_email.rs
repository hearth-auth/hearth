use std::sync::Arc;

use askama::Template;
use axum::response::Response;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::{RequiredAction, UpdateUserRequest, User};

use super::super::templates::render;
use super::super::WebState;
use super::percent_encode_string;

#[derive(Template)]
#[template(path = "ui/required_action/verify_email.html")]
struct VerifyEmailPageTemplate {
    user_email: Option<String>,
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
    user: &User,
) {
    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                required_actions: Some(
                    user.required_actions()
                        .iter()
                        .filter(|&&a| a != RequiredAction::VerifyEmail)
                        .copied()
                        .collect(),
                ),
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
    realm: &RealmId,
    user_id: &UserId,
    user: &User,
) {
    match state
        .identity
        .issue_email_verification_token(realm, user_id)
        .await
    {
        Ok(verify_token) => {
            if let Some(email_svc) = state.email.as_ref() {
                let base = state
                    .config
                    .as_ref()
                    .and_then(|c| c.onboarding.base_url.as_deref())
                    .unwrap_or("http://localhost")
                    .trim_end_matches('/');
                let verify_url = format!(
                    "{base}/required-action/VERIFY_EMAIL/confirm?token={}",
                    percent_encode_string(&verify_token)
                );
                let realm = state.identity.get_realm(realm).await.ok().flatten();
                let config = realm.as_ref().map(crate::identity::Realm::config);
                if let Err(e) = email_svc.send_verification_email(
                    user.email(),
                    &verify_url,
                    config.and_then(|c| c.email_branding.as_ref()),
                    config.and_then(|c| c.email_templates.get("verification")),
                ) {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        "verify_email_page: failed to send verification email"
                    );
                }
            } else {
                tracing::warn!("verify_email_page: no email transport configured");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "verify_email_page: issue_email_verification_token failed");
        }
    }
}

pub(super) fn render_verify_email_page(state: &Arc<WebState>, user: &User) -> Response {
    let tmpl = VerifyEmailPageTemplate {
        user_email: Some(user.email().to_string()),
        chrome: false,
        active: "",
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: None,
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
    if let Ok(Some(user)) = state.identity.get_user(realm, user_id) {
        let updated: Vec<RequiredAction> = user
            .required_actions()
            .iter()
            .filter(|&&a| a != RequiredAction::VerifyEmail)
            .copied()
            .collect();
        if let Err(e) = state
            .identity
            .update_user(
                realm,
                user_id,
                &UpdateUserRequest {
                    required_actions: Some(updated),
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
