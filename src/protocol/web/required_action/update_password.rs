use std::sync::Arc;

use axum::http::HeaderMap;
use axum::response::Response;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token::RaClaims;
use crate::identity::{CleartextPassword, RequiredAction, UpdateUserRequest};

use super::super::handlers_common;
use super::super::WebState;
use super::{render_update_password_form, UpdatePasswordForm};

pub(super) async fn change_required_password(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm: &RealmId,
    user_id: &UserId,
    token: &str,
    claims: &RaClaims,
    form: &UpdatePasswordForm,
    csrf_echo: Option<String>,
) -> Result<(), Response> {
    let current = CleartextPassword::new(form.current_password.as_bytes().to_vec());
    let new_pw = CleartextPassword::new(form.new_password.as_bytes().to_vec());
    let identity = state.identity.clone();
    let realm_for_kdf = realm.clone();
    let user_for_kdf = user_id.clone();
    let ra_session_token = token.to_owned();
    let ra_expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
    let change_result = match crate::identity::gate()
        .admitted(identity.complete_required_password_update(
            &realm_for_kdf,
            &user_for_kdf,
            &ra_session_token,
            ra_expires_at,
            current,
            new_pw,
        ))
        .await
    {
        Ok(r) => r,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return Err(super::super::handlers::kdf_shed_html_response(
                state,
                headers,
                retry_after,
                None,
                None,
                None,
            ));
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "update_password_submit: KDF task panicked");
            return Err(render_update_password_form(
                state,
                Some("Unable to update password. Please try again."),
                csrf_echo,
            ));
        }
    };

    match change_result {
        Ok(()) => Ok(()),
        Err(IdentityError::InvalidToken) => Err(handlers_common::bad_request(
            "This required-action session was already used. Sign in again.",
        )),
        Err(IdentityError::InvalidCredential { .. }) => Err(render_update_password_form(
            state,
            Some("Current password is incorrect."),
            csrf_echo,
        )),
        Err(IdentityError::InvalidInput { reason }) => {
            Err(render_update_password_form(state, Some(&reason), csrf_echo))
        }
        Err(IdentityError::PasswordReused) => Err(render_update_password_form(
            state,
            Some("That password was used recently — choose a different one."),
            csrf_echo,
        )),
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            Err(super::super::handlers::kdf_shed_html_response(
                state,
                headers,
                retry_after,
                None,
                None,
                None,
            ))
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_password_submit: change_password failed");
            Err(render_update_password_form(
                state,
                Some("Unable to update password. Please try again."),
                csrf_echo,
            ))
        }
    }
}

pub(super) async fn record_password_updated(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) {
    if let Ok(Some(user)) = state.identity.get_user(realm, user_id) {
        let updated_actions: Vec<RequiredAction> = user
            .required_actions()
            .iter()
            .filter(|&&a| a != RequiredAction::UpdatePassword)
            .copied()
            .collect();
        if let Err(e) = state
            .identity
            .update_user(
                realm,
                user_id,
                &UpdateUserRequest {
                    required_actions: Some(updated_actions),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "update_password_submit: failed to clear UPDATE_PASSWORD from user record"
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
            &serde_json::json!({ "action_type": "UPDATE_PASSWORD" }),
        )),
    }) {
        tracing::warn!(error = %e, "update_password_submit: audit append failed");
    }
}
