use std::sync::Arc;

use axum::http::HeaderMap;
use axum::response::Response;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token::RaClaims;
use crate::identity::{CleartextPassword, RequiredAction};

use super::super::handlers_common;
use super::super::WebState;
use super::clear_persisted_action;
use super::{render_update_password_form, UpdatePasswordForm};

pub(super) async fn asks_for_the_current_password(
    state: &Arc<WebState>,
    headers: &HeaderMap,
) -> bool {
    let Ok((realm, claims)) = super::validated_ra_session(state, headers).await else {
        return true;
    };
    let Ok(user_id) = super::ra_claims_user_id(&claims) else {
        return true;
    };
    state
        .identity
        .has_password_credential(&realm, &user_id)
        .await
        .unwrap_or(true)
}

pub(super) async fn change_required_password(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    token: &str,
    claims: &RaClaims,
    form: &UpdatePasswordForm,
    has_password: bool,
    csrf_echo: Option<String>,
) -> Result<uuid::Uuid, Response> {
    if has_password && *form.current_password == *form.new_password {
        return Err(render_update_password_form(
            state,
            Some("Choose a password that is different from your current one."),
            has_password,
            csrf_echo,
        ));
    }
    let current = CleartextPassword::new(form.current_password.as_bytes().to_vec());
    let new_pw = CleartextPassword::new(form.new_password.as_bytes().to_vec());
    let identity = state.identity.clone();
    let realm_for_kdf = realm.clone();
    let user_for_kdf = user_id.clone();
    let ra_session_token = token.to_owned();
    let ra_expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
    let change_result = match crate::identity::gate_for_realm(realm)
        .admitted(identity.complete_required_password_update(
            &realm_for_kdf,
            &user_for_kdf,
            &ra_session_token,
            ra_expires_at,
            claims.access_generation,
            current,
            new_pw,
        ))
        .await
    {
        Ok(r) => r,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return Err(super::super::handlers::kdf_shed_html_response(
                state,
                retry_after,
                Some("/required-action/UPDATE_PASSWORD".to_string()),
            ));
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "update_password_submit: KDF task panicked");
            return Err(render_update_password_form(
                state,
                Some("Unable to update password. Please try again."),
                has_password,
                csrf_echo,
            ));
        }
    };

    match change_result {
        Ok(access_generation) => Ok(access_generation),
        Err(IdentityError::InvalidToken) => Err(handlers_common::bad_request(
            "This required-action session was already used. Sign in again.",
        )),
        Err(IdentityError::InvalidCredential { .. }) => Err(render_update_password_form(
            state,
            Some("Current password is incorrect."),
            has_password,
            csrf_echo,
        )),
        Err(IdentityError::InvalidInput { reason }) => Err(render_update_password_form(
            state,
            Some(&reason),
            has_password,
            csrf_echo,
        )),
        Err(IdentityError::PasswordCompromised) => Err(render_update_password_form(
            state,
            Some(handlers_common::PASSWORD_LEAKED),
            has_password,
            csrf_echo,
        )),
        Err(IdentityError::PasswordReused) => Err(render_update_password_form(
            state,
            Some("That password was used recently — choose a different one."),
            has_password,
            csrf_echo,
        )),
        Err(IdentityError::KdfOverloaded { retry_after }) => {
            Err(super::super::handlers::kdf_shed_html_response(
                state,
                retry_after,
                Some("/required-action/UPDATE_PASSWORD".to_string()),
            ))
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_password_submit: change_password failed");
            Err(render_update_password_form(
                state,
                Some("Unable to update password. Please try again."),
                has_password,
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
    let cleared =
        clear_persisted_action(state, realm, user_id, RequiredAction::UpdatePassword).await;

    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm,
        user_id,
        crate::identity::email::SignInChange::Password,
    )
    .await;
    if !cleared {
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
                &serde_json::json!({ "action_type": "UPDATE_PASSWORD" }),
            )),
        },
    );
}
