use std::sync::Arc;

use axum::response::Response;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::ra_token::RaClaims;
use crate::identity::{RequiredAction, UpdateUserRequest};

use super::super::handlers_common;
use super::super::WebState;

pub(super) async fn record_email_otp_enrolled(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: &RaClaims,
) -> Result<(), Response> {
    let updated_actions: Vec<RequiredAction> = claims
        .pending_actions
        .iter()
        .filter(|&&a| a != RequiredAction::EnrollEmailOtp)
        .copied()
        .collect();

    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                email_otp_enabled: Some(true),
                required_actions: Some(updated_actions.clone()),
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(error = %e, "enroll_email_otp_verify_submit: update_user failed");
        return Err(handlers_common::server_error());
    }

    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        realm,
        user_id,
        crate::identity::email::SignInChange::EmailOtp,
    )
    .await;
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "ENROLL_EMAIL_OTP" }),
        )),
    }) {
        tracing::warn!(error = %e, "enroll_email_otp_verify_submit: audit append failed");
    }
    Ok(())
}
