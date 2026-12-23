use super::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRequiredActionsBody {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

fn parse_required_action_names(
    names: &[String],
) -> Result<Vec<crate::identity::RequiredAction>, Response> {
    use crate::identity::RequiredAction;

    let mut actions: Vec<RequiredAction> = Vec::new();
    for s in names {
        match serde_json::from_value::<RequiredAction>(serde_json::Value::String(s.clone())) {
            Ok(a) => actions.push(a),
            Err(_) => {
                return Err((
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({ "error": format!("unknown action type: {s}") })),
                )
                    .into_response());
            }
        }
    }
    Ok(actions)
}

fn audit_required_action_changes(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    uid: &crate::core::UserId,
    admin_id: &str,
    add_actions: &[crate::identity::RequiredAction],
    remove_actions: &[crate::identity::RequiredAction],
) {
    use crate::audit::{AuditAction, CreateAuditEvent};

    for a in add_actions {
        if let Err(e) = state.audit.append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: admin_id.to_string(),
            action: AuditAction::RequiredActionAssigned,
            resource_type: "user".to_string(),
            resource_id: uid.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                "admin_id": admin_id,
            }))),
        }) {
            tracing::warn!(error = %e, "required_action_assigned audit append failed");
        }
    }
    for a in remove_actions {
        if let Err(e) = state.audit.append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: admin_id.to_string(),
            action: AuditAction::RequiredActionRemoved,
            resource_type: "user".to_string(),
            resource_id: uid.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                "admin_id": admin_id,
            }))),
        }) {
            tracing::warn!(error = %e, "required_action_removed audit append failed");
        }
    }
}

pub async fn admin_api_user_required_actions_patch(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath((_realm_name, user_id)): AxumPath<(String, String)>,
    axum::Json(body): axum::Json<PatchRequiredActionsBody>,
) -> Response {
    use crate::identity::{RequiredAction, UpdateUserRequest};

    let uid = match user_id.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
    };

    let add_actions = match parse_required_action_names(&body.add) {
        Ok(actions) => actions,
        Err(resp) => return resp,
    };
    let remove_actions = match parse_required_action_names(&body.remove) {
        Ok(actions) => actions,
        Err(resp) => return resp,
    };

    let user = match state.identity.get_user(target.id(), &uid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "get_user failed in required_actions_patch");
            return super::handlers_common::server_error();
        }
    };

    let mut actions: Vec<RequiredAction> = user.required_actions().to_vec();
    for a in &add_actions {
        if !actions.contains(a) {
            actions.push(*a);
        }
    }
    actions.retain(|a| !remove_actions.contains(a));

    let updated = match state
        .identity_as(&session)
        .update_user(
            target.id(),
            &uid,
            &UpdateUserRequest {
                required_actions: Some(actions),
                ..Default::default()
            },
        )
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "update_user failed in required_actions_patch");
            return super::handlers_common::server_error();
        }
    };

    let admin_id = session.user_id.as_uuid().to_string();
    audit_required_action_changes(
        &state,
        target.id(),
        &uid,
        &admin_id,
        &add_actions,
        &remove_actions,
    );

    axum::Json(updated).into_response()
}
