use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::identity::tool_permissions::{evaluate_tool_access, ToolAccessDecision};

use super::{auth::extract_realm_id, identity_error_to_response, AppState};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/v1/tools/invoke", post(invoke_tool))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvokeToolBody {
    tool: String,
    #[serde(default = "default_action")]
    action: String,
}

fn default_action() -> String {
    "invoke".to_string()
}

#[derive(Debug, Serialize)]
struct InvokeToolResponse {
    authorized: bool,
    agent_id: Option<String>,
}

async fn invoke_tool(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<InvokeToolBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let raw_token = match super::auth::extract_access_token(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let claims = match state
        .identity
        .validate_resource_token(&realm_id, &raw_token)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            if let Some(unavailable) = super::auth::credential_unavailable_response(&e) {
                return unavailable.into_response();
            }
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "invalid_token"})),
            )
                .into_response();
        }
    };

    if let Err(resp) =
        check_token_binding(&state, &headers, &realm_id, &claims, raw_token.as_str()).await
    {
        return resp;
    }

    let tool_groups = match state.identity.get_realm(&realm_id).await {
        Ok(Some(realm)) => realm.config().tool_groups.clone(),
        Ok(None) => {
            tracing::error!(realm_id = %realm_id, "invoke_tool: realm not found");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "realm_not_found"})),
            )
                .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, realm_id = %realm_id, "invoke_tool: failed to load realm config");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal_error"})),
            )
                .into_response();
        }
    };

    match evaluate_tool_access(&claims.permissions, &body.tool, &tool_groups) {
        ToolAccessDecision::Allow => {
            let actor = claims
                .act
                .as_ref()
                .map_or(claims.sub.as_str(), |a| a.sub.as_str());
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: claims.sub.clone(),
                    action: AuditAction::AgentToolInvocation,
                    resource_type: "tool".to_string(),
                    resource_id: format!("{}.{}", body.tool, body.action),
                    metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                        "actor": actor,
                        "on_behalf_of": claims.act.as_ref().map(|_| claims.sub.as_str()),
                        "delegation_chain": crate::identity::tokens::delegation_chain(
                            &claims.sub,
                            claims.act.as_ref(),
                        ),
                        "tool": body.tool,
                        "token_jti": claims.jti,
                        "dpop_jkt": claims.cnf.as_ref().map(|c| c.jkt.as_str()),
                    }))),
                },
            );
            (
                StatusCode::OK,
                Json(InvokeToolResponse {
                    authorized: true,
                    agent_id: None,
                }),
            )
                .into_response()
        }
        ToolAccessDecision::Deny => {
            identity_error_to_response(&crate::identity::IdentityError::ToolAccessDenied {
                tool: body.tool.clone(),
            })
            .into_response()
        }
        ToolAccessDecision::RequireApproval => {
            check_capability_token(&state, &realm_id, &headers, &body, &claims.sub).await
        }
    }
}

async fn check_token_binding(
    state: &AppState,
    headers: &HeaderMap,
    realm_id: &crate::core::RealmId,
    claims: &crate::identity::TokenClaims,
    raw_token: &str,
) -> Result<(), axum::response::Response> {
    super::auth::check_token_scheme(headers, claims.cnf.is_some())
        .map_err(axum::response::IntoResponse::into_response)?;
    match &claims.cnf {
        Some(cnf) => validate_dpop_if_bound(state, headers, realm_id, &cnf.jkt, raw_token).await,
        None => Ok(()),
    }
}

async fn validate_dpop_if_bound(
    state: &AppState,
    headers: &HeaderMap,
    realm_id: &crate::core::RealmId,
    expected_jkt: &str,
    raw_token: &str,
) -> Result<(), axum::response::Response> {
    let now_secs = state.clock.now().as_secs();
    let nonce_secret = state
        .identity
        .get_realm_dpop_nonce_secret(realm_id)
        .await
        .ok();

    let proof = super::auth::dpop_proof(headers)
        .map_err(|e| identity_error_to_response(&e).into_response())?;
    let Some(proof) = proof else {
        let nonce = nonce_secret.as_ref().map_or_else(
            || state.dpop.current_nonce(now_secs),
            |s| crate::identity::dpop::current_dpop_nonce(s, now_secs),
        );
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "use_dpop_nonce",
                "error_description": "DPoP proof required for bound access token"})),
        )
            .into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(&nonce) {
            resp.headers_mut().insert("DPoP-Nonce", val);
        }
        return Err(resp);
    };

    let expected_htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}/v1/tools/invoke"),
        Err(response) => return Err(response),
    };
    let validated = crate::identity::dpop::validate_dpop_proof(
        proof,
        "POST",
        &expected_htu,
        now_secs,
        None,
        Some(raw_token),
    )
    .map_err(|e| identity_error_to_response(&e).into_response())?;

    if let Some(presented_nonce) = validated.nonce.as_deref() {
        let valid = nonce_secret.map_or_else(
            || state.dpop.is_valid_nonce(presented_nonce, now_secs),
            |s| crate::identity::dpop::is_valid_dpop_nonce(&s, presented_nonce, now_secs),
        );
        if !valid {
            return Err(identity_error_to_response(
                &crate::identity::IdentityError::DPopNonceInvalid,
            )
            .into_response());
        }
    }

    if validated.jkt != expected_jkt {
        return Err(identity_error_to_response(
            &crate::identity::IdentityError::DPopBindingMismatch,
        )
        .into_response());
    }

    state
        .identity
        .check_and_record_dpop_jti(realm_id, &validated.jti, now_secs)
        .await
        .map_err(|e| identity_error_to_response(&e).into_response())?;

    Ok(())
}

async fn check_capability_token(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    headers: &HeaderMap,
    body: &InvokeToolBody,
    caller_sub: &str,
) -> axum::response::Response {
    let Some(cap_token) = headers
        .get("x-capability-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return identity_error_to_response(&crate::identity::IdentityError::ToolApprovalRequired {
            tool: body.tool.clone(),
        })
        .into_response();
    };

    let tool = body.tool.clone();
    let action = body.action.clone();
    let sub = caller_sub.to_string();
    let identity = Arc::clone(state);
    let realm_id_c = realm_id.clone();
    let result = identity
        .identity
        .validate_capability_token(&realm_id_c, &cap_token, &tool, &action, &sub)
        .await;

    match result {
        Ok(agent_id) => (
            StatusCode::OK,
            Json(InvokeToolResponse {
                authorized: true,
                agent_id: Some(agent_id.to_string()),
            }),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
