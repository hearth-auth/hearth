use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use super::super::{
    extract_admin_auth, identity_error_to_response, require_admin_permission, AppState,
};
use super::sessions::recovery_target_realm;

pub(super) async fn admin_list_cross_realm_policies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let identity = state.identity.clone();
    match identity.list_cross_realm_policies(&realm_id).await {
        Ok(policies) => Json(serde_json::json!({"items": policies})).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_create_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
    Json(body): Json<crate::identity::CreateCrossRealmPolicyRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) =
        super::advanced::reject_tenant_authored_system_source(&auth.realm_id, &body.source_realm_id)
    {
        return e;
    }
    let identity = state.identity.clone();
    match identity.create_cross_realm_policy(&realm_id, &body).await {
        Ok(policy) => (StatusCode::CREATED, Json(policy)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((realm_id_str, policy_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let identity = state.identity.clone();
    match identity
        .delete_cross_realm_policy(&realm_id, &policy_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
