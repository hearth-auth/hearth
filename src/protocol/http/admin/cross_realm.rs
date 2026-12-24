use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;

use super::super::{identity_error_to_response, AppState};
use super::gate::{Admin, RealmAdmin, RecoveryRealm};

pub(super) async fn admin_list_cross_realm_policies(
    Admin { realm_id, .. }: Admin<RealmAdmin, RecoveryRealm>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let identity = state.identity.clone();
    match identity.list_cross_realm_policies(&realm_id).await {
        Ok(policies) => Json(serde_json::json!({"items": policies})).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_create_cross_realm_policy(
    Admin { auth, realm_id, .. }: Admin<RealmAdmin, RecoveryRealm>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<crate::identity::CreateCrossRealmPolicyRequest>,
) -> impl IntoResponse {
    if let Err(e) =
        super::advanced::reject_tenant_authored_system_source(&auth.realm_id, &body.source_realm_id)
    {
        return e;
    }
    let identity = auth.identity(&state);
    match identity.create_cross_realm_policy(&realm_id, &body).await {
        Ok(policy) => (StatusCode::CREATED, Json(policy)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_cross_realm_policy(
    Admin { auth, realm_id, .. }: Admin<RealmAdmin, RecoveryRealm>,
    State(state): State<Arc<AppState>>,
    Path((_, policy_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let identity = auth.identity(&state);
    match identity
        .delete_cross_realm_policy(&realm_id, &policy_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
