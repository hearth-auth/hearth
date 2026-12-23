use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;

use crate::audit::{Actor, AuditContext};
use crate::protocol::proto::identity::v1 as pb;

use super::admin::gate::{Admin, UsersAdmin};
use super::{identity_error_to_response, proto_to_rest_json, AppState};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/users", post(create_user_over_api))
}

async fn create_user_over_api(
    Admin { auth, .. }: Admin<UsersAdmin>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<pb::CreateUserRequest>,
) -> impl IntoResponse {
    let request = crate::identity::CreateUserRequest::from(body);

    let identity = state.identity.clone();
    let realm_id = auth.realm_id.clone();
    let admin_actor = auth.user_id.clone();
    let result = match super::run_user_create_admitted(
        async move {
            let audit_ctx = AuditContext {
                actor: Actor::User(admin_actor),
                metadata: Some(crate::audit::AuditMetadata::of(
                    &serde_json::json!({"via": "user_api"}),
                )),
            };
            identity
                .create_user_attributed(&realm_id, &request, &audit_ctx)
                .await
        },
        |e| {
            tracing::error!(error = %e, "create_user task failed");
            Err(crate::identity::IdentityError::Storage(Box::new(e)))
        },
    )
    .await
    {
        Ok(r) => r,
        Err(shed) => return shed,
    };

    match result {
        Ok(user) => (
            StatusCode::CREATED,
            Json(proto_to_rest_json(&pb::User::from(&user))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
