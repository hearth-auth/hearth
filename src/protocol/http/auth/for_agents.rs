use std::sync::Arc;

use axum::http::StatusCode;
use axum::Json;

use super::{identity_error_to_response, AppState};
use crate::core::RealmId;
use crate::identity::{IdentityError, TokenClaims};

pub(super) async fn any_audience_claims(
    state: &AppState,
    realm_id: &RealmId,
    token: &str,
) -> Result<Arc<TokenClaims>, IdentityError> {
    match state.identity.validate_token(realm_id, token) {
        Err(IdentityError::InvalidToken) => {
            state
                .identity
                .validate_resource_token(realm_id, token)
                .await
        }
        validated => validated,
    }
}

pub(crate) fn refusal_with_reason(err: &IdentityError) -> (StatusCode, Json<serde_json::Value>) {
    let (status, Json(mut body)) = identity_error_to_response(err);
    if let IdentityError::InvalidInput { reason } = err {
        body["error_description"] = reason.as_str().into();
    }
    (status, Json(body))
}
