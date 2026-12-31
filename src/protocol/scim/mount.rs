use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, RawPathParams, Request, State};
use axum::http::request::Parts;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::protocol::http::AppState;
use crate::protocol::scim::error::{from_identity_error, ScimError};

pub const HEADER_MOUNT_BASE: &str = "/scim/v2";

const REALM_NAME_PARAM: &str = "realm_name";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimBase(String);

impl ScimBase {
    #[must_use]
    pub fn realm_path(realm_name: &str) -> Self {
        Self(format!("/realms/{realm_name}{HEADER_MOUNT_BASE}"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn collection(&self, collection: &str) -> String {
        format!("{}/{collection}", self.0)
    }
}

impl Default for ScimBase {
    fn default() -> Self {
        Self(HEADER_MOUNT_BASE.to_owned())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ScimBase {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().cloned().unwrap_or_default())
    }
}

#[derive(Debug, Deserialize)]
pub struct ResourceIdPath {
    pub id: String,
}

impl<S: Send + Sync> FromRequestParts<S> for ResourceIdPath {
    type Rejection = ScimError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::from_request_parts(parts, state)
            .await
            .map(|Path(id)| id)
            .map_err(|_| ScimError::not_found("resource not found"))
    }
}

pub async fn bind_path_realm(
    State(state): State<Arc<AppState>>,
    params: RawPathParams,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(realm_name) = params
        .iter()
        .find_map(|(name, value)| (name == REALM_NAME_PARAM).then_some(value))
    else {
        tracing::error!("SCIM realm-path route has no realm_name parameter");
        return ScimError::internal().into_response();
    };

    let realm = match state.identity.get_realm_by_name(realm_name).await {
        Ok(Some(realm)) => realm,
        Ok(None) => return ScimError::not_found("realm not found").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "SCIM realm-path realm lookup failed");
            return from_identity_error(&e).into_response();
        }
    };

    let Ok(realm_header) = HeaderValue::from_str(&realm.id().as_uuid().to_string()) else {
        return ScimError::internal().into_response();
    };
    req.headers_mut().insert("x-realm-id", realm_header);
    req.extensions_mut()
        .insert(ScimBase::realm_path(realm.name()));
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::{ScimBase, HEADER_MOUNT_BASE};

    #[test]
    fn the_header_mount_base_is_the_default() {
        assert_eq!(ScimBase::default().as_str(), HEADER_MOUNT_BASE);
        assert_eq!(ScimBase::default().collection("Users"), "/scim/v2/Users");
    }

    #[test]
    fn the_realm_path_base_names_the_realm() {
        let base = ScimBase::realm_path("acme");
        assert_eq!(base.as_str(), "/realms/acme/scim/v2");
        assert_eq!(base.collection("Groups"), "/realms/acme/scim/v2/Groups");
    }
}
