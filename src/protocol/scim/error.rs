use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::protocol::admin_auth::ADMIN_RATE_WINDOW_MICROS;
use crate::protocol::error_codes::REQUEST_REPEATED;
use crate::protocol::scim::types::MEDIA_TYPE;

pub const SCIM_ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

#[derive(Debug, Clone)]
pub struct ScimError {
    pub status: StatusCode,
    pub scim_type: Option<&'static str>,
    pub detail: String,
    pub retry_after: bool,
}

impl ScimError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type: None,
            detail: detail.into(),
            retry_after: status == StatusCode::TOO_MANY_REQUESTS,
        }
    }

    pub fn bad_request(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self {
            scim_type: Some(scim_type),
            ..Self::new(StatusCode::BAD_REQUEST, detail)
        }
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, detail)
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, detail)
    }

    pub fn uniqueness(detail: impl Into<String>) -> Self {
        Self {
            scim_type: Some("uniqueness"),
            ..Self::new(StatusCode::CONFLICT, detail)
        }
    }

    pub fn invalid_filter(detail: impl Into<String>) -> Self {
        Self::bad_request("invalidFilter", detail)
    }

    pub fn invalid_syntax(detail: impl Into<String>) -> Self {
        Self::bad_request("invalidSyntax", detail)
    }

    pub fn invalid_value(detail: impl Into<String>) -> Self {
        Self::bad_request("invalidValue", detail)
    }

    pub fn no_target(detail: impl Into<String>) -> Self {
        Self::bad_request("noTarget", detail)
    }

    pub fn invalid_path(detail: impl Into<String>) -> Self {
        Self::bad_request("invalidPath", detail)
    }

    pub fn precondition_failed(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, detail)
    }

    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, detail)
    }

    fn quota_exceeded(err: &crate::identity::IdentityError) -> Self {
        let code = err.wire_error_code().unwrap_or_default();
        Self {
            retry_after: false,
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, format!("{code}: {err}"))
        }
    }

    pub fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

#[derive(Serialize)]
struct ScimErrorBody<'a> {
    schemas: [&'static str; 1],
    status: String,
    #[serde(rename = "scimType", skip_serializing_if = "Option::is_none")]
    scim_type: Option<&'a str>,
    detail: &'a str,
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let body = ScimErrorBody {
            schemas: [SCIM_ERROR_SCHEMA],
            status: self.status.as_u16().to_string(),
            scim_type: self.scim_type,
            detail: &self.detail,
        };
        let mut resp = (self.status, Json(body)).into_response();
        let headers = resp.headers_mut();
        headers.insert(header::CONTENT_TYPE, MEDIA_TYPE);
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if self.retry_after {
            let window = ADMIN_RATE_WINDOW_MICROS / 1_000_000;
            headers.insert(header::RETRY_AFTER, HeaderValue::from(window));
        }
        resp
    }
}

pub async fn unknown_address() -> ScimError {
    ScimError::not_found("there is no SCIM resource at this address")
}

pub async fn unknown_method() -> ScimError {
    ScimError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "this SCIM resource does not take this method",
    )
}

pub(super) async fn check_and_write<F: std::future::Future<Output = Response>>(
    step: impl Fn() -> F,
) -> Response {
    crate::protocol::admin_auth::check_and_write(step)
        .await
        .unwrap_or_else(|e| from_ceiling_error(e, "").into_response())
}

pub fn from_ceiling_error(
    err: crate::protocol::admin_auth::UserCeilingError,
    refusal: &str,
) -> ScimError {
    match err {
        crate::protocol::admin_auth::UserCeilingError::Exceeded => {
            ScimError::forbidden(refusal.to_string())
        }
        crate::protocol::admin_auth::UserCeilingError::Unresolved => ScimError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not determine whether the target is an admin principal; retry later",
        ),
    }
}

pub fn from_identity_error(err: &crate::identity::IdentityError) -> ScimError {
    use crate::identity::IdentityError;
    match err {
        IdentityError::UserNotFound | IdentityError::OrganizationNotFound => {
            ScimError::not_found("resource not found")
        }
        IdentityError::DuplicateEmail | IdentityError::EmailReserved => {
            ScimError::uniqueness("userName/email already in use")
        }
        IdentityError::DuplicateScimExternalId => {
            ScimError::uniqueness("externalId already in use")
        }
        IdentityError::DuplicateOrgSlug
        | IdentityError::ReservedSlug { .. }
        | IdentityError::SlugInCooldown { .. } => {
            ScimError::uniqueness("displayName collides with existing group")
        }
        IdentityError::OperatorTurnTaken => ScimError::new(StatusCode::CONFLICT, err.to_string()),
        IdentityError::NoLongerOperator => ScimError::forbidden(err.to_string()),
        IdentityError::VersionMismatch => ScimError::precondition_failed(err.to_string()),
        IdentityError::MemberLimitReached
        | IdentityError::OrganizationSuspended
        | IdentityError::LastOwner
        | IdentityError::OrganizationAdministrator { .. } => ScimError::forbidden(err.to_string()),
        IdentityError::QuotaExceeded { .. } => ScimError::quota_exceeded(err),
        IdentityError::InvalidInput { reason } | IdentityError::InvalidAttribute { reason } => {
            ScimError::invalid_value(reason.clone())
        }
        IdentityError::RealmNotFound | IdentityError::RealmSuspended => {
            ScimError::forbidden("realm unavailable")
        }
        _ if err.wire_error_code() == Some(REQUEST_REPEATED) => ScimError::new(
            StatusCode::CONFLICT,
            format!("{REQUEST_REPEATED}: {err}; read the current state"),
        ),
        _ if crate::protocol::http::credential_unavailable_response(err).is_some() => {
            ScimError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "the server cannot serve this request right now; retry shortly",
            )
        }
        _ => {
            tracing::warn!(error = %err, "SCIM mapping to internal error");
            ScimError::internal()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_request_is_a_conflict_and_not_a_reason_to_try_again() {
        let repeated = from_identity_error(&crate::storage::StorageError::RequestRepeated.into());
        assert_eq!(repeated.status, StatusCode::CONFLICT);
        assert!(
            repeated.detail.starts_with("HEARTH_REQUEST_REPEATED"),
            "{repeated:?}"
        );
        let full = from_identity_error(&crate::storage::StorageError::DiskFull.into());
        assert_eq!(full.status, StatusCode::SERVICE_UNAVAILABLE);
    }
}
