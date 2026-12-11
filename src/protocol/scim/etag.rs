use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::protocol::scim::error::ScimError;

fn normalize(tag: &str) -> &str {
    let t = tag.trim();
    let t = t.strip_prefix("W/").unwrap_or(t);
    let t = t.strip_prefix('"').unwrap_or(t);
    t.strip_suffix('"').unwrap_or(t)
}

pub fn check_if_match(headers: &HeaderMap, current_version: &str) -> Result<(), ScimError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(());
    };
    let value = raw
        .to_str()
        .map_err(|_| ScimError::invalid_value("If-Match header is not valid text"))?;

    let current = normalize(current_version);
    for candidate in value.split(',') {
        let candidate = candidate.trim();
        if candidate == "*" || normalize(candidate) == current {
            return Ok(());
        }
    }
    Err(ScimError::precondition_failed(
        "resource has been modified since the version in If-Match",
    ))
}

pub fn resource_response<T: Serialize>(body: &T, version: &str) -> Response {
    let mut resp = Json(body).into_response();
    if let Ok(v) = HeaderValue::from_str(version) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdrs(if_match: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = if_match {
            h.insert(
                header::IF_MATCH,
                HeaderValue::from_str(v).expect("test If-Match value must be a valid header value"),
            );
        }
        h
    }

    #[test]
    fn absent_if_match_passes() {
        assert!(check_if_match(&hdrs(None), "W/\"42\"").is_ok());
    }

    #[test]
    fn matching_weak_etag_passes() {
        assert!(check_if_match(&hdrs(Some("W/\"42\"")), "W/\"42\"").is_ok());
    }

    #[test]
    fn strong_form_of_weak_etag_passes() {
        assert!(check_if_match(&hdrs(Some("\"42\"")), "W/\"42\"").is_ok());
    }

    #[test]
    fn wildcard_passes() {
        assert!(check_if_match(&hdrs(Some("*")), "W/\"42\"").is_ok());
    }

    #[test]
    fn stale_etag_is_precondition_failed() {
        let err = check_if_match(&hdrs(Some("W/\"41\"")), "W/\"42\"")
            .expect_err("stale validator must fail");
        assert_eq!(err.status, axum::http::StatusCode::PRECONDITION_FAILED);
    }

    #[test]
    fn one_matching_validator_in_a_list_passes() {
        assert!(check_if_match(&hdrs(Some("W/\"1\", W/\"42\"")), "W/\"42\"").is_ok());
    }
}
