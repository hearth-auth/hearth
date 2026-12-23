use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::core::Timestamp;
use crate::protocol::scim::error::ScimError;

fn normalize(tag: &str) -> &str {
    let t = tag.trim();
    let t = t.strip_prefix("W/").unwrap_or(t);
    let t = t.strip_prefix('"').unwrap_or(t);
    t.strip_suffix('"').unwrap_or(t)
}

pub fn version_of(updated_at: Timestamp) -> String {
    format!("W/\"{}\"", updated_at.as_micros())
}

pub fn check_if_match(
    headers: &HeaderMap,
    current: Timestamp,
) -> Result<Option<Timestamp>, ScimError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let value = raw
        .to_str()
        .map_err(|_| ScimError::invalid_value("If-Match header is not valid text"))?;

    let version = version_of(current);
    for candidate in value.split(',') {
        let candidate = candidate.trim();
        if candidate == "*" {
            return Ok(None);
        }
        if normalize(candidate) == normalize(&version) {
            return Ok(Some(current));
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
    fn an_absent_if_match_pins_no_version() {
        let pinned = check_if_match(&hdrs(None), Timestamp::from_micros(42)).expect("passes");
        assert_eq!(pinned, None);
    }

    #[test]
    fn a_matching_weak_etag_pins_the_version() {
        let current = Timestamp::from_micros(42);
        let pinned = check_if_match(&hdrs(Some("W/\"42\"")), current).expect("passes");
        assert_eq!(pinned, Some(current));
    }

    #[test]
    fn strong_form_of_weak_etag_passes() {
        assert!(check_if_match(&hdrs(Some("\"42\"")), Timestamp::from_micros(42)).is_ok());
    }

    #[test]
    fn a_wildcard_pins_no_version() {
        let pinned = check_if_match(&hdrs(Some("*")), Timestamp::from_micros(42)).expect("passes");
        assert_eq!(pinned, None);
    }

    #[test]
    fn stale_etag_is_precondition_failed() {
        let err = check_if_match(&hdrs(Some("W/\"41\"")), Timestamp::from_micros(42))
            .expect_err("stale validator must fail");
        assert_eq!(err.status, axum::http::StatusCode::PRECONDITION_FAILED);
    }

    #[test]
    fn one_matching_validator_in_a_list_passes() {
        assert!(
            check_if_match(&hdrs(Some("W/\"1\", W/\"42\"")), Timestamp::from_micros(42)).is_ok()
        );
    }
}
