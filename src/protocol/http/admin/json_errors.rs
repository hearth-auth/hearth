use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'static str,
    error_description: &'a str,
}

fn refusal(status: StatusCode, description: &str) -> Response {
    let error = match status {
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::METHOD_NOT_ALLOWED => "method_not_allowed",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        _ => "invalid_request",
    };
    let error_description = if description.is_empty() {
        status.canonical_reason().unwrap_or_default()
    } else {
        description
    };
    let body = ErrorBody {
        error,
        error_description,
    };
    (status, Json(body)).into_response()
}

pub(super) async fn no_such_route() -> Response {
    refusal(StatusCode::NOT_FOUND, "the admin API has no such address")
}

pub(super) async fn text_refusal_to_json(response: Response) -> Response {
    let is_text = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_none_or(|kind| kind.starts_with("text/plain"));
    if !response.status().is_client_error() || !is_text {
        return response;
    }
    let (parts, body) = response.into_parts();
    let message = axum::body::to_bytes(body, MAX_MESSAGE)
        .await
        .unwrap_or_default();
    let mut answer = refusal(parts.status, &String::from_utf8_lossy(&message));
    for (name, value) in &parts.headers {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            answer.headers_mut().append(name, value.clone());
        }
    }
    answer
}
