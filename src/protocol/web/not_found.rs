use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;

use super::{auth, handlers_common, WebState};

pub(super) async fn serve_branded_404(
    State(state): State<Arc<WebState>>,
    req: axum::extract::Request,
) -> Response {
    use axum::extract::FromRequestParts as _;
    let (mut parts, _body) = req.into_parts();
    let session = auth::UiSession::from_request_parts(&mut parts, &state)
        .await
        .ok();
    let path = parts.uri.path().to_owned();
    let msg = format!("No page exists at {path}.");
    match session {
        Some(ref s) => handlers_common::not_found_authed(state.as_ref(), s, &msg),
        None => handlers_common::not_found(&msg),
    }
}
