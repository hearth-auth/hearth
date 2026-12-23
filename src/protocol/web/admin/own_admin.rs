use super::{is_htmx_request, RealmId, Response, WebState};
use crate::protocol::admin_auth::OWN_ADMIN;
use crate::protocol::operator_turn::NotRemoved;
use crate::rbac::{AccessRemoval, RbacError};

pub(super) fn remove_access(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    removal: &AccessRemoval,
    headers: &axum::http::HeaderMap,
) -> Result<Result<(), RbacError>, Response> {
    let operators = state.operators(&state.identity, realm_id, session);
    unless_own_rights(operators.remove(removal), headers)
}

pub(super) fn unless_own_rights<T>(
    removed: Result<T, NotRemoved>,
    headers: &axum::http::HeaderMap,
) -> Result<Result<T, RbacError>, Response> {
    match removed {
        Ok(done) => Ok(Ok(done)),
        Err(NotRemoved::Failed(e)) => Ok(Err(e)),
        Err(NotRemoved::OwnRights) => Err(own_admin_refusal(headers)),
    }
}

pub(super) fn own_admin_refusal(headers: &axum::http::HeaderMap) -> Response {
    if !is_htmx_request(headers) {
        return super::handlers_common::bad_request(OWN_ADMIN);
    }
    let mut toast = super::templates::htmx_toast_response(OWN_ADMIN, "error");
    toast.headers_mut().insert(
        axum::http::HeaderName::from_static("hx-reswap"),
        axum::http::HeaderValue::from_static("none"),
    );
    toast
}
