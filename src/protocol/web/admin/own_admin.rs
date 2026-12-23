use super::{is_htmx_request, RealmId, Response, WebState};
use crate::protocol::admin_auth::{takes_own_admin, OWN_ADMIN};
use crate::rbac::AccessRemoval;

pub(super) fn refuse_own_admin_loss(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    removal: &AccessRemoval,
    headers: &axum::http::HeaderMap,
) -> Result<(), Response> {
    if !takes_own_admin(state.rbac.as_ref(), realm_id, &session.user_id, removal) {
        return Ok(());
    }
    Err(own_admin_refusal(headers))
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
