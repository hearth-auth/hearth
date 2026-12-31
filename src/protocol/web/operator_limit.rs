use axum::http::StatusCode;
use axum::response::Response;

use super::auth::UiSession;
use super::handlers_common::ForbiddenTemplate;
use super::templates::render_status;
use super::WebState;
use crate::core::RealmId;
use crate::protocol::admin_auth::{operator_limit, OperatorLimit};

pub(super) async fn require_open_to_operators(
    state: &WebState,
    session: &UiSession,
    realm_name: &str,
) -> Result<(), Response> {
    let failed = |e| super::handlers_common::lookup_failed(&e);
    if realm_name == crate::identity::keys::SYSTEM_REALM_NAME {
        return Ok(());
    }
    let realm = state.identity.get_realm_by_name(realm_name).await;
    let Some(realm) = realm.map_err(failed)? else {
        return Ok(());
    };
    refuse_limited_realm(state, session, realm.id()).await
}

pub(super) async fn realm_open_to_operators(
    state: &WebState,
    session: &UiSession,
    realm_name: &str,
) -> Result<RealmId, Response> {
    let realm = state.identity.get_realm_by_name(realm_name).await;
    let realm = realm
        .map_err(|e| super::handlers_common::lookup_failed(&e))?
        .filter(|realm| !crate::identity::keys::is_system_realm(realm.id()))
        .ok_or_else(|| {
            super::handlers_common::not_found(
                "Realm not found. Declare it in hearth.yaml and reload Hearth first.",
            )
        })?;
    refuse_limited_realm(state, session, realm.id()).await?;
    Ok(realm.id().clone())
}

async fn refuse_limited_realm(
    state: &WebState,
    session: &UiSession,
    realm: &RealmId,
) -> Result<(), Response> {
    let failed = |e| super::handlers_common::lookup_failed(&e);
    let limit = operator_limit(&state.identity, realm).await;
    if limit.map_err(failed)? != OperatorLimit::Refused {
        return Ok(());
    }
    let page = ForbiddenTemplate {
        detail: "This realm limits what server operators may do. An administrator of the realm \
                 can change that.",
        is_admin: true,
        csrf: session.csrf.clone(),
        back_href: "/ui/admin/realms".to_string(),
        back_label: "Return to the realms",
        ..ForbiddenTemplate::new(Some(session.user_email.clone()))
    };
    Err(render_status(&page, StatusCode::FORBIDDEN))
}
