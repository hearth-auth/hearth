use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::core::{RealmId, UserId};
use crate::rbac::GroupId;

use super::super::{
    ceiling_refusal, identity_error_to_response, rbac_error_to_response, require_superuser,
    AdminAuth, AppState,
};

pub(super) async fn check_and_write<F: std::future::Future<Output = Response>>(
    step: impl Fn() -> F,
) -> Response {
    crate::protocol::admin_auth::check_and_write(step)
        .await
        .unwrap_or_else(|e| ceiling_refusal(e).into_response())
}

#[derive(Debug, Default, Deserialize)]
pub(in crate::protocol::http) struct PaginationParams {
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<usize>,
    pub(super) search: Option<String>,
    pub(super) email: Option<String>,
    pub(super) username: Option<String>,
    pub(super) status: Option<String>,
    pub(super) attr: Option<String>,
}

impl PaginationParams {
    pub(super) fn effective_limit(&self) -> usize {
        self.limit.unwrap_or(20).clamp(1, 100)
    }

    pub(super) fn as_page_request(&self) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let limit = u32::try_from(self.effective_limit()).unwrap_or(100);
        crate::core::PageRequest::new(offset, limit)
    }
}

pub(super) fn parse_realm_id(id: &str) -> Result<RealmId, Response> {
    id.parse::<uuid::Uuid>().map(RealmId::new).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid realm ID"})),
        )
            .into_response()
    })
}

pub(super) async fn require_realm(
    state: &AppState,
    realm_id: &RealmId,
) -> Result<crate::identity::Realm, Response> {
    match state.identity.get_realm(realm_id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "realm not found"})),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

pub(super) fn require_user_in_realm(
    state: &AppState,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<(), Response> {
    match state.identity.get_user(realm_id, user_id) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "user not found"})),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

pub(super) fn require_group_in_realm(
    state: &AppState,
    realm_id: &RealmId,
    group_id: &GroupId,
) -> Result<(), Response> {
    match state.rbac.get_group(realm_id, group_id) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "group not found"})),
        )
            .into_response()),
        Err(e) => Err(rbac_error_to_response(&e).into_response()),
    }
}

pub(super) fn reject_system_realm_write(auth: &AdminAuth) -> Result<(), Response> {
    if crate::identity::keys::is_system_realm(&auth.realm_id) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "system_realm_protected",
                "message": "the reserved system realm is read-only through this API"
            })),
        )
            .into_response());
    }
    Ok(())
}

pub(super) async fn scoped_realm(
    state: &AppState,
    auth: &AdminAuth,
    path_realm_id: RealmId,
) -> Result<RealmId, Response> {
    use crate::protocol::admin_auth::{admin_realm_scope, AdminRealmScope};

    match admin_realm_scope(&state.identity, &auth.realm_id, &path_realm_id).await {
        Ok(AdminRealmScope::Permitted) => Ok(path_realm_id),
        Ok(AdminRealmScope::OtherRealm) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response()),
        Ok(AdminRealmScope::PolicyDenied) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "cross_realm_capability_not_allowed",
                "message": "the target realm's cross-realm trust policy does not \
                            grant this capability"
            })),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

async fn find_realm_id_by_slug(
    identity: &crate::identity::IdentityFacade,
    slug: &str,
) -> Result<RealmId, (StatusCode, String)> {
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("list_realms: {e}"),
                )
            })?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.name() == slug {
                return Ok(realm.id().clone());
            }
        }
        if n == 0 || offset + n >= page.total {
            return Err((StatusCode::NOT_FOUND, format!("realm '{slug}' not found")));
        }
        offset += n;
    }
}

async fn list_all_realm_ids(
    identity: &crate::identity::IdentityFacade,
) -> Result<Vec<RealmId>, (StatusCode, String)> {
    let mut ids = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("list_realms: {e}"),
                )
            })?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            ids.push(realm.id().clone());
        }
        if n == 0 || offset + n >= page.total {
            return Ok(ids);
        }
        offset += n;
    }
}

pub(super) fn require_system_backup_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if auth.realm_id.as_uuid().is_nil() {
        require_superuser(auth, "a system-realm backup export")?;
    }
    Ok(())
}

pub(super) fn require_restore_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    require_superuser(auth, "a backup restore")
}

pub(super) async fn authorize_export_realms(
    identity: &crate::identity::IdentityFacade,
    auth_realm: &RealmId,
    requested_slug: Option<&str>,
) -> Result<Vec<RealmId>, (StatusCode, String)> {
    if !auth_realm.as_uuid().is_nil() {
        if let Some(slug) = requested_slug {
            let own = identity
                .get_realm(auth_realm)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("get_realm: {e}")))?
                .ok_or_else(|| (StatusCode::FORBIDDEN, "forbidden".to_string()))?;
            if own.name() != slug {
                return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
            }
        }
        return Ok(vec![auth_realm.clone()]);
    }

    let system_id = crate::identity::keys::system_realm_id();
    match requested_slug {
        Some(slug) if slug == crate::identity::keys::SYSTEM_REALM_NAME => Ok(vec![system_id]),
        Some(slug) => Ok(vec![find_realm_id_by_slug(identity, slug).await?]),
        None => {
            let mut ids = list_all_realm_ids(identity).await?;
            let seeded = identity
                .get_realm(&system_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("get_realm: {e}")))?
                .is_some();
            if seeded && !ids.contains(&system_id) {
                ids.push(system_id);
            }
            Ok(ids)
        }
    }
}
