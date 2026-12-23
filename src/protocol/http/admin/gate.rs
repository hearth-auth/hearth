use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata, CreateAuditEvent};
use crate::core::RealmId;
use crate::identity::IdentityFacade;
use crate::protocol::role_ceiling::{permission_beyond_caller, Grant};

use super::super::{
    extract_admin_auth, rbac_error_to_response, require_admin_permission, AdminAuth, AppState,
};
use super::common::{parse_realm_id, reject_system_realm_write, scoped_realm};

pub(crate) trait AdminPermission: Send + Sync + 'static {
    const NAME: &'static str;
}

#[derive(Debug)]
pub(crate) struct RealmAdmin;

impl AdminPermission for RealmAdmin {
    const NAME: &'static str = "hearth.realm.admin";
}

pub(crate) trait RealmRule: Send + Sync + 'static {
    fn target(
        parts: &mut Parts,
        state: &AppState,
        auth: &AdminAuth,
    ) -> impl Future<Output = Result<RealmId, Response>> + Send;
}

#[derive(Debug)]
pub(crate) struct CallerRealm;

impl RealmRule for CallerRealm {
    async fn target(_: &mut Parts, _: &AppState, auth: &AdminAuth) -> Result<RealmId, Response> {
        Ok(auth.realm_id.clone())
    }
}

#[derive(Debug)]
pub(crate) struct CallerTenantRealm;

impl RealmRule for CallerTenantRealm {
    async fn target(_: &mut Parts, _: &AppState, auth: &AdminAuth) -> Result<RealmId, Response> {
        reject_system_realm_write(auth)?;
        Ok(auth.realm_id.clone())
    }
}

#[derive(Debug)]
pub(crate) struct PathRealm;

impl RealmRule for PathRealm {
    async fn target(
        parts: &mut Parts,
        state: &AppState,
        auth: &AdminAuth,
    ) -> Result<RealmId, Response> {
        let params = RawPathParams::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let first = params.iter().next().map_or("", |(_, value)| value);
        let requested = parse_realm_id(first)?;
        scoped_realm(state, auth, requested).await
    }
}

#[derive(Debug)]
pub(crate) struct Admin<P, R = CallerRealm> {
    pub(crate) auth: AdminAuth,
    pub(crate) realm_id: RealmId,
    rules: PhantomData<(P, R)>,
}

impl<P: AdminPermission, R: RealmRule> FromRequestParts<Arc<AppState>> for Admin<P, R> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let auth = extract_admin_auth(&parts.headers, state)
            .await
            .map_err(IntoResponse::into_response)?;
        require_admin_permission(&auth, P::NAME).map_err(IntoResponse::into_response)?;
        let realm_id = R::target(parts, state, &auth).await?;
        Ok(Self {
            auth,
            realm_id,
            rules: PhantomData,
        })
    }
}

impl AdminAuth {
    pub(crate) fn as_admin(&self) -> AuditContext {
        AuditContext {
            actor: Actor::User(self.user_id.clone()),
            metadata: Some(AuditMetadata::of(&serde_json::json!({ "via": "api" }))),
        }
    }

    pub(crate) fn identity(&self, state: &AppState) -> IdentityFacade {
        state.identity.acting_as(self.as_admin())
    }

    pub(crate) fn record_change(
        &self,
        state: &AppState,
        action: AuditAction,
        (resource_type, resource_id): (&str, &uuid::Uuid),
        fields: &impl serde::Serialize,
    ) {
        let who = self.as_admin();
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: self.realm_id.clone(),
                actor: who.actor.label(),
                action,
                resource_type: resource_type.to_string(),
                resource_id: resource_id.to_string(),
                metadata: who.metadata.map(|m| m.with(fields)),
            },
        );
    }

    pub(crate) fn may_grant<'g>(
        &self,
        state: &AppState,
        realm_id: &RealmId,
        grants: impl IntoIterator<Item = Grant<'g>>,
    ) -> Result<(), Response> {
        let missing =
            permission_beyond_caller(state.rbac.as_ref(), realm_id, &self.permissions, grants)
                .map_err(|e| rbac_error_to_response(&e).into_response())?;
        let Some(missing) = missing else {
            return Ok(());
        };
        tracing::warn!(
            caller = %self.user_id,
            realm_id = %realm_id,
            missing_permission = %missing,
            "grant refused: it confers a permission the caller does not hold"
        );
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "this grants a permission the caller does not hold"
            })),
        )
            .into_response())
    }
}
