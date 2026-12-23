use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::RealmId;
use crate::identity::{keys::is_system_realm, IdentityFacade};
use crate::protocol::admin_auth::{
    check_group_admin_ceiling, check_member_admin_ceiling, check_role_change_admin_ceiling,
    check_user_admin_ceiling, RoleChange, UserCeilingError,
};
use crate::protocol::role_ceiling::{permission_beyond_caller, Grant, Recipient};

use super::super::{
    ceiling_refusal, extract_admin_auth, rbac_error_to_response, require_admin_permission,
    require_any_admin_permission, AdminAuth, AppState,
};
use super::common::{parse_realm_id, reject_system_realm_write, scoped_realm};

pub(crate) trait AdminPermission: Send + Sync + 'static {
    const ACCEPTED: &'static [&'static str];
}

#[derive(Debug)]
pub(crate) struct RealmAdmin;

impl AdminPermission for RealmAdmin {
    const ACCEPTED: &'static [&'static str] = &["hearth.realm.admin"];
}

#[derive(Debug)]
pub(crate) struct UsersAdmin;

impl AdminPermission for UsersAdmin {
    const ACCEPTED: &'static [&'static str] = &["hearth.users.admin"];
}

#[derive(Debug)]
pub(crate) struct ClientsAdmin;

impl AdminPermission for ClientsAdmin {
    const ACCEPTED: &'static [&'static str] = &["hearth.clients.admin"];
}

#[derive(Debug)]
pub(crate) struct RealmOrUsersAdmin;

impl AdminPermission for RealmOrUsersAdmin {
    const ACCEPTED: &'static [&'static str] = &["hearth.realm.admin", "hearth.users.admin"];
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
        let requested = realm_in_path(parts, state).await?;
        scoped_realm(state, auth, requested).await
    }
}

#[derive(Debug)]
pub(crate) struct RecoveryRealm;

impl RealmRule for RecoveryRealm {
    async fn target(
        parts: &mut Parts,
        state: &AppState,
        auth: &AdminAuth,
    ) -> Result<RealmId, Response> {
        let requested = realm_in_path(parts, state).await?;
        if auth.realm_id == requested || is_system_realm(&auth.realm_id) {
            return Ok(requested);
        }
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response())
    }
}

async fn realm_in_path(parts: &mut Parts, state: &AppState) -> Result<RealmId, Response> {
    let params = RawPathParams::from_request_parts(parts, state)
        .await
        .map_err(IntoResponse::into_response)?;
    parse_realm_id(params.iter().next().map_or("", |(_, value)| value))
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
        match P::ACCEPTED {
            [one] => require_admin_permission(&auth, one),
            any => require_any_admin_permission(&auth, any),
        }
        .map_err(IntoResponse::into_response)?;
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
        resource: (&str, &uuid::Uuid),
        fields: &impl serde::Serialize,
    ) {
        crate::protocol::audit_log::record_change(
            state.audit.as_ref(),
            self.as_admin(),
            &self.realm_id,
            action,
            resource,
            fields,
        );
    }

    pub(crate) async fn may_grant<'g>(
        &self,
        state: &AppState,
        realm_id: &RealmId,
        grants: impl IntoIterator<Item = Grant<'g>>,
        to: Recipient<'_>,
    ) -> Result<(), Response> {
        let missing =
            permission_beyond_caller(state.rbac.as_ref(), realm_id, &self.permissions, grants)
                .map_err(|e| rbac_error_to_response(&e).into_response())?;
        if let Some(missing) = missing {
            tracing::warn!(
                caller = %self.user_id,
                realm_id = %realm_id,
                missing_permission = %missing,
                "grant refused: it confers a permission the caller does not hold"
            );
            return Err(grant_refusal(
                "this grants a permission the caller does not hold",
            ));
        }
        let (identity, rbac, held) = (&state.identity, state.rbac.as_ref(), &self.permissions);
        match to {
            Recipient::Nobody => Ok(()),
            Recipient::User(user) => {
                check_user_admin_ceiling(identity, rbac, realm_id, user, held).await
            }
            Recipient::Group(group) => {
                check_group_admin_ceiling(identity, rbac, realm_id, group, held).await
            }
            Recipient::Member(member) => {
                check_member_admin_ceiling(identity, rbac, realm_id, member, held).await
            }
            Recipient::HoldersOf(role, update) => {
                let change = RoleChange::Update(update);
                check_role_change_admin_ceiling(identity, rbac, realm_id, role, change, held).await
            }
        }
        .map_err(|e| match e {
            UserCeilingError::Exceeded => grant_refusal(
                "this changes what a stronger administrator holds; \
                 an administrator with hearth.admin has to make this change",
            ),
            UserCeilingError::Unresolved => ceiling_refusal(e).into_response(),
        })
    }
}

fn grant_refusal(description: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "forbidden", "error_description": description})),
    )
        .into_response()
}
