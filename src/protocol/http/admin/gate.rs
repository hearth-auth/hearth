use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId, BACKUP_TOKEN_PREFIX};
use crate::identity::keys::{is_system_realm, system_realm_id};
use crate::identity::{IdentityError, IdentityFacade};
use crate::protocol::admin_auth::{
    check_group_admin_ceiling, check_member_admin_ceiling, check_role_change_admin_ceiling,
    check_user_admin_ceiling, is_superuser, operator_limit, write_only_while, OperatorLimit,
    RoleChange, UserCeilingError,
};
use crate::protocol::role_ceiling::{permission_beyond_caller, Grant, Recipient};
use crate::rbac::Watched;

use super::super::{
    ceiling_refusal, check_export_capability, extract_access_token, extract_admin_auth,
    extract_realm_id, identity_error_to_response, rbac_error_to_response, require_admin_permission,
    require_any_admin_permission, require_cluster_operator, AdminAuth, AppState,
};
use super::common::{
    parse_realm_id, reject_system_realm_write, require_restore_superuser,
    require_system_backup_superuser, scoped_realm,
};

type PermissionRefusal = (StatusCode, Json<serde_json::Value>);

pub(crate) trait AdminPermission: Send + Sync + 'static {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal>;
}

#[derive(Debug)]
pub(crate) struct RealmAdmin;

impl AdminPermission for RealmAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_admin_permission(auth, "hearth.realm.admin")
    }
}

#[derive(Debug)]
pub(crate) struct FullAdmin;

impl AdminPermission for FullAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_admin_permission(auth, "hearth.admin")
    }
}

#[derive(Debug)]
pub(crate) struct UsersAdmin;

impl AdminPermission for UsersAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_admin_permission(auth, "hearth.users.admin")
    }
}

#[derive(Debug)]
pub(crate) struct ClientsAdmin;

impl AdminPermission for ClientsAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_admin_permission(auth, "hearth.clients.admin")
    }
}

#[derive(Debug)]
pub(crate) struct AgentsAdmin;

impl AdminPermission for AgentsAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_admin_permission(auth, "hearth.agents.admin")
    }
}

#[derive(Debug)]
pub(crate) struct RealmOrUsersAdmin;

impl AdminPermission for RealmOrUsersAdmin {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_any_admin_permission(auth, &["hearth.realm.admin", "hearth.users.admin"])
    }
}

#[derive(Debug)]
pub(crate) struct ClusterOperator;

impl AdminPermission for ClusterOperator {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        require_cluster_operator(auth)
    }
}

#[derive(Debug)]
pub(crate) struct BackupCreator;

impl AdminPermission for BackupCreator {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        check_export_capability(auth)?;
        require_system_backup_superuser(auth)
    }
}

#[derive(Debug)]
pub(crate) struct BackupRestorer;

impl AdminPermission for BackupRestorer {
    fn check(auth: &AdminAuth) -> Result<(), PermissionRefusal> {
        check_export_capability(auth)?;
        require_restore_superuser(auth)
    }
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
pub(crate) struct OperatorPathRealm;

impl RealmRule for OperatorPathRealm {
    async fn target(
        parts: &mut Parts,
        state: &AppState,
        auth: &AdminAuth,
    ) -> Result<RealmId, Response> {
        if !is_system_realm(&auth.realm_id) {
            return Err(forbidden("only a system-realm admin may do this"));
        }
        PathRealm::target(parts, state, auth).await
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
        if auth.realm_id == requested {
            return Ok(requested);
        }
        if !is_system_realm(&auth.realm_id) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "forbidden"})),
            )
                .into_response());
        }
        if parts.method != Method::GET {
            require_server_token_where_limited(state, auth, &requested).await?;
        }
        Ok(requested)
    }
}

pub(super) fn token_made_on_the_server(
    state: &AppState,
    auth: &AdminAuth,
) -> Result<bool, IdentityError> {
    let Some(id) = &auth.session_id else {
        return Ok(false);
    };
    let session = state.identity.get_session(&auth.realm_id, id)?;
    Ok(session.is_some_and(|s| s.is_of_a_token_made_on_the_server()))
}

async fn require_server_token_where_limited(
    state: &AppState,
    auth: &AdminAuth,
    realm: &RealmId,
) -> Result<(), Response> {
    let refused = |e| identity_error_to_response(&e).into_response();
    let limit = operator_limit(&state.identity, realm).await;
    if limit.map_err(refused)? == OperatorLimit::NoPolicy {
        return Ok(());
    }
    if token_made_on_the_server(state, auth).map_err(refused)? {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "realm_limits_operators",
            "message": "this realm limits server operators: only its own administrators, or a \
                        token made on the server with `hearth admin token`, may change its \
                        trust policies"
        })),
    )
        .into_response())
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
        P::check(&auth).map_err(IntoResponse::into_response)?;
        let realm_id = R::target(parts, state, &auth).await?;
        Ok(Self {
            auth,
            realm_id,
            rules: PhantomData,
        })
    }
}

pub(crate) struct AdminOrBackupToken {
    pub(crate) realm_id: RealmId,
    pub(crate) actor: String,
    pub(crate) quota: UserId,
}

impl AdminOrBackupToken {
    fn with_backup_token(token: &str, parts: &Parts, state: &AppState) -> Result<Self, Response> {
        let refused = |status: StatusCode, error: &str| {
            (status, Json(serde_json::json!({ "error": error }))).into_response()
        };
        let holder = state
            .backup_tokens
            .holder(token)
            .ok_or_else(|| refused(StatusCode::UNAUTHORIZED, "invalid token"))?;
        if parts.headers.contains_key("x-realm-id") {
            let named = extract_realm_id(&parts.headers).map_err(IntoResponse::into_response)?;
            if !is_system_realm(&named) {
                return Err(refused(
                    StatusCode::FORBIDDEN,
                    "a backup token belongs to the system realm; name one realm with ?realm=",
                ));
            }
        }
        Ok(Self {
            realm_id: system_realm_id(),
            actor: format!("backup_token:{}", holder.name),
            quota: holder.quota,
        })
    }
}

impl FromRequestParts<Arc<AppState>> for AdminOrBackupToken {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        if let Ok(token) = extract_access_token(&parts.headers) {
            if token.starts_with(BACKUP_TOKEN_PREFIX) {
                return Self::with_backup_token(&token, parts, state);
            }
        }
        let Admin { auth, .. } = Admin::<BackupCreator>::from_request_parts(parts, state).await?;
        Ok(Self {
            realm_id: auth.realm_id,
            actor: auth.user_id.as_uuid().to_string(),
            quota: auth.user_id,
        })
    }
}

impl AdminAuth {
    pub(crate) fn as_admin(&self) -> AuditContext {
        AuditContext {
            actor: Actor::User(self.user_id.clone()),
            metadata: Some(AuditMetadata::of(
                &serde_json::json!({ "via": "admin_api" }),
            )),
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
        if !is_superuser(&self.permissions) {
            write_only_while(state.rbac.as_ref(), realm_id, Watched::AdminRights)
                .map_err(|e| ceiling_refusal(e).into_response())?;
        }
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
            return Err(forbidden(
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
            UserCeilingError::Exceeded => forbidden(
                "this changes what a stronger administrator holds; \
                 an administrator with hearth.admin has to make this change",
            ),
            UserCeilingError::Unresolved => ceiling_refusal(e).into_response(),
        })
    }
}

fn forbidden(description: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "forbidden", "error_description": description})),
    )
        .into_response()
}
