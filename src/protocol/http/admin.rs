use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
#[cfg(feature = "dev-endpoints")]
use axum::extract::State;
#[cfg(feature = "dev-endpoints")]
use axum::http::{HeaderMap, StatusCode};
#[cfg(feature = "dev-endpoints")]
use axum::response::IntoResponse;
#[cfg(feature = "dev-endpoints")]
use axum::Json;

#[cfg(feature = "dev-endpoints")]
use crate::protocol::proto::identity::v1 as pb;

#[cfg(feature = "dev-endpoints")]
use super::identity_error_to_response;
use super::{advanced, oauth, run_user_create_admitted, AppState};

use audit::{
    admin_get_user_effective_permissions, admin_list_audit, admin_list_user_consents,
    admin_revoke_user_consent,
};
use backup::{admin_backup_create, admin_backup_restore};
use clients::{
    admin_delete_client, admin_get_client, admin_list_clients, admin_regenerate_client_secret,
    admin_register_client, admin_update_client,
};
use common::{require_group_in_realm, require_user_in_realm, PaginationParams};
use cross_realm::{
    admin_create_cross_realm_policy, admin_delete_cross_realm_policy,
    admin_list_cross_realm_policies,
};
#[cfg(feature = "dev-endpoints")]
use dev::{dev_seed_system_admin, dev_session, dev_system_admin_token};
use groups::{
    admin_add_group_member, admin_create_group, admin_delete_group, admin_get_group,
    admin_list_group_members, admin_list_groups, admin_remove_group_member, admin_update_group,
    parse_group_id,
};
use realm_branding::{
    admin_get_realm_branding, admin_get_realm_email_template, admin_list_realm_email_templates,
};
use realm_move::admin_move_realm_users;
use realms::{
    admin_create_realm, admin_delete_realm, admin_get_realm, admin_list_realms,
    admin_refuse_realm_setting, admin_replace_saml_key, admin_rotate_realm_signing_key,
    admin_suspend_realm, admin_unsuspend_realm, admin_update_realm,
};
use roles::{
    admin_assign_role, admin_create_role, admin_delete_role, admin_get_role, admin_list_roles,
    admin_list_user_assignments, admin_unassign_role, admin_update_role, audit_role_change,
    parse_role_id, parse_user_id_path, resolve_org_scope, ChangedRole,
};
use sessions::{admin_list_user_sessions, admin_revoke_session};
use user_import_export::{admin_export_users, admin_import_users};
use users::{
    admin_bulk_users, admin_create_user, admin_delete_user, admin_get_user, admin_list_users,
    admin_patch_user_required_actions, admin_send_password_email, admin_update_user,
};
use webhooks::{
    admin_create_webhook, admin_delete_webhook, admin_get_webhook, admin_list_webhook_deliveries,
    admin_list_webhooks, admin_update_webhook,
};

pub(super) use clients::deserialize_nullable_jwks;
#[cfg(feature = "dev-endpoints")]
pub(super) use dev::{dev_probe_user, dev_seed_password, dev_seed_session, dev_seed_token};

mod audit;
mod backup;
mod clients;
mod common;
mod cross_realm;
#[cfg(feature = "dev-endpoints")]
mod dev;
pub(super) mod gate;
pub(crate) use gate::{Admin, ClusterOperator};
mod groups;
mod json_errors;
mod org_members;
mod orgs;
mod rbac_extras;
mod realm_branding;
mod realm_move;
mod realms;
mod roles;
mod sessions;
mod user_import_export;
mod users;
mod webhooks;

pub(super) fn admin_api_routes() -> axum::Router<Arc<AppState>> {
    let router = user_and_realm_routes(axum::Router::new());
    let router = client_audit_role_and_org_routes(router);
    let router = role_group_and_webhook_routes(router);
    let router = backup_config_and_session_routes(router);
    cluster_routes(router)
        .route_layer(axum::middleware::from_fn(super::oauth::response_not_cached))
        .fallback(json_errors::no_such_route)
        .layer(axum::middleware::map_response(
            json_errors::text_refusal_to_json,
        ))
}

fn user_and_realm_routes(router: axum::Router<Arc<AppState>>) -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    router
        .route("/users", get(admin_list_users).post(admin_create_user))
        .route("/users/bulk", post(admin_bulk_users))
        .route("/users/import", post(admin_import_users))
        .route("/users/export", get(admin_export_users))
        .route(
            "/users/{id}",
            get(admin_get_user)
                .patch(admin_update_user)
                .delete(admin_delete_user),
        )
        .route(
            "/users/{id}/password-email",
            post(admin_send_password_email),
        )
        .route("/realms", get(admin_list_realms).post(admin_create_realm))
        .route(
            "/realms/{id}",
            get(admin_get_realm)
                .patch(admin_update_realm)
                .delete(admin_delete_realm),
        )
        .route(
            "/realms/{id}/rotate-signing-key",
            post(admin_rotate_realm_signing_key),
        )
        .route(
            "/realms/{id}/replace-saml-key",
            post(admin_replace_saml_key),
        )
        .route("/realms/{id}/suspend", post(admin_suspend_realm))
        .route("/realms/{id}/move-users", post(admin_move_realm_users))
        .route("/realms/{id}/unsuspend", post(admin_unsuspend_realm))
        .route(
            "/realms/{id}/branding",
            get(admin_get_realm_branding).patch(admin_refuse_realm_setting),
        )
        .route(
            "/realms/{id}/email-templates",
            get(admin_list_realm_email_templates),
        )
        .route(
            "/realms/{id}/email-templates/{kind}",
            get(admin_get_realm_email_template)
                .put(admin_refuse_realm_setting)
                .delete(admin_refuse_realm_setting),
        )
}

fn client_audit_role_and_org_routes(
    router: axum::Router<Arc<AppState>>,
) -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, patch, post};
    router
        .route(
            "/applications",
            get(admin_list_clients).post(admin_register_client),
        )
        .route(
            "/applications/{id}",
            get(admin_get_client)
                .patch(admin_update_client)
                .delete(admin_delete_client),
        )
        .route(
            "/applications/{id}/regenerate-secret",
            post(admin_regenerate_client_secret),
        )
        .route("/users/{id}/consents", get(admin_list_user_consents))
        .route(
            "/users/{id}/consents/{client_id}",
            delete(admin_revoke_user_consent),
        )
        .route(
            "/users/{id}/effective-permissions",
            get(admin_get_user_effective_permissions),
        )
        .route("/audit", get(admin_list_audit))
        .route("/roles", get(admin_list_roles).post(admin_create_role))
        .route(
            "/roles/{id}/members",
            get(rbac_extras::admin_list_role_members),
        )
        .route("/permissions", get(rbac_extras::admin_list_permissions))
        .route("/audit/verify", post(rbac_extras::admin_verify_audit))
        .route(
            "/groups/{id}/roles",
            post(rbac_extras::admin_assign_group_role),
        )
        .route(
            "/users/{id}/permissions",
            get(rbac_extras::admin_list_user_permissions)
                .post(rbac_extras::admin_grant_user_permission),
        )
        .route(
            "/users/{id}/permissions/{permission}",
            delete(rbac_extras::admin_revoke_user_permission),
        )
        .route(
            "/organizations",
            get(orgs::admin_list_organizations).post(orgs::admin_create_organization),
        )
        .route(
            "/organizations/{id}",
            get(orgs::admin_get_organization)
                .patch(orgs::admin_update_organization)
                .delete(orgs::admin_delete_organization),
        )
        .route(
            "/organizations/{id}/members",
            get(org_members::admin_list_members).post(org_members::admin_add_member),
        )
        .route(
            "/organizations/{id}/members/{user_id}",
            patch(org_members::admin_update_member).delete(org_members::admin_remove_member),
        )
        .route(
            "/organizations/{id}/invitations",
            get(org_members::admin_list_invitations).post(org_members::admin_create_invitation),
        )
        .route(
            "/organizations/{id}/invitations/{invitation_id}",
            delete(org_members::admin_revoke_invitation),
        )
        .route(
            "/organizations/{id}/members/{user_id}/roles",
            get(orgs::admin_list_additional_roles).post(orgs::admin_add_additional_role),
        )
        .route(
            "/organizations/{id}/members/{user_id}/roles/{role_name}",
            delete(orgs::admin_remove_additional_role),
        )
}

fn role_group_and_webhook_routes(
    router: axum::Router<Arc<AppState>>,
) -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get};
    router
        .route(
            "/roles/{id}",
            get(admin_get_role)
                .patch(admin_update_role)
                .delete(admin_delete_role),
        )
        .route("/groups", get(admin_list_groups).post(admin_create_group))
        .route(
            "/groups/{id}",
            get(admin_get_group)
                .patch(admin_update_group)
                .delete(admin_delete_group),
        )
        .route(
            "/groups/{id}/members",
            get(admin_list_group_members).post(admin_add_group_member),
        )
        .route(
            "/groups/{id}/members/{member_id}",
            delete(admin_remove_group_member),
        )
        .route(
            "/users/{id}/roles",
            get(admin_list_user_assignments).post(admin_assign_role),
        )
        .route("/assignments/{id}", delete(admin_unassign_role))
        .route(
            "/webhooks",
            get(admin_list_webhooks).post(admin_create_webhook),
        )
        .route(
            "/webhooks/{id}",
            get(admin_get_webhook)
                .put(admin_update_webhook)
                .delete(admin_delete_webhook),
        )
        .route(
            "/webhooks/{id}/deliveries",
            get(admin_list_webhook_deliveries),
        )
}

fn backup_config_and_session_routes(
    router: axum::Router<Arc<AppState>>,
) -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, patch, post};
    router
        .route("/backup", post(admin_backup_create))
        .route(
            "/backup/restore",
            post(admin_backup_restore)
                .route_layer(DefaultBodyLimit::max(super::limits::restore_upload_limit())),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/required-actions",
            patch(admin_patch_user_required_actions),
        )
        .route("/realms/{id}/config", patch(admin_refuse_realm_setting))
        .route(
            "/realms/{realm_id}/cross-realm-policies",
            get(admin_list_cross_realm_policies).post(admin_create_cross_realm_policy),
        )
        .route(
            "/realms/{realm_id}/cross-realm-policies/{policy_id}",
            delete(admin_delete_cross_realm_policy),
        )
        .route("/sessions/{id}", delete(admin_revoke_session))
        .route("/users/{id}/sessions", get(admin_list_user_sessions))
}

fn cluster_routes(router: axum::Router<Arc<AppState>>) -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
    router
        .route(
            "/cluster/bootstrap",
            post(crate::protocol::cluster_admin::admin_cluster_bootstrap),
        )
        .route(
            "/cluster/status",
            get(crate::protocol::cluster_admin::admin_cluster_status),
        )
        .route(
            "/cluster/transfer-leadership",
            post(crate::protocol::cluster_admin::admin_cluster_transfer_leadership),
        )
        .route(
            "/cluster/members",
            get(crate::protocol::cluster_admin::admin_cluster_members)
                .post(crate::protocol::cluster_admin::admin_cluster_add_member),
        )
        .route(
            "/cluster/members/{node_id}",
            delete(crate::protocol::cluster_admin::admin_cluster_remove_member),
        )
        .route(
            "/cluster/members/{node_id}/promote",
            post(crate::protocol::cluster_admin::admin_cluster_promote_member),
        )
        .route(
            "/cluster/members/{node_id}/replace",
            post(crate::protocol::cluster_admin::admin_cluster_replace_member),
        )
}
#[cfg(feature = "dev-endpoints")]
fn bootstrap_quickstart(headers: &HeaderMap, access_token: &str, realm_id: &str) -> String {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| !h.is_empty())
        .unwrap_or("127.0.0.1:8420");
    format!(
        r#"# 1. Register an OAuth application
curl -fsS -X POST http://{host}/clients \
  -H "Authorization: Bearer {access_token}" \
  -H "X-Realm-ID: {realm_id}" \
  -H "Content-Type: application/json" \
  -d '{{"client_name":"my-app","redirect_uris":["https://myapp.example.com/callback"]}}'

# 2. Full PKCE flow — see docs/guides/getting-started.mdx"#
    )
}

#[cfg(feature = "dev-endpoints")]
pub(super) async fn admin_bootstrap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !state.dev_mode {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response();
    }

    let realm = match crate::protocol::dev_accounts::create_dev_realm(&state.identity).await {
        Ok(t) => t,
        Err(crate::identity::IdentityError::DuplicateRealmName) => {
            return rebootstrap_existing_dev_realm(&state, &headers).await;
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    bootstrap_new_dev_realm(&state, &headers, realm.id().clone()).await
}

#[cfg(feature = "dev-endpoints")]
async fn rebootstrap_existing_dev_realm(
    state: &AppState,
    headers: &HeaderMap,
) -> axum::response::Response {
    let bearer = match super::auth::extract_access_token(headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    let existing = match state
        .identity
        .get_realm_by_name(crate::protocol::dev_accounts::DEV_REALM_NAME)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "dev-realm missing after duplicate signal"})),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let rid = existing.id().clone();

    let Ok(claims) = state.identity.validate_token(&rid, &bearer) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid or expired token"})),
        )
            .into_response();
    };
    let proof = claims
        .sid
        .parse::<crate::core::SessionId>()
        .ok()
        .and_then(|sid| state.identity.get_session(&rid, &sid).ok().flatten())
        .map_or(crate::identity::MfaProof::None, |s| s.mfa_proof());

    if existing.status() != crate::identity::RealmStatus::Active {
        if let Err(e) = state
            .identity
            .update_realm(
                &rid,
                &crate::identity::UpdateRealmRequest {
                    status: Some(crate::identity::RealmStatus::Active),
                    ..Default::default()
                },
            )
            .await
        {
            return identity_error_to_response(&e).into_response();
        }
    }

    let (uid, totp_secret) = match existing_dev_realm_admin(state, &rid).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    rebootstrap_response(state, headers, &rid, &uid, totp_secret, proof).await
}

#[cfg(feature = "dev-endpoints")]
async fn rebootstrap_response(
    state: &AppState,
    headers: &HeaderMap,
    rid: &crate::core::RealmId,
    uid: &crate::core::UserId,
    totp_secret: String,
    proof: crate::identity::MfaProof,
) -> axum::response::Response {
    let session = match dev_session(state, rid, uid, proof).await {
        Ok(s) => s,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let tokens = match state.identity.issue_tokens(rid, uid, session.id()).await {
        Ok(t) => t,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let rid_str = rid.as_uuid().to_string();
    let at_str = tokens.access_token().to_string();
    let qs = bootstrap_quickstart(headers, &at_str, &rid_str);
    let admin_totp_secret = dev_seed_system_admin(state)
        .await
        .map(|(_, secret)| secret)
        .unwrap_or_default();
    let system_access_token = dev_system_admin_token(state, proof)
        .await
        .unwrap_or_default();
    (
        StatusCode::OK,
        Json(pb::BootstrapResponse {
            realm_id: rid_str,
            user_id: uid.as_uuid().to_string(),
            access_token: at_str,
            refresh_token: tokens.refresh_token().to_string(),
            quickstart: qs,
            admin_password: String::new(),
            system_access_token,
            system_realm_id: crate::identity::keys::system_realm_id()
                .as_uuid()
                .to_string(),
            totp_secret,
            admin_totp_secret,
        }),
    )
        .into_response()
}

#[cfg(feature = "dev-endpoints")]
async fn existing_dev_realm_admin(
    state: &AppState,
    rid: &crate::core::RealmId,
) -> Result<(crate::core::UserId, String), axum::response::Response> {
    let mut totp_secret = String::new();
    let admin = match crate::protocol::dev_accounts::existing_account(
        &state.identity,
        rid,
        crate::protocol::dev_accounts::DEV_REALM_ADMIN_EMAIL,
    )
    .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            let (new_uid, secret) = match crate::protocol::dev_accounts::provision_dev_realm_admin(
                &state.identity,
                state.rbac.as_ref(),
                rid,
                state.clock.now(),
            )
            .await
            {
                Ok(created) => created,
                Err(e) => return Err(identity_error_to_response(&e).into_response()),
            };
            totp_secret = secret;
            match state.identity.get_user(rid, &new_uid) {
                Ok(Some(u)) => u,
                Ok(None) => {
                    return Err(identity_error_to_response(
                        &crate::identity::IdentityError::UserNotFound,
                    )
                    .into_response())
                }
                Err(e) => return Err(identity_error_to_response(&e).into_response()),
            }
        }
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };
    Ok((admin.id().clone(), totp_secret))
}

#[cfg(feature = "dev-endpoints")]
async fn bootstrap_new_dev_realm(
    state: &AppState,
    headers: &HeaderMap,
    realm_id: crate::core::RealmId,
) -> axum::response::Response {
    let (user_id, totp_secret) = match crate::protocol::dev_accounts::provision_dev_realm_admin(
        &state.identity,
        state.rbac.as_ref(),
        &realm_id,
        state.clock.now(),
    )
    .await
    {
        Ok(created) => created,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let proof = crate::identity::MfaProof::Proved;

    let session = match dev_session(state, &realm_id, &user_id, proof).await {
        Ok(s) => s,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let tokens = match state
        .identity
        .issue_tokens(&realm_id, &user_id, session.id())
        .await
    {
        Ok(t) => t,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let realm_id_str = realm_id.as_uuid().to_string();
    let access_token_str = tokens.access_token().to_string();
    let quickstart = bootstrap_quickstart(headers, &access_token_str, &realm_id_str);

    let (admin_password, admin_totp_secret) =
        dev_seed_system_admin(state).await.unwrap_or_default();
    let system_access_token = dev_system_admin_token(state, proof)
        .await
        .unwrap_or_default();
    (
        StatusCode::OK,
        Json(pb::BootstrapResponse {
            realm_id: realm_id_str,
            user_id: user_id.as_uuid().to_string(),
            access_token: access_token_str,
            refresh_token: tokens.refresh_token().to_string(),
            quickstart,
            admin_password,
            system_access_token,
            system_realm_id: crate::identity::keys::system_realm_id()
                .as_uuid()
                .to_string(),
            totp_secret,
            admin_totp_secret,
        }),
    )
        .into_response()
}
