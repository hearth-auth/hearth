use super::*;

mod audit;
mod audit_actions;
mod config_editor;
mod system;

use audit_actions::{action_category, action_label};

pub use audit::{
    admin_api_audit_config_get, admin_api_audit_config_put, admin_api_audit_events,
    admin_api_audit_prune, admin_audit_export, admin_audit_list, admin_audit_verify_integrity,
    prune_cutoff_timestamp, AuditFilterParams, AuditRow, UpdateAuditRetentionBody,
};
use audit::{build_metadata_pills, resolve_audit_actor, resolve_audit_resource};
pub use config_editor::{
    admin_config_editor, admin_config_editor_apply, admin_config_editor_export,
    admin_config_editor_preview, admin_config_editor_visual_apply,
    admin_config_editor_visual_export, admin_config_editor_visual_preview,
    admin_config_editor_visual_validate, ConfigEditorForm, ConfigEditorParams, VisualApplyQuery,
};
pub use system::{admin_system_info, admin_test_email, TestEmailForm};

#[derive(Debug, Default, Deserialize)]
pub struct RealmListParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
}

impl RealmListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn as_page_request(&self) -> crate::core::PageRequest {
        crate::core::PageRequest::from_page_number(
            self.page.unwrap_or(1),
            self.per_page_validated(),
        )
    }

    fn sort_field(&self) -> Option<crate::identity::search::RealmSortField> {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::identity::search::RealmSortField::from_param)
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or_default()
    }
}

#[derive(Template)]
#[template(path = "ui/admin/realms/list.html")]
struct RealmListTemplate {
    realms: Vec<Realm>,
    pagination: PaginationView,
    search_query: String,
    sort_field: String,
    sort_dir: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_realms_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    DedupQuery(params): DedupQuery<RealmListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let sort_field = params.sort_field();
    let sort_dir = params.sort_dir();
    let has_search = search_query.len() >= 2;
    let has_sort = sort_field.is_some();

    let result = if has_search || has_sort {
        state
            .identity
            .search_realms(
                &search_query,
                &params.as_page_request(),
                sort_field,
                sort_dir,
            )
            .await
    } else {
        state.identity.list_realms(&params.as_page_request()).await
    };

    match result {
        Ok(page) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let preserved = super::pagination::join_params(&[
                super::pagination::encode_param("q", &search_query),
                super::pagination::encode_param("sort", &sort_field_str),
                super::pagination::encode_param("dir", &sort_dir_str),
            ]);
            let pagination = PaginationView::new(&page, "/ui/admin/realms", preserved);
            render(&RealmListTemplate {
                realms: page.items,
                pagination,
                search_query,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                chrome: true,
                active: "realms",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "list_realms failed");
            super::handlers_common::server_error()
        }
    }
}

struct RealmAdminView {
    user_id: String,
    display_name: String,
    email: String,
    is_system_admin: bool,
}

#[derive(Template)]
#[template(path = "ui/admin/realms/detail.html")]
struct RealmDetailTemplate {
    realm: Realm,
    mfa_off: bool,
    access_token_ttl_display: Option<String>,
    refresh_token_ttl_display: Option<String>,
    lockout_duration_display: Option<String>,
    session_ttl_display: Option<String>,
    password_memory_cost_display: Option<String>,
    admins: Vec<RealmAdminView>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_realm_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_id = target.id().clone();

    match state.identity.get_realm(&realm_id).await {
        Ok(Some(realm)) => {
            let cfg = realm.config();
            let access_token_ttl_display = cfg.access_token_ttl_micros.map(format_micros_human);
            let refresh_token_ttl_display = cfg.refresh_token_ttl_micros.map(format_micros_human);
            let lockout_duration_display = cfg.lockout_duration_micros.map(format_micros_human);
            let session_ttl_display = cfg.session_ttl_micros.map(format_micros_human);
            let password_memory_cost_display = cfg.password_memory_cost.map(format_kib_human);
            let admins = resolve_realm_admins(&state, realm.id());
            let product_name = state.product_name_for(realm.id());
            let mfa_off = !crate::identity::realm_requires_mfa(realm.config());
            render(&RealmDetailTemplate {
                realm,
                mfa_off,
                access_token_ttl_display,
                refresh_token_ttl_display,
                lockout_duration_display,
                session_ttl_display,
                password_memory_cost_display,
                admins,
                chrome: true,
                active: "overview",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name,
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Ok(None) => super::handlers_common::not_found_authed(&state, &session, "Realm not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_realm failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_realm_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_id = target.id().clone();

    match state.identity.get_realm(&realm_id).await {
        Ok(Some(_)) => match state.identity.delete_realm(&realm_id).await {
            Ok(()) => {
                audit_realm_event(&state, &session, &realm_id, "delete");
                Redirect::to("/ui/admin/realms").into_response()
            }
            Err(IdentityError::RealmNotFound) => {
                super::handlers_common::not_found("Realm not found")
            }
            Err(e @ (IdentityError::RealmNotArchived | IdentityError::RealmRestoreRunning)) => {
                super::handlers_common::bad_request(&e.to_string())
            }
            Err(e) => {
                tracing::warn!(error = %e, "delete_realm failed");
                super::handlers_common::server_error()
            }
        },
        Ok(None) => super::handlers_common::not_found("Realm not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_realm failed");
            super::handlers_common::server_error()
        }
    }
}

fn audit_realm_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    op: &'static str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::RealmCreated,
        "update" => AuditAction::RealmUpdated,
        "delete" => AuditAction::RealmDeleted,
        _ => return,
    };
    let scope_realm = if op == "delete" {
        crate::identity::keys::system_realm_id()
    } else {
        realm_id.clone()
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: scope_realm,
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "realm".to_string(),
        resource_id: realm_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "via": "ui" }),
        )),
    }) {
        tracing::warn!(error = %e, "realm admin audit append failed");
    }
}

async fn build_audit_rows(
    state: &Arc<WebState>,
    target: &TargetRealm,
    events: Vec<crate::audit::AuditEvent>,
) -> Vec<AuditRow> {
    let mut actor_cache: std::collections::HashMap<String, (String, Option<String>)> =
        std::collections::HashMap::new();
    let mut resource_cache: std::collections::HashMap<(String, String), (String, Option<String>)> =
        std::collections::HashMap::new();
    let mut prev_hash = String::new();
    let realm_name = target.0.name().to_string();
    let now = state.clock.now();
    let mut rows: Vec<AuditRow> = Vec::with_capacity(events.len());
    for e in events.into_iter().rev() {
        rows.push({
            let (actor_display, actor_url) =
                resolve_audit_actor(state, target.id(), &realm_name, &e.actor, &mut actor_cache);
            let (resource_display, resource_url) = resolve_audit_resource(
                state,
                target.id(),
                &realm_name,
                &e.resource_type,
                &e.resource_id,
                &mut resource_cache,
            )
            .await;
            let metadata_json = e
                .metadata
                .as_ref()
                .and_then(|m| serde_json::to_string_pretty(m).ok())
                .unwrap_or_default();
            let (metadata_pills, metadata_extra) =
                build_metadata_pills(&e.action, e.metadata.as_ref());
            let hash = e.integrity_hash.clone();
            let previous_hash = std::mem::replace(&mut prev_hash, hash.clone());
            let action_label = action_label(&e.action);
            let action_category = action_category(&e.action);
            let action_high_severity =
                e.action.failure_policy() == crate::audit::AuditFailurePolicy::FailOperation;
            AuditRow {
                timestamp_display: format_ts(e.timestamp),
                timestamp_iso: super::super::format_ts_iso(e.timestamp),
                timestamp_relative: format_ts_relative(e.timestamp, now),
                action_label,
                action_category,
                action_high_severity,
                actor_display,
                actor_url,
                resource_display,
                resource_url,
                metadata_json,
                metadata_pills,
                metadata_extra,
                previous_hash,
                hash,
                chain_valid: None,
                event: e,
            }
        });
    }
    rows.reverse();
    rows
}

fn escape_json_for_script(json: &str) -> String {
    json.replace("</", r"<\/")
}

fn resolve_realm_admins(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<RealmAdminView> {
    let mut out = Vec::new();

    if let Ok(Some(role)) = state.rbac.get_role_by_name(realm_id, "realm.admin") {
        collect_role_members(state, realm_id, &role.id, false, &mut out);
    }

    let system_id = crate::identity::keys::system_realm_id();
    if realm_id.as_uuid() != system_id.as_uuid() {
        if let Ok(Some(role)) = state.rbac.get_role_by_name(&system_id, "realm.admin") {
            collect_role_members(state, &system_id, &role.id, true, &mut out);
        }
    }

    out.sort_by(|a, b| {
        a.email
            .cmp(&b.email)
            .then(a.is_system_admin.cmp(&b.is_system_admin))
    });
    out.dedup_by(|a, b| a.email == b.email);
    out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    out
}

fn collect_role_members(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    role_id: &crate::rbac::RoleId,
    is_system_admin: bool,
    out: &mut Vec<RealmAdminView>,
) {
    let mut cursor: Option<String> = None;
    loop {
        let page = match state
            .rbac
            .list_role_members(realm_id, role_id, cursor.as_deref(), 100)
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list realm admins: list_role_members failed");
                return;
            }
        };
        for member in page.items {
            let crate::rbac::RoleSubject::User(uid) = member else {
                continue;
            };
            let Ok(Some(user)) = state.identity.get_user(realm_id, &uid) else {
                continue;
            };
            let display_name = if user.display_name().is_empty() {
                user.email().to_string()
            } else {
                user.display_name().to_string()
            };
            out.push(RealmAdminView {
                user_id: uid.as_uuid().to_string(),
                display_name,
                email: user.email().to_string(),
                is_system_admin,
            });
        }
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RealmAdminGrantForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub user_id: String,
}

pub async fn admin_realm_admin_grant(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<RealmAdminGrantForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_id = target.id().clone();
    let Ok(user_uuid) = form.user_id.trim().parse::<uuid::Uuid>() else {
        return super::handlers_common::bad_request("Invalid user ID");
    };
    let target_user = crate::core::UserId::new(user_uuid);

    match state.identity.get_user(&realm_id, &target_user) {
        Ok(Some(_)) => {}
        Ok(None) => return super::handlers_common::not_found("User not found in this realm"),
        Err(e) => {
            tracing::warn!(error = %e, "grant realm admin: get_user failed");
            return super::handlers_common::server_error();
        }
    }

    if check_user_admin(&state, &realm_id, &target_user) {
        return Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response();
    }

    if let Err(e) = set_user_admin(&state, &realm_id, &target_user, true) {
        tracing::warn!(error = %e, "grant realm admin failed");
        return super::handlers_common::server_error();
    }
    audit_role_event(
        &state,
        &session,
        &realm_id,
        &target_user,
        true,
        "hearth",
        "admin",
        "admin",
    );
    Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response()
}

pub async fn admin_realm_admin_revoke(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, uid)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_id = target.id().clone();
    let Ok(user_uuid) = uid.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("User not found");
    };
    let target_user = crate::core::UserId::new(user_uuid);

    if session.user_id == target_user {
        return super::handlers_common::bad_request(
            "Refusing to revoke your own admin role — have another admin do it.",
        );
    }

    if !check_user_admin(&state, &realm_id, &target_user) {
        return Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response();
    }

    if let Err(e) = set_user_admin(&state, &realm_id, &target_user, false) {
        tracing::warn!(error = %e, "revoke realm admin failed");
        return super::handlers_common::server_error();
    }
    audit_role_event(
        &state,
        &session,
        &realm_id,
        &target_user,
        false,
        "hearth",
        "admin",
        "admin",
    );
    Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRealmConfigBody {
    #[serde(default)]
    pub default_required_actions: Option<Vec<String>>,
    pub mfa_methods: Option<Vec<String>>,
    pub email_otp_expiry_seconds: Option<u64>,
    pub email_otp_max_attempts: Option<u32>,
}

pub async fn admin_api_realm_config_patch(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    axum::Json(raw): axum::Json<serde_json::Value>,
) -> Response {
    use crate::identity::{RequiredAction, UpdateRealmRequest};

    let body: PatchRealmConfigBody = match serde_json::from_value(raw) {
        Ok(b) => b,
        Err(e) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let actions: Option<Vec<RequiredAction>> = match &body.default_required_actions {
        None => None,
        Some(strs) => {
            let mut parsed = Vec::with_capacity(strs.len());
            for s in strs {
                match serde_json::from_value::<RequiredAction>(serde_json::Value::String(s.clone()))
                {
                    Ok(a) => parsed.push(a),
                    Err(_) => {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(
                                serde_json::json!({ "error": format!("unknown action type: {s}") }),
                            ),
                        )
                            .into_response();
                    }
                }
            }
            Some(parsed)
        }
    };

    let mut config = target.0.config().clone();
    if let Some(actions) = actions {
        config.default_required_actions = actions;
    }
    if let Some(methods) = body.mfa_methods {
        if let Err(reason) = crate::config::check_mfa_methods(&methods) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": reason })),
            )
                .into_response();
        }
        config.mfa_methods = if methods.is_empty() {
            None
        } else {
            Some(methods)
        };
    }
    if let Some(v) = body.email_otp_expiry_seconds {
        config.email_otp_expiry_seconds = Some(v);
    }
    if let Some(v) = body.email_otp_max_attempts {
        config.email_otp_max_attempts = Some(v);
    }

    match state
        .identity
        .update_realm(
            target.id(),
            &UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .await
    {
        Ok(realm) => axum::Json(realm).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "update_realm failed in realm_config_patch");
            super::handlers_common::server_error()
        }
    }
}

#[cfg(test)]
mod metadata_pill_tests;

#[cfg(test)]
mod action_label_tests;

#[cfg(test)]
mod action_category_tests;
