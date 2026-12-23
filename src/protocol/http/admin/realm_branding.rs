use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::audit::CreateAuditEvent;
use crate::core::RealmId;
use crate::identity::email::{validate_email_template, EmailBranding, LocalizedEmailTemplate};
use crate::identity::{RealmConfig, UpdateRealmRequest};

use super::super::{
    extract_admin_auth, identity_error_to_response, require_admin_permission, AppState,
};
use super::common::{parse_realm_id, require_realm, scoped_realm};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchRealmBrandingRequest {
    #[serde(default)]
    logo_url: Option<String>,
    #[serde(default)]
    primary_color: Option<String>,
    #[serde(default)]
    email_branding: Option<EmailBranding>,
}

#[derive(Debug, Serialize)]
struct RealmBrandingResponse {
    logo_url: Option<String>,
    primary_color: Option<String>,
    email_branding: Option<EmailBranding>,
}

fn served_logo_url(realm_id: &RealmId, config: &RealmConfig) -> Option<String> {
    config
        .logo_url
        .as_ref()
        .map(|_| format!("/ui/static/realm-logo/{}", realm_id.as_uuid()))
}

pub(super) async fn admin_get_realm_branding(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let cfg = realm.config();
    (
        StatusCode::OK,
        Json(RealmBrandingResponse {
            logo_url: served_logo_url(&realm_id, cfg),
            primary_color: cfg.primary_color.clone(),
            email_branding: cfg.email_branding.clone(),
        }),
    )
        .into_response()
}

pub(super) async fn admin_patch_realm_branding(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PatchRealmBrandingRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    if let Some(color) = body.primary_color.as_deref() {
        if !color.starts_with('#') || (color.len() != 4 && color.len() != 7) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_color",
                    "message": "primary_color must be a CSS hex color (#RGB or #RRGGBB)"
                })),
            )
                .into_response();
        }
    }

    let mut new_config = realm.config().clone();
    if body.logo_url.is_some() {
        new_config.logo_url = body.logo_url;
    }
    if body.primary_color.is_some() {
        new_config.primary_color = body.primary_color;
    }
    if body.email_branding.is_some() {
        new_config.email_branding = body.email_branding;
    }

    match state
        .identity
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(new_config),
                ..UpdateRealmRequest::default()
            },
        )
        .await
    {
        Ok(updated) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api", "op": "patch_branding"}),
                    )),
                },
            );
            let cfg = updated.config();
            (
                StatusCode::OK,
                Json(RealmBrandingResponse {
                    logo_url: served_logo_url(&realm_id, cfg),
                    primary_color: cfg.primary_color.clone(),
                    email_branding: cfg.email_branding.clone(),
                }),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_list_realm_email_templates(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    (StatusCode::OK, Json(realm.config().email_templates.clone())).into_response()
}

pub(super) async fn admin_get_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    match realm.config().email_templates.get(&kind) {
        Some(tmpl) => (StatusCode::OK, Json(tmpl.clone())).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "template not found"})),
        )
            .into_response(),
    }
}

pub(super) async fn admin_put_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
    Json(body): Json<LocalizedEmailTemplate>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    let fields_to_validate: Vec<(&str, &str)> = {
        let mut v = Vec::new();
        if let Some(ref s) = body.default.subject {
            v.push(("default.subject", s.as_str()));
        }
        if let Some(ref s) = body.default.html_body {
            v.push(("default.html_body", s.as_str()));
        }
        if let Some(ref s) = body.default.text_body {
            v.push(("default.text_body", s.as_str()));
        }
        for (locale, lb) in &body.locales {
            if let Some(ref s) = lb.subject {
                v.push((locale.as_str(), s.as_str()));
            }
            if let Some(ref s) = lb.html_body {
                v.push((locale.as_str(), s.as_str()));
            }
            if let Some(ref s) = lb.text_body {
                v.push((locale.as_str(), s.as_str()));
            }
        }
        v
    };

    for (_field, text) in &fields_to_validate {
        if let Err(e) = validate_email_template(&kind, text) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_template",
                    "message": format!("{e}")
                })),
            )
                .into_response();
        }
    }

    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut new_config = realm.config().clone();
    new_config.email_templates.insert(kind.clone(), body);

    match state
        .identity
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(new_config),
                ..UpdateRealmRequest::default()
            },
        )
        .await
    {
        Ok(updated) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api", "op": "put_email_template", "kind": kind}),
                    )),
                },
            );
            match updated.config().email_templates.get(&kind) {
                Some(tmpl) => (StatusCode::OK, Json(tmpl.clone())).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            }
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !realm.config().email_templates.contains_key(&kind) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "template not found"})),
        )
            .into_response();
    }
    let mut new_config = realm.config().clone();
    new_config.email_templates.remove(&kind);

    match state
        .identity
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(new_config),
                ..UpdateRealmRequest::default()
            },
        )
        .await
    {
        Ok(_) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api", "op": "delete_email_template", "kind": kind}),
                    )),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
