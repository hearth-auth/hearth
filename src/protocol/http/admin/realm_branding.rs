use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Serialize;

use crate::core::RealmId;
use crate::identity::email::EmailBranding;
use crate::identity::RealmConfig;

use super::super::{extract_admin_auth, require_admin_permission, AppState};
use super::common::{parse_realm_id, require_realm, scoped_realm};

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
