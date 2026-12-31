use tokio_stream::StreamExt as _;

use crate::audit::{AuditError, AuditEvent};

use super::*;
use crate::identity::audit_prune::realm_retention;
use crate::protocol::admin_auth::ExportRateLimitOutcome;
use crate::rbac::Permission;

pub struct AuditRow {
    pub event: crate::audit::AuditEvent,
    pub timestamp_display: String,
    pub timestamp_iso: String,
    pub timestamp_relative: String,
    pub action_label: &'static str,
    pub action_category: &'static str,
    pub action_high_severity: bool,
    pub actor_display: String,
    pub actor_url: Option<String>,
    pub resource_display: String,
    pub resource_url: Option<String>,
    pub metadata_json: String,
    pub metadata_pills: Vec<(String, String)>,
    pub metadata_extra: usize,
    pub previous_hash: String,
    pub hash: String,
    pub chain_valid: Option<bool>,
}

pub(super) fn build_metadata_pills(
    action: &crate::audit::AuditAction,
    metadata: Option<&serde_json::Value>,
) -> (Vec<(String, String)>, usize) {
    use crate::audit::AuditAction as A;
    const LIMIT: usize = 3;

    let Some(obj) = metadata.and_then(|v| v.as_object()) else {
        return (Vec::new(), 0);
    };

    let priority: &[&str] = match action {
        A::SessionCreated => &["ip", "user_agent"],
        A::ClientConsentGranted | A::ClientConsentRevoked => &["client_id", "scopes"],
        A::CredentialChanged => &["method"],
        A::FederationLoginCompleted => &["provider", "external_id"],
        _ => &[],
    };

    let mut pills: Vec<(String, String)> = Vec::with_capacity(LIMIT);
    let mut used: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for &key in priority {
        if pills.len() == LIMIT {
            break;
        }
        if let Some(v) = obj.get(key) {
            pills.push((humanize_pill_key(key), pill_display_value(key, v)));
            used.insert(key);
        }
    }
    for (k, v) in obj {
        if pills.len() == LIMIT {
            break;
        }
        if used.contains(k.as_str()) {
            continue;
        }
        pills.push((humanize_pill_key(k), pill_display_value(k, v)));
    }

    let extra = obj.len().saturating_sub(pills.len());
    (pills, extra)
}

fn humanize_pill_key(key: &str) -> String {
    match key {
        "ip" => "IP".to_string(),
        "user_agent" => "Agent".to_string(),
        "client_id" => "Client".to_string(),
        "scopes" => "Scopes".to_string(),
        "method" => "Method".to_string(),
        "provider" => "Provider".to_string(),
        "external_id" => "Ext ID".to_string(),
        "via" => "Via".to_string(),
        "email" => "Email".to_string(),
        "realm_id" => "Realm".to_string(),
        "org_id" => "Org".to_string(),
        "role" => "Role".to_string(),
        other => other
            .split('_')
            .map(|w| {
                let mut c = w.chars();
                match c.next() {
                    None => String::new(),
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn pill_display_value(key: &str, v: &serde_json::Value) -> String {
    if key == "via" {
        if let serde_json::Value::String(s) = v {
            return match s.as_str() {
                "admin_api" | "api" | "admin" => "Admin API",
                "ui" => "UI",
                "scim" => "SCIM",
                "self" => "Self-service",
                "dynamic_registration" => "Dynamic Reg.",
                other => return truncate_pill_value(&serde_json::Value::String(other.to_string())),
            }
            .to_string();
        }
    }
    truncate_pill_value(v)
}

pub(super) fn truncate_pill_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => truncate_chars(s, 24),
        other => truncate_chars(&other.to_string(), 20),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars * 4 + 3));
    for (i, c) in s.chars().enumerate() {
        if i == max_chars {
            out.push('…');
            return out;
        }
        out.push(c);
    }
    out
}

pub(super) fn resolve_audit_actor(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    realm_name: &str,
    actor: &str,
    cache: &mut std::collections::HashMap<String, (String, Option<String>)>,
) -> (String, Option<String>) {
    if actor == "system" {
        return ("system".to_string(), None);
    }
    if let Some(hit) = cache.get(actor) {
        return hit.clone();
    }
    let resolved: (String, Option<String>) = match uuid::Uuid::parse_str(actor) {
        Ok(uuid) => {
            let user_id = crate::core::UserId::new(uuid);
            let from_event_realm = state
                .identity
                .get_user(realm_id, &user_id)
                .ok()
                .flatten()
                .map(|u| {
                    let url = format!("/ui/admin/realms/{realm_name}/users/{}", u.id().as_uuid());
                    (u.email().to_string(), Some(url))
                });
            from_event_realm
                .or_else(|| {
                    let system = crate::identity::keys::system_realm_id();
                    if &system == realm_id {
                        return None;
                    }
                    state
                        .identity
                        .get_user(&system, &user_id)
                        .ok()
                        .flatten()
                        .map(|u| (u.email().to_string(), None))
                })
                .unwrap_or_else(|| (actor.to_string(), None))
        }
        Err(_) => (actor.to_string(), None),
    };
    cache.insert(actor.to_string(), resolved.clone());
    resolved
}

pub(super) async fn resolve_audit_resource(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    realm_name: &str,
    resource_type: &str,
    resource_id: &str,
    cache: &mut std::collections::HashMap<(String, String), (String, Option<String>)>,
) -> (String, Option<String>) {
    let key = (resource_type.to_string(), resource_id.to_string());
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    let resolved: Option<(String, Option<String>)> = match resource_type {
        "user" => uuid::Uuid::parse_str(resource_id).ok().and_then(|u| {
            state
                .identity
                .get_user(realm_id, &crate::core::UserId::new(u))
                .ok()
                .flatten()
                .map(|user| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/users/{}",
                        user.id().as_uuid()
                    );
                    (user.email().to_string(), Some(url))
                })
        }),
        "realm" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_realm(&RealmId::new(u))
                .await
                .ok()
                .flatten()
                .map(|r| {
                    let name = r.name().to_string();
                    let url = format!("/ui/admin/realms/{name}");
                    (name, Some(url))
                }),
            None => None,
        },
        "org" | "organization" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_organization(realm_id, &crate::core::OrganizationId::new(u))
                .await
                .ok()
                .flatten()
                .map(|o| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/organizations/{}",
                        o.id().as_uuid()
                    );
                    (o.name().to_string(), Some(url))
                }),
            None => None,
        },
        "client" | "application" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_client(realm_id, &crate::core::ClientId::new(u))
                .await
                .ok()
                .flatten()
                .map(|c| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/applications/{}",
                        c.client_id().as_uuid()
                    );
                    (c.client_name().to_string(), Some(url))
                }),
            None => None,
        },
        "group" => uuid::Uuid::parse_str(resource_id).ok().and_then(|u| {
            state
                .rbac
                .get_group(realm_id, &crate::rbac::GroupId::new(u))
                .ok()
                .flatten()
                .map(|g| {
                    let url = format!("/ui/admin/realms/{realm_name}/groups/{}", g.id.as_uuid());
                    (g.name, Some(url))
                })
        }),
        "session" => {
            let short = resource_id.get(..8).unwrap_or(resource_id);
            let url = format!("/ui/admin/realms/{realm_name}/sessions");
            Some((format!("{short}…"), Some(url)))
        }
        _ => None,
    };
    let entry = resolved.unwrap_or_else(|| {
        let short = resource_id.get(..8).unwrap_or(resource_id);
        let label = match resource_type {
            "user" => format!("Deleted user ({short}…)"),
            "org" | "organization" => format!("Deleted org ({short}…)"),
            "client" | "application" => format!("Deleted app ({short}…)"),
            "group" => format!("Deleted group ({short}…)"),
            "realm" => format!("Deleted realm ({short}…)"),
            _ => format!("{short}…"),
        };
        (label, None)
    });
    cache.insert(key, entry.clone());
    entry
}

#[derive(Debug, Deserialize)]
pub struct AuditFilterParams {
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::handlers_common::empty_string_as_none"
    )]
    pub limit: Option<usize>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
}

fn parse_date_to_timestamp(date_str: &str) -> Option<crate::core::Timestamp> {
    use time::format_description::well_known::Iso8601;
    let day = time::Date::parse(date_str, &Iso8601::DATE).ok()?;
    let seconds = day.midnight().assume_utc().unix_timestamp();
    (seconds >= 0).then(|| crate::core::Timestamp::from_micros(seconds * 1_000_000))
}

#[derive(Template)]
#[template(path = "ui/admin/audit/list.html")]
struct AuditListTemplate {
    events: Vec<AuditRow>,
    realm_name: String,
    form_actor: String,
    form_action: String,
    form_start_date: String,
    form_end_date: String,
    form_limit: String,
    form_agent_id: String,
    form_tool: String,
    export_query: String,
    available_actions: Vec<(&'static str, &'static str)>,
    flash_message: Option<String>,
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

#[derive(Template)]
#[template(path = "ui/admin/audit/_rows.html")]
struct AuditRowsTemplate {
    events: Vec<AuditRow>,
}

pub async fn admin_audit_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    htmx: super::templates::IsHtmx,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let limit = params.limit.unwrap_or(50).min(200);
    let export_query = export_query(&params);
    let query = match audit_filter_query(&state, target.id(), &params, limit) {
        Ok(query) => query,
        Err(reason) => {
            let page = format!("/ui/admin/realms/{}/audit?{export_query}", target.0.name());
            let answer = super::handlers_common::bad_request(&reason);
            return ([("HX-Redirect", page)], answer).into_response();
        }
    };

    match crate::audit::recent(&state.audit, query).await {
        Ok(events) => {
            let rows = build_audit_rows(&state, &target, events).await;
            if htmx.0 {
                render(&AuditRowsTemplate { events: rows })
            } else {
                render(&AuditListTemplate {
                    events: rows,
                    realm_name: target.0.name().to_string(),
                    form_actor: params.actor.unwrap_or_default(),
                    form_action: params.action.unwrap_or_default(),
                    form_start_date: params.start_date.unwrap_or_default(),
                    form_end_date: params.end_date.unwrap_or_default(),
                    form_limit: limit.to_string(),
                    form_agent_id: params.agent_id.unwrap_or_default(),
                    form_tool: params.tool.unwrap_or_default(),
                    export_query,
                    available_actions: crate::audit::AuditAction::all()
                        .into_iter()
                        .map(|a| (a.as_str(), action_label(&a)))
                        .collect(),
                    flash_message: None,
                    chrome: true,
                    active: "audit",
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
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit query failed");
            super::handlers_common::server_error()
        }
    }
}

fn export_query(params: &AuditFilterParams) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (name, value) in [
        ("actor", &params.actor),
        ("action", &params.action),
        ("start_date", &params.start_date),
        ("end_date", &params.end_date),
        ("agent_id", &params.agent_id),
        ("tool", &params.tool),
    ] {
        if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
            query.append_pair(name, value);
        }
    }
    query.finish()
}

fn audit_filter_query(
    state: &WebState,
    realm_id: &RealmId,
    params: &AuditFilterParams,
    limit: usize,
) -> Result<crate::audit::AuditQuery, String> {
    let date = |name: &str, value: &Option<String>| {
        let value = value.as_deref().filter(|s| !s.is_empty());
        value
            .map(|day| {
                parse_date_to_timestamp(day)
                    .ok_or_else(|| format!("{name} must be a date such as 2026-05-01, not '{day}'"))
            })
            .transpose()
    };
    let action = params.action.as_deref().filter(|s| !s.is_empty());
    let actor = params.actor.as_deref().map(str::trim);
    let operators = RealmId::new(uuid::Uuid::nil());
    Ok(crate::audit::AuditQuery {
        realm_id: realm_id.clone(),
        start_time: date("start_date", &params.start_date)?,
        end_time: date("end_date", &params.end_date)?.map(|t| t.add_micros(86_400 * 1_000_000)),
        actor: actor
            .filter(|s| !s.is_empty())
            .map(|actor| {
                let realms = [realm_id, &operators];
                crate::protocol::audit_log::actor_named(&state.identity, &realms, actor)
            })
            .transpose()?,
        action: action.map(str::parse).transpose()?,
        limit: Some(limit),
        agent_id: crate::protocol::audit_log::agent_filter(params.agent_id.as_deref())?,
        tool: crate::protocol::audit_log::tool_filter(params.tool.as_deref()),
    })
}

fn refused_filter(reason: &str) -> Response {
    let body = serde_json::json!({ "error": "invalid_request", "error_description": reason });
    (StatusCode::BAD_REQUEST, axum::response::Json(body)).into_response()
}

pub async fn admin_audit_verify_integrity(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<super::users::CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    match crate::audit::off_thread::verify_integrity(&state.audit, target.id().clone()).await {
        Ok(true) => render(&AuditListTemplate {
            events: Vec::new(),
            realm_name: target.0.name().to_string(),
            form_actor: String::new(),
            form_action: String::new(),
            form_start_date: String::new(),
            form_end_date: String::new(),
            form_limit: "50".to_string(),
            form_agent_id: String::new(),
            form_tool: String::new(),
            export_query: String::new(),
            available_actions: crate::audit::AuditAction::all()
                .into_iter()
                .map(|a| (a.as_str(), action_label(&a)))
                .collect(),
            flash_message: Some("Audit chain integrity verified successfully.".to_string()),
            chrome: true,
            active: "audit",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }),
        Ok(false) => render(&AuditListTemplate {
            events: Vec::new(),
            realm_name: target.0.name().to_string(),
            form_actor: String::new(),
            form_action: String::new(),
            form_start_date: String::new(),
            form_end_date: String::new(),
            form_limit: "50".to_string(),
            form_agent_id: String::new(),
            form_tool: String::new(),
            export_query: String::new(),
            available_actions: crate::audit::AuditAction::all()
                .into_iter()
                .map(|a| (a.as_str(), action_label(&a)))
                .collect(),
            flash_message: Some(
                "Integrity violation detected! The audit chain may have been tampered with."
                    .to_string(),
            ),
            chrome: true,
            active: "audit",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }),
        Err(e) => {
            tracing::warn!(error = %e, "audit verify_integrity failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_api_audit_events(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let limit = params.limit.unwrap_or(200).min(1000);
    let query = match audit_filter_query(&state, target.id(), &params, limit) {
        Ok(query) => query,
        Err(reason) => return refused_filter(&reason),
    };

    let result = if query.start_time.is_none() {
        crate::audit::recent(&state.audit, query).await
    } else {
        crate::audit::off_thread::query(&state.audit, query).await
    };
    match result {
        Ok(events) => {
            let count = events.len();
            axum::response::Json(serde_json::json!({
                "realm_id": target.id().as_uuid().to_string(),
                "count": count,
                "events": events,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit api query failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_audit_export(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    if crate::protocol::web::security::sent_by_another_site(&headers) {
        let page = super::handlers_common::ForbiddenTemplate {
            detail: "Start the export from the audit page of this console.",
            is_admin: true,
            ..super::handlers_common::ForbiddenTemplate::new(Some(session.user_email.clone()))
        };
        return super::templates::render_status(&page, StatusCode::FORBIDDEN);
    }
    let mut query = match audit_filter_query(&state, target.id(), &params, 0) {
        Ok(query) => query,
        Err(reason) => return refused_filter(&reason),
    };
    query.limit = params.limit;
    if let Err(refusal) = begin_export(&state, &session, &target.0, "audit").await {
        return refusal;
    }

    let use_csv = params.format.as_deref() == Some("csv");
    let mut pages = crate::audit::off_thread::export(&state.audit, query);
    let first = match pages.next().await {
        Some(Ok(page)) => page,
        Some(Err(e)) => {
            tracing::warn!(error = %e, "audit export query failed");
            return super::handlers_common::server_error();
        }
        None => Vec::new(),
    };
    let encode = move |events: &[AuditEvent]| {
        if use_csv {
            Ok(csv_rows(events))
        } else {
            ndjson_rows(events)
        }
    };
    let head = if use_csv { CSV_HEAD } else { "" };
    let body = tokio_stream::once(Ok(head.to_owned()))
        .chain(tokio_stream::once(encode(&first)))
        .chain(pages.map(move |page| encode(&page?)))
        .map(|chunk| chunk.inspect_err(|e| tracing::warn!(error = %e, "audit export broke off")));

    let (extension, content_type) = if use_csv {
        ("csv", "text/csv; charset=utf-8")
    } else {
        ("ndjson", "application/x-ndjson")
    };
    let realm_slug = target.0.name();
    let today = format_today_date(state.clock.now());
    let disposition = format!("attachment; filename=\"audit-{realm_slug}-{today}.{extension}\"");
    axum::response::Response::builder()
        .status(200)
        .header("Content-Type", content_type)
        .header("Content-Disposition", disposition)
        .body(axum::body::Body::from_stream(body))
        .unwrap_or_else(|_| super::handlers_common::server_error())
}

pub(in crate::protocol::web::admin) async fn begin_export(
    state: &WebState,
    session: &super::auth::UiSession,
    realm: &Realm,
    export_type: &str,
) -> Result<(), Response> {
    use super::handlers_common::{server_error, too_many_requests, ForbiddenTemplate};

    let held = state
        .rbac
        .resolve_uncapped(&session.user_id, &session.realm_id, None)
        .map_err(|e| {
            tracing::warn!(error = %e, "the export permission could not be read");
            server_error()
        })?;
    if !crate::protocol::admin_auth::may_export(held.permissions.iter().map(Permission::as_str)) {
        let page = ForbiddenTemplate {
            detail:
                "An export needs the permission hearth.export. The role hearth.export holds it.",
            is_admin: true,
            ..ForbiddenTemplate::new(Some(session.user_email.clone()))
        };
        return Err(super::templates::render_status(
            &page,
            StatusCode::FORBIDDEN,
        ));
    }
    let now = state.clock.now().as_micros();
    if state.export_rate_limiter.check(&session.user_id, now) == ExportRateLimitOutcome::Exceeded {
        let answer = too_many_requests(
            state,
            &session.realm_id,
            "You reached the number of exports per hour. Try again later.",
        );
        return Err(answer.await);
    }
    crate::protocol::http::emit_export_watermark(
        state.audit.as_ref(),
        realm.id(),
        &session.user_id.as_uuid().to_string(),
        export_type,
        Some(realm.name()),
        &uuid::Uuid::new_v4().to_string(),
    );
    Ok(())
}

const CSV_HEAD: &str = "id,timestamp,action,actor,resource_type,resource_id,metadata\n";

fn csv_rows(events: &[AuditEvent]) -> String {
    let mut csv = String::with_capacity(events.len() * 128);
    for e in events {
        let metadata = e.metadata.as_ref().map(ToString::to_string);
        for field in [
            e.id.as_uuid().to_string().as_str(),
            &e.timestamp.as_micros().to_string(),
            e.action.as_str(),
            &e.actor,
            &e.resource_type,
            &e.resource_id,
        ] {
            csv_append_field(&mut csv, field);
            csv.push(',');
        }
        csv_append_field(&mut csv, metadata.as_deref().unwrap_or_default());
        csv.push('\n');
    }
    csv
}

fn ndjson_rows(events: &[AuditEvent]) -> Result<String, AuditError> {
    let mut ndjson = String::with_capacity(events.len() * 256);
    for e in events {
        let line = serde_json::to_string(e).map_err(|e| AuditError::Serialization {
            reason: e.to_string(),
        })?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    Ok(ndjson)
}

pub async fn admin_api_audit_config_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    match realm_retention(state.audit.as_ref(), &target.0) {
        Ok(config) => axum::response::Json(config).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit config get failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_api_audit_prune(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let config = match realm_retention(state.audit.as_ref(), &target.0) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "audit prune: config fetch failed");
            return super::handlers_common::server_error();
        }
    };
    if config.retention_days == 0 {
        return axum::response::Json(serde_json::json!({"deleted": 0})).into_response();
    }
    let cutoff = crate::audit::retention_cutoff(config.retention_days, state.clock.now());

    let pruned =
        crate::audit::off_thread::prune_before(&state.audit, target.id().clone(), cutoff).await;
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &crate::audit::CreateAuditEvent {
            realm_id: target.id().clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: crate::audit::AuditAction::AuditLogPruned,
            resource_type: "audit_log".to_string(),
            resource_id: target.id().as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&PruneEvent {
                cutoff_micros: cutoff.as_micros(),
                retention_days: config.retention_days,
                deleted: pruned.as_ref().ok().copied(),
                complete: pruned.is_ok(),
            })),
        },
    );

    match pruned {
        Ok(deleted) => {
            tracing::info!(
                realm = %target.0.name(),
                deleted,
                "audit: manual prune completed"
            );
            axum::response::Json(serde_json::json!({"deleted": deleted})).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit prune failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(serde::Serialize)]
struct PruneEvent {
    cutoff_micros: i64,
    retention_days: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted: Option<u64>,
    complete: bool,
}

pub(in crate::protocol::web::admin) fn csv_append_field(out: &mut String, value: &str) {
    let guard = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(guard);
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(guard);
        out.push_str(value);
    }
}

fn format_today_date(now: crate::core::Timestamp) -> String {
    let secs = now.as_secs();
    let days = secs / 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let yoe = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let y = yoe + era * 400;
    let day_of_year = day_of_era - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let d = day_of_year - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_event_with_the_old_word_reads_as_admin_api() {
        for via in ["admin_api", "api"] {
            let shown = pill_display_value("via", &serde_json::json!(via));
            assert_eq!(shown, "Admin API", "{via}");
        }
    }
}
