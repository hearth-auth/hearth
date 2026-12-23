use super::*;
use crate::identity::audit_prune::realm_retention;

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
                "admin_api" | "admin" => "Admin API",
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
}

fn parse_date_to_timestamp(date_str: &str) -> Option<crate::core::Timestamp> {
    let parts: Vec<&str> = date_str.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let year: i64 = parts[0].parse().ok()?;
    let month: i64 = parts[1].parse().ok()?;
    let day: i64 = parts[2].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut m = month;
    let mut y = year;
    if m <= 2 {
        m += 12;
        y -= 1;
    }
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * (m - 3) + 2) / 5 + day - 719_469;
    Some(crate::core::Timestamp::from_micros(
        days * 86_400 * 1_000_000,
    ))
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
    let query = audit_filter_query(target.id(), &params, limit);

    match state.audit.recent(&query) {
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

fn audit_filter_query(
    realm_id: &RealmId,
    params: &AuditFilterParams,
    limit: usize,
) -> crate::audit::AuditQuery {
    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());
    let start_time = params
        .start_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(parse_date_to_timestamp);
    let end_time = params
        .end_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|d| parse_date_to_timestamp(d).map(|t| t.add_micros(86_400 * 1_000_000)));
    crate::audit::AuditQuery {
        realm_id: realm_id.clone(),
        start_time,
        end_time,
        actor: params.actor.clone().filter(|s| !s.is_empty()),
        action,
        limit: Some(limit),
        agent_id: None,
        tool: None,
    }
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
    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());
    let start_time = params
        .start_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(parse_date_to_timestamp);
    let end_time = params
        .end_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|d| parse_date_to_timestamp(d).map(|t| t.add_micros(86_400 * 1_000_000)));

    let limit = params.limit.unwrap_or(200).min(1000);
    let query = crate::audit::AuditQuery {
        realm_id: target.id().clone(),
        start_time,
        end_time,
        actor: params.actor.filter(|s| !s.is_empty()),
        action,
        limit: Some(limit),
        agent_id: None,
        tool: None,
    };

    let result = if query.start_time.is_none() {
        state.audit.recent(&query)
    } else {
        state.audit.query(&query)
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
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let export_id = uuid::Uuid::new_v4().to_string();
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &crate::audit::CreateAuditEvent {
            realm_id: target.id().clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: crate::audit::AuditAction::RealmExportWatermarked,
            resource_type: "export".to_string(),
            resource_id: export_id.clone(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "export_id": export_id,
                "export_type": "audit",
            }))),
        },
    );

    let limit = params.limit.unwrap_or(10_000).min(10_000);
    let query = audit_filter_query(target.id(), &params, limit);

    let use_csv = params.format.as_deref() == Some("csv");
    match state.audit.query(&query) {
        Ok(events) => {
            let realm_slug = target.0.name().to_string();
            let today = format_today_date(state.clock.now());
            if use_csv {
                audit_export_csv(&events, &realm_slug, &today)
            } else {
                audit_export_ndjson(&events, &realm_slug, &today)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit export query failed");
            super::handlers_common::server_error()
        }
    }
}

fn audit_export_csv(
    events: &[crate::audit::AuditEvent],
    realm_slug: &str,
    today: &str,
) -> Response {
    let mut csv = String::with_capacity(events.len() * 128);
    csv.push_str("id,timestamp,action,actor,resource_type,resource_id,metadata\n");
    for e in events {
        csv_append_field(&mut csv, e.id.as_uuid().to_string().as_str());
        csv.push(',');
        csv_append_field(&mut csv, &format!("{}", e.timestamp.as_micros()));
        csv.push(',');
        csv_append_field(&mut csv, e.action.as_str());
        csv.push(',');
        csv_append_field(&mut csv, &e.actor);
        csv.push(',');
        csv_append_field(&mut csv, &e.resource_type);
        csv.push(',');
        csv_append_field(&mut csv, &e.resource_id);
        csv.push(',');
        let meta = e
            .metadata
            .as_ref()
            .map_or_else(String::new, ToString::to_string);
        csv_append_field(&mut csv, &meta);
        csv.push('\n');
    }
    let filename = format!("audit-{realm_slug}-{today}.csv");
    let disposition = format!("attachment; filename=\"{filename}\"");
    axum::response::Response::builder()
        .status(200)
        .header("Content-Type", "text/csv; charset=utf-8")
        .header("Content-Disposition", disposition)
        .body(axum::body::Body::from(csv))
        .unwrap_or_else(|_| super::handlers_common::server_error())
}

fn audit_export_ndjson(
    events: &[crate::audit::AuditEvent],
    realm_slug: &str,
    today: &str,
) -> Response {
    let mut ndjson = String::with_capacity(events.len() * 256);
    for e in events {
        match serde_json::to_string(e) {
            Ok(line) => {
                ndjson.push_str(&line);
                ndjson.push('\n');
            }
            Err(err) => {
                tracing::warn!(error = %err, "audit export serialize failed");
                return super::handlers_common::server_error();
            }
        }
    }
    let filename = format!("audit-{realm_slug}-{today}.ndjson");
    let disposition = format!("attachment; filename=\"{filename}\"");
    axum::response::Response::builder()
        .status(200)
        .header("Content-Type", "application/x-ndjson")
        .header("Content-Disposition", disposition)
        .body(axum::body::Body::from(ndjson))
        .unwrap_or_else(|_| super::handlers_common::server_error())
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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAuditRetentionBody {
    pub retention_days: u32,
    #[serde(default)]
    pub max_rows: Option<u64>,
}

pub async fn admin_api_audit_config_put(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    axum::Json(body): axum::Json<UpdateAuditRetentionBody>,
) -> Response {
    let config = crate::audit::AuditRetentionConfig {
        retention_days: body.retention_days,
        max_rows: body.max_rows,
    };
    match state.audit.set_retention_config(target.id(), &config) {
        Ok(()) => axum::response::Json(config).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit config update failed");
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
    let cutoff = prune_cutoff_timestamp(config.retention_days, state.clock.now());

    let prune_event = crate::audit::CreateAuditEvent {
        realm_id: target.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: crate::audit::AuditAction::AuditLogPruned,
        resource_type: "audit_log".to_string(),
        resource_id: target.id().as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "cutoff_micros": cutoff.as_micros(),
            "retention_days": config.retention_days,
        }))),
    };
    if let Err(e) = state.audit.append(&prune_event) {
        tracing::warn!(error = %e, "audit prune: failed to record prune event");
    }

    match crate::audit::off_thread::prune_before(&state.audit, target.id().clone(), cutoff).await {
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

pub fn prune_cutoff_timestamp(
    retention_days: u32,
    now: crate::core::Timestamp,
) -> crate::core::Timestamp {
    let now_micros = now.as_micros();
    let window_micros = i64::from(retention_days) * 86_400 * 1_000_000;
    let cutoff_micros = now_micros.saturating_sub(window_micros);
    crate::core::Timestamp::from_micros(cutoff_micros)
}

fn csv_append_field(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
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
