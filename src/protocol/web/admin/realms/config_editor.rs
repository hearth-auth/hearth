use super::*;

#[derive(Template)]
#[template(path = "ui/admin/settings/editor.html")]
struct ConfigEditorTemplate {
    yaml_content: String,
    config_json: String,
    read_only: bool,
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
#[template(path = "ui/admin/settings/_diff_preview.html")]
struct DiffPreviewTemplate {
    diff: String,
    diff_lines: Vec<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConfigEditorForm {
    #[serde(default)]
    pub yaml: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfigEditorParams {
    #[serde(default)]
    pub flash: Option<String>,
    #[serde(default)]
    pub flash_kind: Option<String>,
}

pub async fn admin_config_editor(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    Query(params): Query<ConfigEditorParams>,
) -> Response {
    let (yaml_content, read_only) = read_config_yaml(&state).await;
    let config_json = escape_json_for_script(
        &yaml_to_editor_json(&yaml_content).unwrap_or_else(|_| "{}".to_string()),
    );

    let flash = params.flash.map(|msg| {
        let kind = params.flash_kind.as_deref().unwrap_or("success");
        if kind == "error" {
            Flash::error(msg)
        } else {
            Flash::success(msg)
        }
    });

    render(&ConfigEditorTemplate {
        yaml_content,
        config_json,
        read_only,
        chrome: true,
        active: "settings",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn admin_config_editor_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<ConfigEditorForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let new_yaml = form.yaml;

    let validation_error = Config::from_yaml_str(&new_yaml)
        .err()
        .map(|e| e.to_string());

    let diff = if validation_error.is_some() {
        String::new()
    } else {
        let (old_yaml, _) = read_config_yaml(&state).await;
        compute_unified_diff(&old_yaml, &new_yaml)
    };

    let diff_lines: Vec<String> = diff.lines().map(String::from).collect();

    render(&DiffPreviewTemplate {
        diff,
        diff_lines,
        error: validation_error,
    })
}

fn record_config_change(
    state: &WebState,
    session: &super::auth::UiSession,
    outcome: &str,
    archived_realms: &[String],
) {
    let system = crate::identity::keys::system_realm_id();
    super::super::record_change(
        state,
        session,
        &system,
        crate::audit::AuditAction::ConfigUpdated,
        ("config", system.as_uuid()),
        &serde_json::json!({ "outcome": outcome, "archived_realms": archived_realms }),
    );
}

pub async fn admin_config_editor_apply(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<ConfigEditorForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let new_yaml = form.yaml;

    let config = match Config::from_yaml_str(&new_yaml) {
        Ok(config) => config,
        Err(e) => {
            return render_config_editor_with_flash(
                &state,
                &session,
                &new_yaml,
                Flash::error(format!("Validation failed: {e}")),
            );
        }
    };

    let Some(config_path) = &state.config_path else {
        return render_config_editor_with_flash(
            &state,
            &session,
            &new_yaml,
            Flash::error("No config file path configured — cannot write".to_string()),
        );
    };

    let archived = realms_archived_by(&state, &config).await;
    record_config_change(&state, &session, "requested", &archived);
    if let Err(e) = tokio::fs::write(config_path, &new_yaml).await {
        record_config_change(&state, &session, "failed", &archived);
        tracing::error!(error = %e, "failed to write config file");
        return render_config_editor_with_flash(
            &state,
            &session,
            &new_yaml,
            Flash::error(format!("Failed to write file: {e}")),
        );
    }

    if let Some(notify) = &state.reload_notify {
        notify.notify_one();
    }

    tracing::info!("config file updated via editor, reload triggered");

    Redirect::to(
        "/ui/admin/settings/editor?flash=Configuration+applied+successfully&flash_kind=success",
    )
    .into_response()
}

pub async fn admin_config_editor_export(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    let (yaml_content, _) = read_config_yaml(&state).await;

    (
        [
            (axum::http::header::CONTENT_TYPE, "application/x-yaml"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"hearth.yaml\"",
            ),
        ],
        yaml_content,
    )
        .into_response()
}

pub async fn admin_config_editor_visual_export(
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    match editor_json_to_yaml(&json) {
        Ok(yaml) => (StatusCode::OK, yaml).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn read_config_yaml(state: &Arc<WebState>) -> (String, bool) {
    match &state.config_path {
        Some(path) => match tokio::fs::read_to_string(path).await {
            Ok(content) => (content, false),
            Err(e) => {
                tracing::warn!(error = %e, "failed to read config file for editor");
                (format!("# Error reading config file: {e}"), true)
            }
        },
        None => (
            "# No config file path available.\n# Running in embedded/dev mode.\n".to_string(),
            true,
        ),
    }
}

fn render_config_editor_with_flash(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    yaml_content: &str,
    flash: Flash,
) -> Response {
    let read_only = state.config_path.is_none();
    let config_json = escape_json_for_script(
        &yaml_to_editor_json(yaml_content).unwrap_or_else(|_| "{}".to_string()),
    );
    render(&ConfigEditorTemplate {
        yaml_content: yaml_content.to_string(),
        config_json,
        read_only,
        chrome: true,
        active: "settings",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: Some(flash),
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

fn yaml_to_editor_json(yaml_str: &str) -> Result<String, String> {
    let value: serde_norway::Value =
        serde_norway::from_str(yaml_str).map_err(|e| format!("YAML parse error: {e}"))?;
    serde_json::to_string(&value).map_err(|e| format!("JSON serialization error: {e}"))
}

fn field_from_parse_error(msg: &str) -> &str {
    if let Some(pos) = msg.find(": ") {
        let candidate = &msg[..pos];
        if !candidate.is_empty()
            && candidate.contains('.')
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            return candidate;
        }
    }
    "_yaml"
}

fn editor_json_to_yaml(json: &serde_json::Value) -> Result<String, String> {
    let value: serde_norway::Value =
        serde_json::from_value(json.clone()).map_err(|e| format!("JSON→YAML conversion: {e}"))?;
    serde_norway::to_string(&value).map_err(|e| format!("YAML serialization error: {e}"))
}

pub async fn admin_config_editor_visual_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let new_yaml = match editor_json_to_yaml(&json) {
        Ok(y) => y,
        Err(e) => {
            return render(&DiffPreviewTemplate {
                diff: String::new(),
                diff_lines: Vec::new(),
                error: Some(e),
            });
        }
    };

    let validation_error = Config::from_yaml_str(&new_yaml)
        .err()
        .map(|e| e.to_string());

    let diff = if validation_error.is_some() {
        String::new()
    } else {
        let (old_yaml, _) = read_config_yaml(&state).await;
        compute_unified_diff(&old_yaml, &new_yaml)
    };

    let diff_lines: Vec<String> = diff.lines().map(String::from).collect();

    render(&DiffPreviewTemplate {
        diff,
        diff_lines,
        error: validation_error,
    })
}

pub async fn admin_config_editor_visual_validate(
    State(_state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let new_yaml = match editor_json_to_yaml(&json) {
        Ok(y) => y,
        Err(e) => {
            return axum::response::Json(serde_json::json!({
                "valid": false,
                "errors": [{ "field": "_yaml", "reason": e }],
            }))
            .into_response();
        }
    };

    if crate::config::validate::yaml_declares_dev_mode(&new_yaml) {
        return axum::response::Json(serde_json::json!({
            "valid": false,
            "errors": [{
                "field": "dev_mode",
                "reason": "cannot be set from the config editor; use `hearth serve --dev` instead",
            }],
        }))
        .into_response();
    }

    let config = match Config::from_yaml_str_unchecked(&new_yaml) {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            let field = field_from_parse_error(&msg);
            return axum::response::Json(serde_json::json!({
                "valid": false,
                "errors": [{ "field": field, "reason": msg }],
            }))
            .into_response();
        }
    };

    let issues = config.validate_all();
    let valid = issues.is_empty();

    axum::response::Json(serde_json::json!({
        "valid": valid,
        "errors": issues,
    }))
    .into_response()
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct VisualApplyQuery {
    #[serde(default)]
    pub confirm_archive: bool,
}

fn editor_document_to_config(json: &serde_json::Value) -> Result<(String, Config), Response> {
    let new_yaml = editor_json_to_yaml(json).map_err(|e| {
        axum::response::Json(serde_json::json!({
            "ok": false,
            "error": e,
        }))
        .into_response()
    })?;

    if crate::config::validate::yaml_declares_dev_mode(&new_yaml) {
        return Err(axum::response::Json(serde_json::json!({
            "ok": false,
            "error": "dev_mode cannot be set from the config editor",
            "errors": [{
                "field": "dev_mode",
                "reason": "cannot be set from the config editor; use `hearth serve --dev` instead",
            }],
        }))
        .into_response());
    }

    let config = Config::from_yaml_str_unchecked(&new_yaml).map_err(|e| {
        let msg = e.to_string();
        let field = field_from_parse_error(&msg);
        axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("Parse error: {msg}"),
            "errors": [{ "field": field, "reason": msg }],
        }))
        .into_response()
    })?;

    let issues: Vec<ValidationIssue> = config.validate_all();
    if !issues.is_empty() {
        let count = issues.len();
        return Err(axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("{count} validation error(s)"),
            "errors": issues,
        }))
        .into_response());
    }

    Ok((new_yaml, config))
}

async fn realms_archived_by(state: &Arc<WebState>, config: &Config) -> Vec<String> {
    let Some(declared) = config.realms.as_ref() else {
        return Vec::new();
    };
    let mut doomed = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let Ok(page) = state
            .identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
        else {
            return doomed;
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.status() != crate::identity::RealmStatus::Archived
                && !declared.contains_key(realm.name())
            {
                doomed.push(realm.name().to_string());
            }
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    doomed.sort();
    doomed
}

pub async fn admin_config_editor_visual_apply(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
    Query(q): Query<VisualApplyQuery>,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let (new_yaml, config) = match editor_document_to_config(&json) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let would_archive = realms_archived_by(&state, &config).await;
    if !would_archive.is_empty() && !q.confirm_archive {
        let count = would_archive.len();
        tracing::warn!(
            realms = ?would_archive,
            "config editor apply refused: would archive live realms"
        );
        return (
            StatusCode::CONFLICT,
            axum::response::Json(serde_json::json!({
                "ok": false,
                "requires_confirmation": true,
                "error": format!(
                    "This configuration does not list {count} realm(s) that exist now. \
                     Applying it archives them. Re-submit with ?confirm_archive=true to proceed."
                ),
                "would_archive": would_archive,
            })),
        )
            .into_response();
    }

    let Some(config_path) = &state.config_path else {
        return axum::response::Json(serde_json::json!({
            "ok": false,
            "error": "No config file path configured — cannot write",
        }))
        .into_response();
    };

    record_config_change(&state, &session, "requested", &would_archive);
    if let Err(e) = tokio::fs::write(config_path, &new_yaml).await {
        record_config_change(&state, &session, "failed", &would_archive);
        tracing::error!(error = %e, "failed to write config file (visual editor)");
        return axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("Failed to write file: {e}"),
        }))
        .into_response();
    }

    if let Some(notify) = &state.reload_notify {
        notify.notify_one();
    }

    tracing::info!("config file updated via visual editor, reload triggered");

    let message = if would_archive.is_empty() {
        "Configuration applied successfully".to_string()
    } else {
        format!(
            "Configuration applied. {} realm(s) will be archived by the reload.",
            would_archive.len()
        )
    };
    axum::response::Json(serde_json::json!({
        "ok": true,
        "message": message,
        "archived_realms": would_archive,
    }))
    .into_response()
}

#[derive(Default)]
struct DiffHunk {
    lines: Vec<String>,
    old_start: usize,
    new_start: usize,
    old_count: u32,
    new_count: u32,
}

impl DiffHunk {
    fn open_with_leading_context(&mut self, old_lines: &[&str], old_idx: usize, new_idx: usize) {
        if self.lines.is_empty() {
            self.old_start = old_idx.saturating_sub(3);
            self.new_start = new_idx.saturating_sub(3);
            let ctx_start = old_idx.saturating_sub(3);
            for line in &old_lines[ctx_start..old_idx] {
                self.lines.push(format!(" {line}"));
                self.old_count += 1;
                self.new_count += 1;
            }
        }
    }

    fn write_to(&self, output: &mut String) {
        let _ = writeln!(
            output,
            "@@ -{},{} +{},{} @@",
            self.old_start + 1,
            self.old_count,
            self.new_start + 1,
            self.new_count,
        );
        for l in &self.lines {
            output.push_str(l);
            output.push('\n');
        }
    }
}

fn compute_unified_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    if old_lines == new_lines {
        return String::new();
    }

    let mut output = String::new();
    output.push_str("--- hearth.yaml (current)\n");
    output.push_str("+++ hearth.yaml (proposed)\n");

    let mut old_idx = 0;
    let mut new_idx = 0;
    let mut hunk = DiffHunk::default();
    let mut trailing_context = 0u32;

    while old_idx < old_lines.len() || new_idx < new_lines.len() {
        if old_idx < old_lines.len()
            && new_idx < new_lines.len()
            && old_lines[old_idx] == new_lines[new_idx]
        {
            if !hunk.lines.is_empty() {
                trailing_context += 1;
                hunk.lines.push(format!(" {}", old_lines[old_idx]));
                hunk.old_count += 1;
                hunk.new_count += 1;
                if trailing_context >= 3 {
                    hunk.write_to(&mut output);
                    hunk.lines.clear();
                    hunk.old_count = 0;
                    hunk.new_count = 0;
                    trailing_context = 0;
                }
            }
            old_idx += 1;
            new_idx += 1;
        } else if new_idx < new_lines.len()
            && (old_idx >= old_lines.len()
                || !old_lines[old_idx..]
                    .iter()
                    .take(10)
                    .any(|l| *l == new_lines[new_idx]))
        {
            trailing_context = 0;
            hunk.open_with_leading_context(&old_lines, old_idx, new_idx);
            hunk.lines.push(format!("+{}", new_lines[new_idx]));
            hunk.new_count += 1;
            new_idx += 1;
        } else if old_idx < old_lines.len() {
            trailing_context = 0;
            hunk.open_with_leading_context(&old_lines, old_idx, new_idx);
            hunk.lines.push(format!("-{}", old_lines[old_idx]));
            hunk.old_count += 1;
            old_idx += 1;
        } else {
            new_idx += 1;
        }
    }

    if !hunk.lines.is_empty() {
        hunk.write_to(&mut output);
    }

    output
}
