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
    archives: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfigEditorForm {
    #[serde(default)]
    pub yaml: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_config_editor(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    let (yaml_content, read_only) = read_config_yaml(&state).await;
    let config_json = escape_json_for_script(
        &yaml_to_editor_json(&yaml_content).unwrap_or_else(|_| "{}".to_string()),
    );

    render(&ConfigEditorTemplate {
        yaml_content,
        config_json,
        read_only,
        chrome: true,
        active: "settings",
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

pub async fn admin_config_editor_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<ConfigEditorForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    render_diff(&state, &form.yaml).await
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

async fn read_config_file(state: &Arc<WebState>) -> Result<String, String> {
    let Some(path) = &state.config_path else {
        return Err(
            "# No config file path available.\n# Running in embedded/dev mode.\n".to_string(),
        );
    };
    tokio::fs::read_to_string(path).await.map_err(|e| {
        tracing::warn!(error = %e, "failed to read config file for editor");
        format!("# Error reading config file: {e}")
    })
}

async fn read_config_yaml(state: &Arc<WebState>) -> (String, bool) {
    match read_config_file(state).await {
        Ok(content) => (hide_secrets(&content), false),
        Err(note) => (note, true),
    }
}

fn yaml_to_editor_json(yaml_str: &str) -> Result<String, String> {
    let value: serde_norway::Value =
        serde_norway::from_str(yaml_str).map_err(|e| format!("YAML parse error: {e}"))?;
    serde_json::to_string(&value).map_err(|e| format!("JSON serialization error: {e}"))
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
                archives: String::new(),
            });
        }
    };

    render_diff(&state, &new_yaml).await
}

async fn render_diff(state: &Arc<WebState>, new_yaml: &str) -> Response {
    let archives = match realms_that_leave(state, new_yaml).await {
        Ok(names) => names.join(", "),
        Err(e) => {
            tracing::warn!(error = %e, "config preview: the realms cannot be read");
            return super::handlers_common::server_error();
        }
    };
    let on_disk = read_config_file(state).await.unwrap_or_default();
    let issues = check_edited(new_yaml, &on_disk);
    let error = (!issues.is_empty()).then(|| {
        issues
            .iter()
            .map(|i| format!("{}: {}", i.field, i.reason))
            .collect::<Vec<_>>()
            .join("\n")
    });
    let diff = if error.is_some() {
        String::new()
    } else {
        compute_unified_diff(&hide_secrets(&on_disk), new_yaml)
    };
    let diff_lines: Vec<String> = diff.lines().map(String::from).collect();

    render(&DiffPreviewTemplate {
        diff,
        diff_lines,
        error,
        archives,
    })
}

async fn realms_that_leave(
    state: &Arc<WebState>,
    new_yaml: &str,
) -> Result<Vec<String>, crate::identity::IdentityError> {
    let Some(declared) = crate::config::declared_realm_names(new_yaml) else {
        return Ok(Vec::new());
    };
    let mut leaving = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = state
            .identity
            .list_realms(&crate::core::PageRequest::new(
                offset,
                crate::core::MAX_PAGE_LIMIT,
            ))
            .await?;
        let read = page.items.len() as u64;
        leaving.extend(
            page.items
                .iter()
                .filter(|r| r.status() != RealmStatus::Archived && !declared.contains(r.name()))
                .map(|r| r.name().to_string()),
        );
        offset += read;
        if read == 0 || offset >= page.total {
            return Ok(leaving);
        }
    }
}

pub async fn admin_config_editor_visual_validate(
    State(state): State<Arc<WebState>>,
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

    let on_disk = read_config_file(&state).await.unwrap_or_default();
    let issues = check_edited(&new_yaml, &on_disk);
    let valid = issues.is_empty();
    let archives = match realms_that_leave(&state, &new_yaml).await {
        Ok(names) => names,
        Err(e) => {
            tracing::warn!(error = %e, "config check: the realms cannot be read");
            return super::handlers_common::server_error();
        }
    };

    axum::response::Json(serde_json::json!({
        "valid": valid,
        "errors": issues,
        "archives": archives,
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
