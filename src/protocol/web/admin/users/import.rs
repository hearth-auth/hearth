use std::time::{Duration, Instant};

use super::*;
use crate::protocol::web::auth::UiSession;
use crate::rbac::{Role, Scope, Subject};

const TEMPLATE_CSV: &str = "email,name,role\nexample@company.com,Jane Doe,realm.member\n";

struct UserImportUpload {
    csv_bytes: Option<Vec<u8>>,
    col_email: String,
    col_name: String,
    col_role: String,
    csrf_token: String,
}

async fn read_user_import_upload(multipart: &mut axum::extract::Multipart) -> UserImportUpload {
    let mut upload = UserImportUpload {
        csv_bytes: None,
        col_email: String::new(),
        col_name: String::new(),
        col_role: String::new(),
        csrf_token: String::new(),
    };

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name().unwrap_or("") {
            "csv_file" => {
                upload.csv_bytes = field.bytes().await.ok().map(|b| b.to_vec());
            }
            "col_email" => {
                upload.col_email = field.text().await.unwrap_or_default();
            }
            "col_name" => {
                upload.col_name = field.text().await.unwrap_or_default();
            }
            "col_role" => {
                upload.col_role = field.text().await.unwrap_or_default();
            }
            "_csrf" => {
                upload.csrf_token = field.text().await.unwrap_or_default();
            }
            _ => {}
        }
    }
    upload
}

#[derive(Default)]
struct ImportSummary {
    created: usize,
    updated: usize,
    unchanged: usize,
    not_imported: usize,
    not_read: usize,
    stopped_before: usize,
    problems: Vec<String>,
}

impl ImportSummary {
    fn refuse(&mut self, row: usize, reason: impl std::fmt::Display) {
        self.not_imported += 1;
        self.problems.push(format!("Row {row}: {reason}."));
    }

    fn counts(&self) -> String {
        let counts = format!("{} created, {} updated", self.created, self.updated);
        match self.unchanged {
            0 => counts,
            unchanged => format!("{counts}, {unchanged} unchanged"),
        }
    }
}

fn csv_records(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut open_quote = None;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if open_quote.is_some() && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' if open_quote.is_some() => open_quote = None,
            _ if open_quote.is_some() => field.push(c),
            '"' if field.trim().is_empty() => {
                field.clear();
                open_quote = Some(records.len() + 1);
            }
            ',' => record.push(std::mem::take(&mut field)),
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(c),
        }
    }
    if let Some(row) = open_quote {
        return Err(format!("Row {row}: a quotation mark is not closed."));
    }
    record.push(field);
    records.push(record);
    for field in records.iter_mut().flatten() {
        *field = field.trim().to_owned();
    }
    Ok(records)
}

struct CsvRow<'a> {
    number: usize,
    email: &'a str,
    name: &'a str,
    role: &'a str,
}

async fn process_csv_import(
    state: &WebState,
    session: &UiSession,
    realm_id: &RealmId,
    upload: &UserImportUpload,
    text: &str,
    until: Instant,
) -> Result<ImportSummary, String> {
    let records = csv_records(text)?;
    let (header, rows) = records.split_first().ok_or("The file is empty.")?;
    let column = |name: &str| match header.iter().position(|h| h == name) {
        _ if name.is_empty() => Ok(None),
        None => Err(format!("Column '{name}' not found in CSV header.")),
        found => Ok(found),
    };
    let email = column(&upload.col_email)?;
    let name = column(&upload.col_name)?;
    let role = column(&upload.col_role)?;
    let roles = state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map_err(|e| format!("The roles could not be read: {e}."))?
        .items;

    let mut summary = ImportSummary::default();
    for (index, fields) in rows.iter().enumerate() {
        if fields.iter().all(String::is_empty) {
            continue;
        }
        let number = index + 2;
        if Instant::now() >= until {
            if summary.not_read == 0 {
                summary.stopped_before = number;
            }
            summary.not_read += 1;
            continue;
        }
        if fields.len() > header.len() {
            let reason = "more fields than the header. Put a value that holds a comma in quotes";
            summary.refuse(number, reason);
            continue;
        }
        if fields.len() < header.len() {
            summary.refuse(number, "fewer fields than the header");
            continue;
        }
        let value = |at: Option<usize>| at.and_then(|i| fields.get(i)).map_or("", String::as_str);
        let row = CsvRow {
            number,
            email: value(email),
            name: value(name),
            role: value(role),
        };
        if let Err(reason) = import_row(state, session, realm_id, &roles, &mut summary, &row).await
        {
            summary.refuse(number, reason);
        }
    }
    Ok(summary)
}

fn named_role<'a>(roles: &'a [Role], name: &str) -> Result<Option<&'a Role>, String> {
    if name.is_empty() {
        return Ok(None);
    }
    if let Some(role) = roles.iter().find(|role| role.name == name) {
        return Ok(Some(role));
    }
    let mut alike = roles
        .iter()
        .filter(|role| role.name.eq_ignore_ascii_case(name));
    match (alike.next(), alike.next()) {
        (None, _) => Err(format!("there is no role '{name}'")),
        (role, None) => Ok(role),
        _ => Err(format!(
            "more than one role is named like '{name}'. Write the name with the same capital letters as the role"
        )),
    }
}

async fn import_row(
    state: &WebState,
    session: &UiSession,
    realm_id: &RealmId,
    roles: &[Role],
    summary: &mut ImportSummary,
    row: &CsvRow<'_>,
) -> Result<(), String> {
    if row.email.is_empty() {
        return Err("missing email".to_owned());
    }
    let mut role = named_role(roles, row.role)?;
    let failed = |e: crate::identity::IdentityError| e.to_string();
    let existing = state.identity.get_user_by_email(realm_id, row.email);
    let user_id = if let Some(user) = existing.map_err(failed)? {
        let renamed = !row.name.is_empty() && row.name != user.display_name();
        if let Some(named) = role {
            role = lacks_role(state, realm_id, &user, named)?.then_some(named);
        }
        if renamed {
            let request = UpdateUserRequest {
                display_name: Some(row.name.to_owned()),
                ..UpdateUserRequest::default()
            };
            let identity = state.identity_as(session);
            let updated = identity.update_user(realm_id, user.id(), &request).await;
            updated.map_err(failed)?;
        }
        if !renamed && role.is_none() {
            summary.unchanged += 1;
            return Ok(());
        }
        summary.updated += 1;
        user.id().clone()
    } else {
        let request = CreateUserRequest {
            email: row.email.to_owned(),
            display_name: if row.name.is_empty() {
                row.email
            } else {
                row.name
            }
            .to_owned(),
            ..CreateUserRequest::default()
        };
        let identity = state.identity_as(session);
        let created = if crate::identity::keys::is_system_realm(realm_id) {
            identity.create_admin_user(&request).await
        } else {
            identity.create_user(realm_id, &request).await
        };
        summary.created += 1;
        created
            .inspect_err(|_| summary.created -= 1)
            .map_err(failed)?
            .id()
            .clone()
    };
    if let Some(role) = role {
        if let Err(e) = give_role(state, session, realm_id, &user_id, role) {
            summary.problems.push(format!(
                "Row {}: the user was imported, but did not get the role '{}': {e}.",
                row.number, role.name
            ));
        }
    }
    Ok(())
}

fn lacks_role(
    state: &WebState,
    realm_id: &RealmId,
    user: &crate::identity::User,
    role: &Role,
) -> Result<bool, String> {
    let held = state.rbac.list_user_assignments(realm_id, user.id());
    let held = held.map_err(|e| format!("the roles of the user could not be read: {e}"))?;
    Ok(!held
        .iter()
        .any(|a| a.role_id == role.id && a.scope == Scope::Realm))
}

fn give_role(
    state: &WebState,
    session: &UiSession,
    realm_id: &RealmId,
    user_id: &crate::core::UserId,
    role: &Role,
) -> Result<(), crate::rbac::RbacError> {
    let request = crate::rbac::AssignRoleRequest {
        subject: Subject::User(user_id.clone()),
        role_id: role.id.clone(),
        scope: Scope::Realm,
        assigned_by: Some(session.user_id.clone()),
    };
    crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), realm_id, &request)?;
    super::audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        true,
        "realm",
        &realm_id.as_uuid().to_string(),
        &role.name,
    );
    Ok(())
}

#[derive(Template)]
#[template(path = "ui/admin/users/import.html")]
struct UserImportTemplate {
    error: Option<String>,
    problems: Vec<String>,
    realm_name: String,
    list_url: String,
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

struct ImportPage {
    state: Arc<WebState>,
    session: UiSession,
    realm_id: RealmId,
    realm_name: String,
}

impl ImportPage {
    fn of_realm(
        state: Arc<WebState>,
        session: UiSession,
        target: &TargetRealm,
        realm_name: String,
    ) -> Self {
        Self {
            state,
            session,
            realm_id: target.id().clone(),
            realm_name,
        }
    }

    fn of_administrators(state: Arc<WebState>, session: UiSession) -> Self {
        Self {
            state,
            session,
            realm_id: crate::identity::keys::system_realm_id(),
            realm_name: String::new(),
        }
    }

    fn time_to_import(&self) -> Duration {
        let limit = self.state.config.as_ref().map_or_else(
            || crate::config::OperationalConfig::default().request_timeout_secs,
            |config| config.operational.request_timeout_secs,
        );
        Duration::from_secs(limit) * 2 / 3
    }

    fn list_url(&self) -> String {
        if self.realm_name.is_empty() {
            return "/ui/admin/admin-users".to_owned();
        }
        format!("/ui/admin/realms/{}/users", self.realm_name)
    }

    fn render(&self, error: Option<String>, problems: Vec<String>) -> Response {
        let state = &self.state;
        let (active, product_name) = if self.realm_name.is_empty() {
            ("admin-users", state.product_name.clone())
        } else {
            ("users", state.product_name_for(&self.realm_id))
        };
        render(&UserImportTemplate {
            error,
            problems,
            realm_name: self.realm_name.clone(),
            list_url: self.list_url(),
            chrome: true,
            active,
            user_email: Some(self.session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: self.session.csrf.clone(),
            narrow: false,
            product_name,
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        })
    }

    async fn submit(
        self,
        headers: &axum::http::HeaderMap,
        mut multipart: axum::extract::Multipart,
    ) -> Response {
        let until = Instant::now() + self.time_to_import();
        let mut upload = read_user_import_upload(&mut multipart).await;
        if let Err(resp) = verify_csrf_form_field(&self.session, &upload.csrf_token) {
            return resp;
        }
        let refuse = |error: &str| self.render(Some(error.to_owned()), Vec::new());
        let Some(bytes) = upload.csv_bytes.take().filter(|bytes| !bytes.is_empty()) else {
            return refuse("No file uploaded.");
        };
        let Ok(text) = String::from_utf8(bytes) else {
            return refuse("File is not valid UTF-8.");
        };
        if upload.col_email.is_empty() {
            return refuse("Email column mapping is required.");
        }

        let import = process_csv_import(
            &self.state,
            &self.session,
            &self.realm_id,
            &upload,
            &text,
            until,
        );
        let summary = match crate::identity::user_create_gate().admitted(import).await {
            Ok(Ok(summary)) => summary,
            Ok(Err(reason)) => return refuse(&reason),
            Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
                let secs = retry_after.as_secs().max(1);
                let page = refuse(&format!(
                    "The server is busy creating other users. Try the import again in {secs} s."
                ));
                return create::user_create_overloaded_page(page, secs);
            }
            Err(e) => {
                tracing::error!(error = %e, "CSV user import task failed");
                let mut page = refuse("The import failed. Try again.");
                *page.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                return page;
            }
        };
        let counts = summary.counts();
        if summary.problems.is_empty() && summary.not_read == 0 {
            let secure = self.state.is_secure_request(headers);
            let message = format!("CSV import: {counts}.");
            return super::templates::redirect_with_flash(
                &self.list_url(),
                &message,
                "success",
                secure,
            );
        }
        let error = format!("{counts}, {} not imported.", summary.not_imported);
        let error = match summary.not_read {
            0 => error,
            rows => format!(
                "{error} The import stopped before row {next}, at the time limit for one request: \
                 {rows} more rows were not read. Import the same file again to go on, or a file \
                 with the header and the rows from row {next}.",
                next = summary.stopped_before
            ),
        };
        self.render(Some(error), summary.problems)
    }
}

pub async fn admin_users_import_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
) -> Response {
    ImportPage::of_realm(state, session, &target, realm_name).render(None, Vec::new())
}

pub async fn admin_users_import_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(realm_name): AxumPath<String>,
    headers: axum::http::HeaderMap,
    multipart: axum::extract::Multipart,
) -> Response {
    let page = ImportPage::of_realm(state, session, &target, realm_name);
    page.submit(&headers, multipart).await
}

pub async fn admin_admin_users_import_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    ImportPage::of_administrators(state, session).render(None, Vec::new())
}

pub async fn admin_admin_users_import_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
    multipart: axum::extract::Multipart,
) -> Response {
    let page = ImportPage::of_administrators(state, session);
    page.submit(&headers, multipart).await
}

pub async fn admin_users_import_template_csv(RequireAdmin(_session): RequireAdmin) -> Response {
    template_csv()
}

pub async fn admin_admin_users_import_template_csv(
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    template_csv()
}

fn template_csv() -> Response {
    let headers = [
        ("Content-Type", "text/csv; charset=utf-8"),
        (
            "Content-Disposition",
            "attachment; filename=\"users_template.csv\"",
        ),
    ];
    (headers, TEMPLATE_CSV).into_response()
}
