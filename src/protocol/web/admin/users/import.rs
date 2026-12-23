use std::collections::BTreeMap;

use super::{Arc, CreateUserRequest, ImportSummary, UpdateUserRequest, WebState};

pub(super) struct UserImportUpload {
    pub(super) csv_bytes: Option<Vec<u8>>,
    pub(super) col_email: String,
    pub(super) col_name: String,
    pub(super) col_role: String,
    pub(super) csrf_token: String,
}

pub(super) async fn read_user_import_upload(
    multipart: &mut axum::extract::Multipart,
) -> UserImportUpload {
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

struct CsvImportColumns {
    count: usize,
    email: usize,
    name: Option<usize>,
    role: Option<usize>,
}

fn csv_import_columns(
    header_line: &str,
    col_email: &str,
    col_name: &str,
    col_role: &str,
) -> Result<CsvImportColumns, String> {
    let headers: Vec<&str> = header_line.split(',').map(str::trim).collect();
    let idx_email = headers.iter().position(|h| *h == col_email);
    let idx_name = if col_name.is_empty() {
        None
    } else {
        headers.iter().position(|h| *h == col_name)
    };
    let idx_role = if col_role.is_empty() {
        None
    } else {
        headers.iter().position(|h| *h == col_role)
    };

    match idx_email {
        Some(email) => Ok(CsvImportColumns {
            count: headers.len(),
            email,
            name: idx_name,
            role: idx_role,
        }),
        None => Err(format!("Column '{col_email}' not found in CSV header.")),
    }
}

pub(super) async fn process_csv_import(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &crate::core::RealmId,
    text: &str,
    col_email: &str,
    col_name: &str,
    col_role: &str,
) -> ImportSummary {
    let mut summary = ImportSummary {
        created: 0,
        updated: 0,
        skipped: 0,
        errors: Vec::new(),
    };

    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        return summary;
    };

    let columns = match csv_import_columns(header_line, col_email, col_name, col_role) {
        Ok(columns) => columns,
        Err(error) => {
            summary.errors.push(error);
            return summary;
        }
    };

    for (line_num, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(columns.count, ',').map(str::trim).collect();
        let email = match fields.get(columns.email) {
            Some(e) if !e.is_empty() => (*e).to_owned(),
            _ => {
                summary
                    .errors
                    .push(format!("Row {}: missing email.", line_num + 2));
                summary.skipped += 1;
                continue;
            }
        };
        let name = columns
            .name
            .and_then(|i| fields.get(i))
            .copied()
            .unwrap_or("")
            .to_string();
        let role_slug = columns
            .role
            .and_then(|i| fields.get(i))
            .copied()
            .unwrap_or("")
            .to_string();

        let row = ImportRow {
            number: line_num + 2,
            email: &email,
            name: &name,
            role_slug: &role_slug,
        };
        import_csv_row(state, session, realm_id, &mut summary, &row).await;
    }

    summary
}

struct ImportRow<'a> {
    number: usize,
    email: &'a str,
    name: &'a str,
    role_slug: &'a str,
}

async fn import_csv_row(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &crate::core::RealmId,
    summary: &mut ImportSummary,
    row: &ImportRow<'_>,
) {
    let ImportRow {
        number: row,
        email,
        name,
        role_slug,
    } = *row;
    let existing = state
        .identity
        .search_users(
            realm_id,
            email,
            &crate::core::PageRequest::new(0, 1),
            None,
            crate::identity::search::SortDir::default(),
        )
        .await
        .ok()
        .and_then(|mut r| {
            r.items.retain(|u| u.email().eq_ignore_ascii_case(email));
            r.items.into_iter().next()
        });

    if let Some(user) = existing {
        if !name.is_empty() {
            let req = UpdateUserRequest {
                display_name: Some(name.to_string()),
                first_name: None,
                last_name: None,
                attributes: None,
                status: None,
                email: None,
                add_required_actions: Vec::new(),
                remove_required_actions: Vec::new(),
                email_otp_enabled: None,
            };
            if let Err(e) = state
                .identity_as(session)
                .update_user(realm_id, user.id(), &req)
                .await
            {
                tracing::warn!(
                    error = %e,
                    email = %crate::identity::email::mask_email_address(email),
                    "import update failed"
                );
                summary
                    .errors
                    .push(format!("Row {row}: update failed — {e}."));
                return;
            }
        }
        assign_role_by_slug(state, session, realm_id, user.id(), role_slug);
        summary.updated += 1;
    } else {
        let req = CreateUserRequest {
            email: email.to_string(),
            display_name: if name.is_empty() {
                String::new()
            } else {
                name.to_string()
            },
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        };
        match state.identity_as(session).create_user(realm_id, &req).await {
            Ok(user) => {
                assign_role_by_slug(state, session, realm_id, user.id(), role_slug);
                summary.created += 1;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    email = %crate::identity::email::mask_email_address(email),
                    "import create_user failed"
                );
                summary
                    .errors
                    .push(format!("Row {row}: create failed — {e}."));
            }
        }
    }
}

fn assign_role_by_slug(
    state: &Arc<WebState>,
    session: &crate::protocol::web::auth::UiSession,
    realm_id: &crate::core::RealmId,
    user_id: &crate::core::UserId,
    role_slug: &str,
) {
    if role_slug.is_empty() {
        return;
    }
    let Ok(page) = state.rbac.list_roles(realm_id, None, usize::MAX) else {
        return;
    };
    let roles = page.items;
    let Some(role) = roles
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(role_slug))
    else {
        return;
    };
    let req = crate::rbac::AssignRoleRequest {
        subject: crate::rbac::Subject::User(user_id.clone()),
        role_id: role.id.clone(),
        scope: crate::rbac::Scope::Realm,
        assigned_by: None,
    };
    match crate::protocol::admin_auth::assign_role(state.rbac.as_ref(), realm_id, &req) {
        Ok(_) => super::audit_role_event(
            state,
            session,
            realm_id,
            user_id,
            true,
            "realm",
            &realm_id.as_uuid().to_string(),
            &role.name,
        ),
        Err(e) => {
            tracing::warn!(error = %e, role_slug = %role_slug, "import assign_role failed");
        }
    }
}
