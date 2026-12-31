use super::*;
use crate::config::reconcile::OrphanRecord;
use crate::identity::migration::MigrationHistoryRecord;

fn format_rfc3339_human(s: &str) -> String {
    match (s.get(..4), s.get(5..7), s.get(8..10), s.get(11..16)) {
        (Some(y), Some(mo), Some(d), Some(hm)) => {
            let mon = match mo {
                "01" => "Jan",
                "02" => "Feb",
                "03" => "Mar",
                "04" => "Apr",
                "05" => "May",
                "06" => "Jun",
                "07" => "Jul",
                "08" => "Aug",
                "09" => "Sep",
                "10" => "Oct",
                "11" => "Nov",
                "12" => "Dec",
                _ => mo,
            };
            let day_n: u8 = d.parse().unwrap_or(0);
            format!("{day_n} {mon} {y} {hm} UTC")
        }
        _ => s.to_string(),
    }
}

pub struct MigrationRow {
    pub source_slug: String,
    pub destination_slug: String,
    pub kind: &'static str,
    pub users_migrated: u64,
    pub users_skipped: u64,
    pub completed_at: String,
    pub completed_at_iso: String,
    pub badge_class: String,
    pub status_label: String,
    pub audit_filter: String,
}

impl MigrationRow {
    fn from_record(r: &MigrationHistoryRecord) -> Self {
        Self {
            source_slug: r.source_slug.clone(),
            destination_slug: r.destination_slug.clone(),
            kind: if r.move_semantics { "move" } else { "copy" },
            users_migrated: r.users_migrated,
            users_skipped: r.users_skipped,
            completed_at: format_rfc3339_human(&r.completed_at),
            completed_at_iso: r.completed_at.clone(),
            badge_class: r.status.badge_class().to_string(),
            status_label: r.status.label().to_string(),
            audit_filter: format!("action=MigrationCompleted&q={}", r.source_slug),
        }
    }
}

pub struct OrphanRow {
    pub realm_slug: String,
    pub detected_at: String,
    pub detected_at_iso: String,
    pub user_count: u64,
    pub org_count: u64,
}

impl OrphanRow {
    fn from_record(r: &OrphanRecord) -> Self {
        Self {
            realm_slug: r.realm_slug.clone(),
            detected_at: format_rfc3339_human(&r.detected_at),
            detected_at_iso: r.detected_at.clone(),
            user_count: r.user_count,
            org_count: r.org_count,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/migrations/list.html")]
struct MigrationsListTemplate {
    migrations: Vec<MigrationRow>,
    orphans: Vec<OrphanRow>,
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

pub async fn admin_migrations_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    let history = match state.identity.realm_move_history().await {
        Ok(history) => history,
        Err(e) => {
            tracing::warn!(error = %e, "the history of realm moves cannot be read");
            return super::handlers_common::server_error();
        }
    };
    let migrations: Vec<MigrationRow> = history.iter().map(MigrationRow::from_record).collect();

    let orphans: Vec<OrphanRow> = state
        .orphaned_realms
        .iter()
        .map(OrphanRow::from_record)
        .collect();

    render(&MigrationsListTemplate {
        migrations,
        orphans,
        chrome: true,
        active: "migrations",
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

#[derive(Debug, Deserialize)]
pub struct OrphanResolveForm {
    pub csrf: String,
    pub slug: String,
    pub destination: Option<String>,
}

#[derive(Default, Template)]
#[template(path = "ui/admin/migrations/_orphan_yaml.html")]
struct OrphanYamlTemplate {
    slug: String,
    destination: Option<String>,
    command: String,
    refused: Option<String>,
}

pub async fn admin_migrations_orphan_resolve(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<OrphanResolveForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let destination = form.destination.as_deref().map(str::trim);
    let destination = destination.filter(|d| !d.is_empty());
    match orphan_command(&state, &form.slug, destination).await {
        Ok(Ok(command)) => render(&OrphanYamlTemplate {
            destination: destination.map(str::to_string),
            slug: form.slug,
            command,
            refused: None,
        }),
        Ok(Err(refused)) => render(&OrphanYamlTemplate {
            refused: Some(refused),
            ..OrphanYamlTemplate::default()
        }),
        Err(e) => {
            tracing::warn!(error = %e, "the realms of a move cannot be read");
            super::handlers_common::server_error()
        }
    }
}

async fn orphan_command(
    state: &WebState,
    source: &str,
    destination: Option<&str>,
) -> Result<Result<String, String>, IdentityError> {
    if state.identity.get_realm_by_name(source).await?.is_none() {
        return Ok(Err(format!("There is no realm '{source}' any more.")));
    }
    let action = if let Some(name) = destination {
        if name == source {
            return Ok(Err("Choose another realm than the source.".to_string()));
        }
        match state.identity.get_realm_by_name(name).await? {
            None => return Ok(Err(format!("There is no realm '{name}'."))),
            Some(realm) if realm.status() != RealmStatus::Active => {
                return Ok(Err(format!("Realm '{name}' is not active.")));
            }
            Some(_) => format!("move-users {source} --to {name}"),
        }
    } else {
        format!("delete {source}")
    };
    Ok(Ok(format!(
        "hearth realm {action} --url {} --token-env HEARTH_ADMIN_TOKEN",
        state.public_base_url()
    )))
}
