use std::sync::Arc;

use tracing::warn;

use hearth::audit::AuditEngine;
use hearth::config::Config;
use hearth::identity::IdentityEngine;
use hearth::rbac::RbacEngine;
use hearth::storage::StorageEngine;

use crate::cli::args::OrphansAction;
use crate::cli::args::RbacAction;
use crate::cli::engines::build_all_engines_with;
use crate::cli::engines::cli_storage_config;
use crate::cli::engines::refuse_cluster_node_store;
use crate::cli::engines::AllEngines;
use crate::cli::keys::{read_only_kek, resolve_cli_kek};
use crate::cli::offline_store::scratch_without_store;
use crate::cli::store::open_store;

pub(crate) fn run_rbac_command(action: RbacAction) {
    match action {
        RbacAction::Orphans { action } => match action {
            OrphansAction::List { realm, data_dir } => {
                if let Err(e) = run_rbac_orphans_list(realm.as_deref(), &data_dir) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
            OrphansAction::Purge {
                realm,
                data_dir,
                dry_run,
            } => {
                if let Err(e) = run_rbac_orphans_purge(realm.as_deref(), &data_dir, dry_run) {
                    tracing::error!("error: {e}");
                    std::process::exit(1);
                }
            }
        },
    }
}

pub(crate) fn log_orphaned_references(
    identity: &dyn hearth::identity::IdentityEngine,
    rbac: &dyn hearth::rbac::RbacEngine,
    config: &Config,
) {
    let Some(realms) = config.realms.as_ref() else {
        return;
    };
    for realm_name in realms.keys() {
        let Ok(Some(realm)) = identity.get_realm_by_name(realm_name) else {
            continue;
        };
        match rbac.orphaned_references(realm.id()) {
            Ok(orphans) if orphans.is_empty() => {}
            Ok(orphans) => {
                let references: Vec<String> = orphans
                    .iter()
                    .map(|o| format!("{:?}:{}", o.kind, o.reference))
                    .collect();
                warn!(
                    realm = %realm_name,
                    count = orphans.len(),
                    references = ?references,
                    "stored data references registry entries hearth.yaml no longer declares; \
                     they are not granted"
                );
            }
            Err(e) => warn!(realm = %realm_name, error = %e, "orphan summary failed"),
        }
    }
}

enum OrphanedRow {
    Grant(hearth::rbac::UserPermissionGrant),
    Assignment {
        assignment: hearth::rbac::RoleAssignment,
        role: String,
    },
}

impl OrphanedRow {
    fn describe(&self) -> String {
        match self {
            Self::Grant(grant) => format!(
                "extra grant of archived permission {} to user {}",
                grant.permission.as_str(),
                grant.user_id.as_uuid()
            ),
            Self::Assignment { assignment, role } => {
                let (kind, id) = orphan_subject(&assignment.subject);
                format!(
                    "assignment {} of archived or missing role {role} to {kind} {id}",
                    assignment.id
                )
            }
        }
    }
}

fn orphan_subject(subject: &hearth::rbac::Subject) -> (&'static str, String) {
    match subject {
        hearth::rbac::Subject::User(id) => ("user", id.as_uuid().to_string()),
        hearth::rbac::Subject::Group(id) => ("group", id.as_uuid().to_string()),
    }
}

fn open_orphan_engines(
    data_dir: &std::path::Path,
    read_only: bool,
) -> Result<(Option<tempfile::TempDir>, AllEngines), Box<dyn std::error::Error>> {
    let scratch = scratch_without_store(data_dir, read_only)?;
    let data_dir = scratch.as_ref().map_or(data_dir, |dir| dir.path());
    std::fs::create_dir_all(data_dir)?;
    let storage = Arc::new(open_store(cli_storage_config(data_dir))?) as Arc<dyn StorageEngine>;
    let kek = if read_only {
        read_only_kek(storage.as_ref(), None)?
    } else {
        resolve_cli_kek(None)?
    };
    Ok((
        scratch,
        build_all_engines_with(
            &storage,
            hearth::identity::IdentityConfig {
                key_encryption_key: kek,
                leave_clear_records: read_only,
                ..Default::default()
            },
        )?,
    ))
}

fn orphan_realms(
    identity: &dyn IdentityEngine,
    realm: Option<&str>,
) -> Result<Vec<hearth::identity::Realm>, Box<dyn std::error::Error>> {
    if let Some(wanted) = realm {
        let found = match wanted.parse::<uuid::Uuid>() {
            Ok(id) => identity.get_realm(&hearth::core::RealmId::new(id))?,
            Err(_) => identity.get_realm_by_name(wanted)?,
        };
        return found
            .map(|r| vec![r])
            .ok_or_else(|| format!("no realm has the UUID or name {wanted}").into());
    }
    let mut realms = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = identity.list_realms(&hearth::core::PageRequest::new(
            offset,
            hearth::core::MAX_PAGE_LIMIT,
        ))?;
        let count = page.items.len();
        realms.extend(page.items);
        if count < hearth::core::MAX_PAGE_LIMIT as usize {
            return Ok(realms);
        }
        offset += count as u64;
    }
}

fn find_orphaned_rows(
    rbac: &dyn RbacEngine,
    realm_id: &hearth::core::RealmId,
) -> Result<Vec<OrphanedRow>, hearth::rbac::RbacError> {
    let archived: Vec<String> = rbac
        .export_all_permissions(realm_id)?
        .into_iter()
        .filter(|p| p.status == hearth::rbac::PermissionStatus::Archived)
        .map(|p| p.name.as_str().to_string())
        .collect();
    let mut rows = Vec::new();
    if !archived.is_empty() {
        let names: Vec<&str> = archived.iter().map(String::as_str).collect();
        for user_id in rbac.list_permission_grantees(realm_id, &names, usize::MAX)? {
            for grant in rbac.list_user_permissions(realm_id, &user_id)? {
                if names.contains(&grant.permission.as_str()) {
                    rows.push(OrphanedRow::Grant(grant));
                }
            }
        }
    }
    for assignment in rbac.export_all_assignments(realm_id)? {
        let role = match rbac.get_role(realm_id, &assignment.role_id)? {
            None => assignment.role_id.to_string(),
            Some(role) if role.status == hearth::rbac::RoleStatus::Archived => role.name,
            Some(_) => continue,
        };
        rows.push(OrphanedRow::Assignment { assignment, role });
    }
    Ok(rows)
}

fn purge_orphaned_row(
    rbac: &dyn RbacEngine,
    audit: &dyn AuditEngine,
    realm_id: &hearth::core::RealmId,
    row: &OrphanedRow,
) -> Result<(), Box<dyn std::error::Error>> {
    use hearth::audit::{AuditAction, CreateAuditEvent};
    let (action, resource_type, resource_id, metadata) = match row {
        OrphanedRow::Grant(grant) => {
            rbac.revoke_user_permission(realm_id, &grant.user_id, &grant.permission, &grant.scope)?;
            (
                AuditAction::UserPermissionRevoked,
                "user",
                grant.user_id.as_uuid().to_string(),
                serde_json::json!({
                    "via": "cli",
                    "reason": "orphaned",
                    "permission": grant.permission.as_str(),
                    "scope": grant.scope,
                }),
            )
        }
        OrphanedRow::Assignment { assignment, role } => {
            rbac.unassign_role(realm_id, &assignment.id)?;
            let (kind, id) = orphan_subject(&assignment.subject);
            (
                AuditAction::RoleRevoked,
                kind,
                id,
                serde_json::json!({
                    "via": "cli",
                    "reason": "orphaned",
                    "role": role,
                    "assignment_id": assignment.id.to_string(),
                }),
            )
        }
    };
    audit
        .append(&CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "cli".to_string(),
            action,
            resource_type: resource_type.to_string(),
            resource_id,
            metadata: Some(hearth::audit::AuditMetadata::of(&metadata)),
        })
        .map_err(|e| format!("deleted, but the audit event failed: {e}"))?;
    Ok(())
}

fn run_rbac_orphans_list(
    realm: Option<&str>,
    data_dir: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let (_scratch, (identity, _audit, rbac)) = open_orphan_engines(data_dir, true)?;
    let mut count = 0usize;
    for realm in orphan_realms(identity.as_ref(), realm)? {
        for row in find_orphaned_rows(rbac.as_ref(), realm.id())? {
            tracing::info!("realm {}: {}", realm.name(), row.describe());
            count += 1;
        }
    }
    tracing::info!("{count} orphaned reference(s) found.");
    Ok(())
}

fn run_rbac_orphans_purge(
    realm: Option<&str>,
    data_dir: &std::path::Path,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    refuse_cluster_node_store(data_dir, "hearth rbac orphans purge", dry_run)?;
    let (_scratch, (identity, audit, rbac)) = open_orphan_engines(data_dir, dry_run)?;
    let mut count = 0usize;
    for realm in orphan_realms(identity.as_ref(), realm)? {
        for row in find_orphaned_rows(rbac.as_ref(), realm.id())? {
            if dry_run {
                tracing::info!(
                    "[dry-run] would delete in realm {}: {}",
                    realm.name(),
                    row.describe()
                );
            } else {
                purge_orphaned_row(rbac.as_ref(), audit.as_ref(), realm.id(), &row)?;
                tracing::info!("deleted in realm {}: {}", realm.name(), row.describe());
            }
            count += 1;
        }
    }
    if dry_run {
        tracing::info!("[dry-run] {count} orphaned reference(s) would be purged.");
    } else {
        tracing::info!("{count} orphaned reference(s) purged.");
    }
    Ok(())
}
