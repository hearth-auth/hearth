use std::sync::Arc;

use tracing::{error, info, warn};

use hearth::config::reconcile::{
    Applied, MigrationHistoryRecord, MigrationHistoryStatus, OrphanRecord,
};
use hearth::config::Config;
use hearth::identity::migration::cross_realm::{
    CrossRealmMigrationError, CrossRealmMigrationReport,
};
use hearth::identity::IdentityError;

use super::cluster_file::{not_applied, ClusterFile, Turn};
use super::identity::Engines;
use super::storage::NodeStorage;
use crate::cli::config_cmd::{is_cluster_node, migration_source, unfinished_moves};
use crate::cli::rbac::log_orphaned_references;
use crate::cli::startup_panel::log_verbose_startup_diagnostics;

pub(super) struct Reconciled {
    pub(super) orphaned_realms: Vec<OrphanRecord>,
    pub(super) migration_records: Vec<MigrationHistoryRecord>,
}

pub(super) async fn reconcile_config(
    config: &Config,
    node: &NodeStorage,
    engines: &mut Engines<'_>,
    verbose: bool,
    cluster_file: Option<&ClusterFile>,
) -> Result<Reconciled, Box<dyn std::error::Error>> {
    let turn = match cluster_file {
        Some(file) => file.turn_at_start().await,
        None => Turn::Apply,
    };
    let apply = || match refused_moves(config, node, engines) {
        Some(moves) => Ok(Err(vec![moves])),
        None => apply_config_diff(config, node, engines),
    };
    let applied = match cluster_file {
        _ if turn != Turn::Apply => false,
        Some(file) => file
            .apply_at_start(|| apply().unwrap_or_else(|e| Err(vec![e])))
            .is_ok(),
        None => {
            let applied = apply()
                .map_err(|e| not_applied(&[e]))?
                .inspect_err(|parts| error!("{}", not_applied(parts)));
            node.config_status
                .set(applied.as_ref().err().map_or(&[], Vec::as_slice));
            applied.is_ok()
        }
    };

    engines
        .window
        .run(&node.storage, || {
            engines.identity.apply_system_realm_mfa_required(true)
        })
        .await
        .map_err(|e| {
            let ends = node.cluster.end_reason();
            ends.unwrap_or_else(|| format!("could not apply the system realm MFA policy: {e}"))
        })?;
    match hearth::identity::realms_with_mfa_off(engines.identity.as_ref()) {
        Ok(off) if !off.is_empty() => warn!(
            realms = %off.join(", "),
            "MFA is NOT required in these realms: a stolen password alone signs a user in. \
             Remove `mfa_required: false` from hearth.yaml to require a second factor."
        ),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "could not list realms for the MFA policy check"),
    }

    warn_about_unmet_mfa(engines.identity.as_ref());

    if let Err(e) =
        hearth::config::reconcile::warn_about_unfinished_realms(engines.identity.as_ref())
    {
        warn!(error = %e, "could not list realms for unfinished restores and deletes");
    }

    hearth::config::reconcile::reconcile_rbac_seeds(
        engines.identity.as_ref(),
        engines.rbac.as_ref(),
    );

    if applied {
        finish_apply(config, node, engines);
    }

    log_orphaned_references(engines.identity.as_ref(), engines.rbac.as_ref(), config);

    let orphaned_realms = if matches!(turn, Turn::Apply | Turn::Applied | Turn::Retry) {
        hearth::config::reconcile::detect_orphaned_realms(
            engines.identity.as_ref(),
            config,
            node.storage.as_ref(),
            node.clock.now(),
        )
    } else {
        Vec::new()
    };

    warn_about_system_sourced_policies(engines);

    let migration_records =
        hearth::config::reconcile::load_migration_records(node.storage.as_ref());

    if verbose {
        log_verbose_startup_diagnostics(config, engines.identity.as_ref());
    }

    require_default_realm(config, node, engines).await;

    Ok(Reconciled {
        orphaned_realms,
        migration_records,
    })
}

fn refused_moves(config: &Config, node: &NodeStorage, engines: &Engines<'_>) -> Option<String> {
    if !is_cluster_node(config) {
        return None;
    }
    let moves = unfinished_moves(config, engines.identity.as_ref(), node.storage.as_ref())?;
    Some(format!("nothing was changed: {moves}"))
}

fn finish_apply(config: &Config, node: &NodeStorage, engines: &Engines<'_>) {
    let current_snapshot = hearth::config::ConfigSnapshot::from_config(config, node.clock.now());
    if let Err(e) =
        hearth::config::reconcile::save_snapshot(node.storage.as_ref(), &current_snapshot)
    {
        error!(error = %e, "failed to persist config snapshot; next startup will treat config as unchanged");
    }

    if config.demo.enabled {
        let ie = Arc::clone(&engines.identity);
        let demo_config = config.clone();
        tokio::task::spawn_blocking(move || {
            hearth::config::reconcile::seed_demo_realms(ie.as_ref(), &demo_config);
        });
    }

    if !is_cluster_node(config) {
        run_realm_migrations(config, node, engines);
    }
}

fn apply_config_diff(
    config: &Config,
    node: &NodeStorage,
    engines: &Engines<'_>,
) -> Result<Applied, String> {
    let prev_snapshot = match hearth::config::reconcile::load_snapshot(node.storage.as_ref()) {
        Ok(snap) => snap,
        Err(e) => {
            error!(error = %e, "failed to load config snapshot; treating as first startup");
            None
        }
    };

    let baseline = prev_snapshot.clone().unwrap_or_else(|| {
        hearth::config::ConfigSnapshot::from_config(
            &hearth::config::Config::default(),
            node.clock.now(),
        )
    });
    let config_diffs = hearth::config::compute_diff(&baseline, config);
    if !config_diffs.is_empty() {
        info!(
            count = config_diffs.len(),
            "config diff detected on startup"
        );
    }

    let changes = hearth::config::reconcile::apply_diff(
        &config_diffs,
        config,
        engines.identity.as_ref(),
        engines.rbac.as_ref(),
    );

    let realms = match hearth::config::reconcile::reconcile_realms(
        engines.identity.as_ref(),
        engines.rbac.as_ref(),
        config,
    ) {
        Ok(report) => {
            if !report.created.is_empty()
                || !report.archived.is_empty()
                || !report.updated.is_empty()
                || !report.unarchived.is_empty()
            {
                info!(
                    created = report.created.len(),
                    updated = report.updated.len(),
                    archived = report.archived.len(),
                    unarchived = report.unarchived.len(),
                    "realm reconciliation complete"
                );
            }
            report.left_out
        }
        Err(e) => parts_of(e)?,
    };
    let mut parts = changes.map_or_else(parts_of, |()| Ok(Vec::new()))?;
    parts.extend(realms);
    parts.sort();
    parts.dedup();
    Ok(if parts.is_empty() { Ok(()) } else { Err(parts) })
}

fn parts_of(error: IdentityError) -> Result<Vec<String>, String> {
    match error {
        IdentityError::ConfigNotApplied { parts } => Ok(parts),
        other => Err(other.to_string()),
    }
}

fn first_names(names: &[String]) -> String {
    const SHOWN: usize = 20;
    match names.len().checked_sub(SHOWN) {
        None | Some(0) => names.join(", "),
        Some(more) => format!("{} and {more} more", names[..SHOWN].join(", ")),
    }
}

pub(crate) fn warn_about_unmet_mfa(identity: &dyn hearth::identity::IdentityEngine) {
    match hearth::identity::settings_no_method_can_meet(identity) {
        Ok(realms) => {
            for unmet in realms {
                warn!(
                    realm = %unmet.realm,
                    organizations = %first_names(&unmet.organizations),
                    applications = %first_names(&unmet.applications),
                    "these organizations and applications require MFA, but no method in \
                     mfa_methods of the realm satisfies it: nobody can meet the requirement. \
                     Allow totp or webauthn in hearth.yaml, or switch the requirement off."
                );
            }
        }
        Err(e) => warn!(error = %e, "could not check the MFA requirements of organizations"),
    }
}

fn warn_about_system_sourced_policies(engines: &Engines<'_>) {
    for legacy in
        hearth::identity::find_system_sourced_cross_realm_policies(engines.identity.as_ref())
    {
        tracing::warn!(
            realm_id = %legacy.target_realm_id.as_uuid(),
            realm_name = %legacy.target_realm_name,
            policy_id = %legacy.policy_id,
            allowed_capabilities = ?legacy.allowed_capabilities,
            "cross-realm trust policy names the system realm as its source in a \
             tenant realm. It gates what the platform operator may do inside that \
             realm and predates the guard that would now refuse to write it. \
             Review it, and if it was not intended delete it with DELETE \
             /admin/realms/<realm_id>/cross-realm-policies/<policy_id>."
        );
    }
}

async fn require_default_realm(config: &Config, node: &NodeStorage, engines: &mut Engines<'_>) {
    if let Some(name) = config.server.default_realm.as_deref() {
        match engines
            .window
            .run(&node.storage, || engines.identity.get_realm_by_name(name))
            .await
        {
            Ok(Some(_)) => {}
            Ok(None)
                if config
                    .realms
                    .as_ref()
                    .is_some_and(|realms| realms.contains_key(name)) =>
            {
                error!(
                    realm_name = %name,
                    "server.default_realm names a declared realm that does not exist yet; \
                     nobody can sign in to it"
                );
            }
            Ok(None) => {
                error!(
                    realm_name = %name,
                    "server.default_realm names a realm that does not exist; refusing to start"
                );
                std::process::exit(1);
            }
            Err(e) => {
                error!(error = %e, "server.default_realm lookup failed");
                std::process::exit(1);
            }
        }
    }
}

fn run_realm_migrations(config: &Config, node: &NodeStorage, engines: &Engines<'_>) {
    if let Some(realms_cfg) = config.realms.as_ref() {
        for (dst_slug, realm_cfg) in realms_cfg {
            let Some((src_slug, move_semantics)) = migration_source(realm_cfg) else {
                continue;
            };

            let dst_realm = match engines.identity.get_realm_by_name(dst_slug) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    error!(realm_name = %dst_slug, "cross-realm migration: destination realm not found after reconciliation");
                    continue;
                }
                Err(e) => {
                    error!(error = %e, "cross-realm migration: destination realm lookup failed");
                    continue;
                }
            };
            let src_realm = match engines.identity.get_realm_by_name(src_slug) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    warn!(
                        src_slug,
                        "cross-realm migration: source realm not found; skipping"
                    );
                    continue;
                }
                Err(e) => {
                    error!(error = %e, "cross-realm migration: source realm lookup failed");
                    continue;
                }
            };

            let migrate_cfg = realm_cfg.migrate.clone().unwrap_or_default();
            let opts = hearth::identity::migration::cross_realm::CrossRealmMigrateOptions {
                move_semantics,
                orgs: migrate_cfg.orgs,
                on_conflict: migrate_cfg.on_conflict,
            };

            let now = hearth::config::reconcile::format_unix_secs_rfc3339(
                u64::try_from(node.clock.now().as_secs()).unwrap_or_default(),
            );
            match hearth::identity::migration::cross_realm::execute_cross_realm_migration(
                engines.identity.as_ref(),
                engines.rbac.as_ref(),
                node.storage.as_ref(),
                src_realm.id(),
                dst_realm.id(),
                src_slug,
                &opts,
            ) {
                Ok(report) if report.already_completed => {}
                Ok(report) => {
                    info!(
                        src_slug,
                        dst_realm = %dst_slug,
                        migrated = report.migrated,
                        skipped = report.skipped,
                        failed = report.failed,
                        role_assignments_translated = report.role_assignments_translated,
                        "cross-realm migration finished"
                    );
                    hearth::config::reconcile::write_migration_history(
                        node.storage.as_ref(),
                        &hearth::config::reconcile::MigrationHistoryRecord {
                            source_slug: src_slug.to_string(),
                            destination_slug: dst_slug.clone(),
                            move_semantics,
                            users_migrated: report.migrated,
                            users_skipped: report.left_in_source(),
                            role_assignments_translated: report.role_assignments_translated,
                            completed_at: now,
                            status: migration_status(&report),
                            conflict_emails: Vec::new(),
                        },
                    );
                }
                Err(CrossRealmMigrationError::Conflict(conflict_err)) => {
                    error!(error = %conflict_err, "cross-realm migration conflict; refusing to start");
                    hearth::config::reconcile::write_migration_history(
                        node.storage.as_ref(),
                        &hearth::config::reconcile::MigrationHistoryRecord {
                            source_slug: src_slug.to_string(),
                            destination_slug: dst_slug.clone(),
                            move_semantics,
                            users_migrated: 0,
                            users_skipped: 0,
                            role_assignments_translated: 0,
                            completed_at: now,
                            status: MigrationHistoryStatus::Failed,
                            conflict_emails: conflict_err.emails.clone(),
                        },
                    );
                    std::process::exit(1);
                }
                Err(e) => {
                    error!(error = %e, "cross-realm migration cannot run; refusing to start");
                    std::process::exit(1);
                }
            }
        }
    }
}

fn migration_status(report: &CrossRealmMigrationReport) -> MigrationHistoryStatus {
    if report.failed > 0 {
        MigrationHistoryStatus::Failed
    } else if report.skipped > 0 {
        MigrationHistoryStatus::CompletedWithSkips
    } else {
        MigrationHistoryStatus::Completed
    }
}

#[cfg(test)]
mod tests {
    use hearth::config::RealmYamlConfig;

    use super::*;

    fn realm(migrate_from: Option<&str>, copy_from: Option<&str>) -> RealmYamlConfig {
        RealmYamlConfig {
            migrate_from: migrate_from.map(str::to_string),
            copy_from: copy_from.map(str::to_string),
            ..RealmYamlConfig::default()
        }
    }

    #[test]
    fn migrate_from_moves_the_users_and_copy_from_copies_them() {
        assert_eq!(
            migration_source(&realm(Some("old"), None)),
            Some(("old", true))
        );
        assert_eq!(
            migration_source(&realm(None, Some("old"))),
            Some(("old", false))
        );
    }

    #[test]
    fn a_migration_with_a_failed_user_is_recorded_as_failed() {
        let status = |failed, skipped| {
            migration_status(&CrossRealmMigrationReport {
                failed,
                skipped,
                ..Default::default()
            })
        };
        assert!(matches!(status(1, 1), MigrationHistoryStatus::Failed));
        assert!(matches!(
            status(0, 1),
            MigrationHistoryStatus::CompletedWithSkips
        ));
        assert!(matches!(status(0, 0), MigrationHistoryStatus::Completed));
    }

    #[test]
    fn migrate_from_wins_over_copy_from() {
        assert_eq!(
            migration_source(&realm(Some("moved"), Some("copied"))),
            Some(("moved", true))
        );
    }

    #[test]
    fn a_realm_without_a_source_migrates_nothing() {
        assert_eq!(migration_source(&realm(None, None)), None);
    }
}
