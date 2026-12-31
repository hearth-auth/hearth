use std::sync::Arc;

use tracing::{error, info, warn};

use hearth::config::reconcile::{Applied, OrphanRecord};
use hearth::config::Config;
use hearth::identity::IdentityError;

use super::cluster_file::{not_applied, ClusterFile, Turn};
use super::identity::Engines;
use super::storage::NodeStorage;
use crate::cli::rbac::log_orphaned_references;
use crate::cli::startup_panel::log_verbose_startup_diagnostics;

pub(super) struct Reconciled {
    pub(super) orphaned_realms: Vec<OrphanRecord>,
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
    let apply = || apply_config_diff(config, node, engines);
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
            node.storage.as_ref(),
            node.clock.now(),
        )
    } else {
        Vec::new()
    };

    warn_about_system_sourced_policies(engines);

    if verbose {
        log_verbose_startup_diagnostics(config, engines.identity.as_ref());
    }

    require_default_realm(config, node, engines).await;

    Ok(Reconciled { orphaned_realms })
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
        let mut nothing_yet = Config::default();
        nothing_yet
            .storage
            .data_dir
            .clone_from(&config.storage.data_dir);
        hearth::config::ConfigSnapshot::from_config(&nothing_yet, node.clock.now())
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
                || !report.still_suspended.is_empty()
            {
                info!(
                    created = report.created.len(),
                    updated = report.updated.len(),
                    archived = report.archived.len(),
                    unarchived = report.unarchived.len(),
                    still_suspended = report.still_suspended.len(),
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
             realm. Review it. If it was not intended, an administrator of that realm deletes it, \
             or an operator with a token from `hearth admin token`: DELETE \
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
