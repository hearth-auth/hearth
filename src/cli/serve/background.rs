use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, error, info, warn};

use hearth::audit::AuditEngine;
use hearth::config::{CompactionSection, Config};
use hearth::identity::IdentityEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageEngine, StorageError};
use hearth::webhook::dispatcher::AuditEventReceiver;
use hearth::webhook::WebhookEngine;

use super::identity::Engines;
use super::storage::NodeStorage;
use super::ShutdownSignal;

pub(super) struct AuditChain {
    pub(super) webhook_engine: Arc<dyn WebhookEngine>,
    pub(super) webhook_rx: AuditEventReceiver,
    pub(super) audit: Arc<dyn AuditEngine>,
}

pub(super) fn start_background_tasks(
    config: &Config,
    node: &NodeStorage,
    engines: &Engines<'_>,
    webhook_rx: AuditEventReceiver,
    shutdown: &ShutdownSignal,
) -> AuditChain {
    if engines.cleanup_enabled && engines.cleanup_interval_secs > 0 {
        spawn_expiry_sweep(&engines.identity, engines.cleanup_interval_secs);
        spawn_approval_sweep(&engines.identity, engines.cleanup_interval_secs);
    }

    spawn_search_merger(&engines.identity, shutdown);

    let wakes = compaction_wakes(&config.storage.compaction);
    if wakes.periodic || wakes.partial || node.inner.holds_old_storage_keys() {
        spawn_compaction(&node.inner, &config.storage.compaction, wakes);
    }

    let webhook_engine: Arc<dyn WebhookEngine> = Arc::new(
        hearth::webhook::EmbeddedWebhookEngine::new(
            Arc::clone(&node.storage) as Arc<dyn StorageEngine>,
            Arc::clone(&node.clock),
        )
        .with_kek(engines.kek)
        .with_known_realms_only(),
    );

    tokio::spawn(hearth::identity::audit_prune::run_audit_pruner(
        Arc::clone(&engines.audit),
        Arc::clone(&engines.identity),
        Arc::clone(&node.storage) as Arc<dyn StorageEngine>,
        Arc::clone(&node.clock),
        hearth::identity::audit_prune::PruneSchedule::default(),
    ));

    AuditChain {
        webhook_engine,
        webhook_rx,
        audit: Arc::clone(&engines.audit),
    }
}

fn spawn_expiry_sweep(identity: &Arc<dyn IdentityEngine>, interval_secs: u64) {
    let engine = Arc::clone(identity);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
        interval.tick().await;
        loop {
            interval.tick().await;
            let engine = Arc::clone(&engine);
            let sweep = tokio::task::spawn_blocking(move || {
                let batch = hearth::core::MAX_PAGE_LIMIT;
                let mut offset = 0u64;
                loop {
                    let page = match engine
                        .list_realms(&hearth::core::PageRequest::new(offset, batch))
                    {
                        Ok(p) => p,
                        Err(e) => {
                            error!(error = %e, "cleanup: realm enumeration failed, retrying next tick");
                            break;
                        }
                    };
                    let n = page.items.len() as u64;
                    for realm in &page.items {
                        match engine.sweep_expired(realm.id()) {
                            Ok(stats) => {
                                if stats.total_deleted() > 0 {
                                    info!(
                                        realm = %realm.name(),
                                        auth_codes = stats.auth_codes_deleted,
                                        device_codes = stats.device_codes_deleted,
                                        pending_tickets = stats.pending_tickets_deleted,
                                        grant_families = stats.grant_families_deleted,
                                        magic_links = stats.magic_links_deleted,
                                        saml_states = stats.saml_states_deleted,
                                        federation_states = stats.federation_states_deleted,
                                        email_reservations = stats.email_reservations_deleted,
                                        saml_assertions = stats.saml_assertions_deleted,
                                        revoked_jtis = stats.revoked_jtis_deleted,
                                        session_family_rows = stats.session_family_rows_deleted,
                                        session_parent_rows = stats.session_parent_rows_deleted,
                                        sessions = stats.sessions_deleted,
                                        consumed_markers = stats.consumed_markers_deleted,
                                        total = stats.total_deleted(),
                                        rate_trackers_pruned = stats.rate_trackers_pruned,
                                        errors = stats.errors,
                                        "cleanup: swept expired entities",
                                    );
                                }
                            }
                            Err(e) => {
                                warn!(
                                    realm = %realm.name(),
                                    error = %e,
                                    "cleanup: sweep failed for realm",
                                );
                            }
                        }
                    }
                    if n == 0 || offset + n >= page.total {
                        break;
                    }
                    offset += n;
                }
            });
            if let Err(e) = sweep.await {
                error!(error = %e, "cleanup: sweep task failed, retrying next tick");
            }
        }
    });
}

fn spawn_approval_sweep(identity: &Arc<dyn IdentityEngine>, interval_secs: u64) {
    let sweep_engine = Arc::clone(identity);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            interval.tick().await;
            let engine = Arc::clone(&sweep_engine);
            let joined = tokio::task::spawn_blocking(move || {
                let batch = hearth::core::MAX_PAGE_LIMIT;
                let mut offset = 0u64;
                loop {
                    let page =
                        match engine.list_realms(&hearth::core::PageRequest::new(offset, batch))
                        {
                            Ok(p) => p,
                            Err(e) => {
                                warn!(error = %e, "approval_sweep: realm enumeration failed, retrying next tick");
                                break;
                            }
                        };
                    let n = page.items.len() as u64;
                    for realm in &page.items {
                        if let Err(e) = engine.sweep_approval_requests(realm.id()) {
                            warn!(error = %e, realm_id = %realm.id(), "approval_sweep: failed for realm");
                        }
                    }
                    if n == 0 || offset + n >= page.total {
                        break;
                    }
                    offset += n;
                }
            })
            .await;
            if let Err(e) = joined {
                warn!(error = %e, "approval_sweep: task failed, retrying next tick");
            }
        }
    });
}

fn spawn_search_merger(identity: &Arc<dyn IdentityEngine>, shutdown: &ShutdownSignal) {
    let merge_engine = Arc::clone(identity);
    let merge_shutdown = shutdown.clone();
    let stop_shutdown = shutdown.clone();
    tokio::spawn(pace_search_merges(
        move || stop_shutdown.borrow().is_some(),
        move || {
            let engine = Arc::clone(&merge_engine);
            let shutdown = merge_shutdown.clone();
            async move {
                let joined = tokio::task::spawn_blocking(move || {
                    let mut realms = vec![hearth::core::RealmId::new(uuid::Uuid::nil())];
                    let batch = hearth::core::MAX_PAGE_LIMIT;
                    let mut offset = 0u64;
                    loop {
                        let page =
                            match engine.list_realms(&hearth::core::PageRequest::new(offset, batch))
                            {
                                Ok(p) => p,
                                Err(e) => {
                                    warn!(error = %e, "search_merge: realm enumeration failed, retrying next tick");
                                    break;
                                }
                            };
                        let n = page.items.len() as u64;
                        realms.extend(page.items.iter().map(|r| r.id().clone()));
                        if n == 0 || offset + n >= page.total {
                            break;
                        }
                        offset += n;
                    }
                    merge_search_backlog(
                        &realms,
                        SEARCH_MERGE_BATCH,
                        &|| shutdown.borrow().is_some(),
                        |realm, batch| engine.merge_search_index(realm, batch),
                    )
                })
                .await;
                match joined {
                    Ok(applied) => {
                        if applied > 0 {
                            debug!(applied, "search_merge: applied search index writes");
                        }
                        applied
                    }
                    Err(e) => {
                        warn!(error = %e, "search_merge: merge task panicked, retrying next tick");
                        0
                    }
                }
            }
        },
    ));
}

#[derive(Debug, Clone, Copy)]
struct CompactionWakes {
    periodic: bool,
    partial: bool,
}

fn compaction_wakes(section: &CompactionSection) -> CompactionWakes {
    CompactionWakes {
        periodic: section.enabled && section.interval_secs > 0,
        partial: section.enabled && section.max_sst_count > 0,
    }
}

fn spawn_compaction(
    inner: &Arc<EmbeddedStorageEngine>,
    section: &CompactionSection,
    wakes: CompactionWakes,
) {
    let CompactionWakes {
        periodic: periodic_enabled,
        partial: partial_enabled,
    } = wakes;
    let storage_engine = Arc::clone(inner);
    let interval_secs = section.interval_secs;
    let min_sst_count = section.min_sst_count;
    let compaction_notify = inner.compaction_notify();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(if periodic_enabled {
            interval_secs
        } else {
            1
        }));
        interval.tick().await;
        if storage_engine.holds_old_storage_keys() {
            let engine = Arc::clone(&storage_engine);
            match tokio::task::spawn_blocking(move || engine.compact_ssts(min_sst_count)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    warn!(error = %e, "the SST files are still under the old storage key");
                }
                Err(e) => warn!(error = %e, "compaction task panicked"),
            }
        }
        loop {
            #[derive(Clone, Copy)]
            enum Wake {
                Periodic,
                Partial,
            }
            let wake = tokio::select! {
                _ = interval.tick(), if periodic_enabled => Wake::Periodic,
                () = compaction_notify.notified(), if partial_enabled => Wake::Partial,
                else => return,
            };
            let engine = Arc::clone(&storage_engine);
            let result = match wake {
                Wake::Periodic => {
                    tokio::task::spawn_blocking(move || engine.compact_ssts(min_sst_count)).await
                }
                Wake::Partial => {
                    tokio::task::spawn_blocking(move || engine.compact_partial()).await
                }
            };
            match (wake, result) {
                (Wake::Periodic, Ok(Ok(n))) if n > 0 => {
                    info!(merged = n, "background SST compaction complete");
                }
                (Wake::Partial, Ok(Ok(n))) if n > 0 => {
                    info!(merged = n, "partial SST compaction complete");
                }
                (_, Ok(Err(e))) if !matches!(e, StorageError::DiskFull) => {
                    warn!(error = %e, "background SST compaction failed");
                }
                (_, Err(join_err)) => {
                    warn!(error = %join_err, "compaction task panicked");
                }
                _ => {}
            }
        }
    });
}

const SEARCH_MERGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

const SEARCH_MERGE_BATCH: usize = 1_024;

const SEARCH_MERGE_IDLE_MAX: std::time::Duration = std::time::Duration::from_secs(60);

async fn pace_search_merges<Run, Fut>(stopped: impl Fn() -> bool, mut run: Run)
where
    Run: FnMut() -> Fut,
    Fut: std::future::Future<Output = usize>,
{
    let mut wait = SEARCH_MERGE_INTERVAL;
    loop {
        if stopped() {
            break;
        }
        let applied = run().await;
        wait = next_search_merge_wait(wait, applied);
        tokio::time::sleep(wait).await;
    }
}

fn next_search_merge_wait(previous: std::time::Duration, applied: usize) -> std::time::Duration {
    if applied >= SEARCH_MERGE_BATCH {
        SEARCH_MERGE_INTERVAL
    } else {
        previous
            .saturating_mul(2)
            .clamp(SEARCH_MERGE_INTERVAL, SEARCH_MERGE_IDLE_MAX)
    }
}

fn merge_search_backlog<E: std::fmt::Display>(
    realms: &[hearth::core::RealmId],
    batch: usize,
    stop: &dyn Fn() -> bool,
    mut merge: impl FnMut(&hearth::core::RealmId, usize) -> Result<usize, E>,
) -> usize {
    let mut applied = 0usize;
    for realm in realms {
        loop {
            if stop() {
                return applied;
            }
            match merge(realm, batch) {
                Ok(n) => {
                    applied += n;
                    if n < batch {
                        break;
                    }
                }
                Err(e) => {
                    warn!(error = %e, "search_merge: merge failed, retrying next tick");
                    break;
                }
            }
        }
    }
    applied
}

#[cfg(test)]
mod tests {
    use hearth::audit::{AuditAction, CreateAuditEvent};
    use hearth::config::Config;

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn every_part_of_the_server_writes_one_audit_chain_that_webhooks_see() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = Config {
            dev_mode: true,
            ..Config::default()
        };
        config.storage.data_dir = dir.path().join("data").display().to_string();
        let (_stop, shutdown) = tokio::sync::watch::channel(None);
        let node = super::super::storage::open_storage(
            &config,
            &hearth::config::RestartSettings::default(),
            &shutdown,
        )
        .await
        .expect("storage");
        let (engines, webhook_rx) =
            super::super::identity::load_identity(&config, &node, &|| true, None)
                .await
                .expect("engines");
        let mut chain = start_background_tasks(&config, &node, &engines, webhook_rx, &shutdown);

        let realm = engines
            .identity
            .create_realm(&hearth::identity::CreateRealmRequest {
                name: "one-chain".to_string(),
                config: None,
            })
            .expect("realm")
            .id()
            .clone();
        let create_user = |email: &str| {
            engines
                .identity
                .create_user(
                    &realm,
                    &hearth::identity::CreateUserRequest {
                        email: email.to_string(),
                        display_name: "User".to_string(),
                        first_name: String::new(),
                        last_name: String::new(),
                        attributes: std::collections::BTreeMap::new(),
                    },
                )
                .expect("user");
        };
        create_user("first@example.com");
        chain
            .audit
            .append(&CreateAuditEvent {
                realm_id: realm.clone(),
                actor: "admin".to_string(),
                action: AuditAction::RoleAssigned,
                resource_type: "user".to_string(),
                resource_id: "first".to_string(),
                metadata: None,
            })
            .expect("handler event");
        create_user("second@example.com");

        assert!(
            chain
                .audit
                .verify_integrity(&realm, None, None)
                .expect("verify"),
            "the engine and the handlers extend the same chain"
        );
        let mut seen = Vec::new();
        while let Ok(event) = chain.webhook_rx.try_recv() {
            if event.realm_id == realm {
                seen.push(event.action);
            }
        }
        assert_eq!(
            seen,
            vec![
                AuditAction::RealmCreated,
                AuditAction::UserCreated,
                AuditAction::RoleAssigned,
                AuditAction::UserCreated
            ],
            "webhooks see what the engine writes and what the handlers write"
        );
    }

    mod search_merge_run {
        use super::super::merge_search_backlog;
        use hearth::core::RealmId;
        use std::cell::Cell;

        const BATCH: usize = 4;

        fn realms(n: u128) -> Vec<RealmId> {
            (1..=n)
                .map(|i| RealmId::new(uuid::Uuid::from_u128(i)))
                .collect()
        }

        #[test]
        fn a_run_applies_the_whole_backlog_of_every_realm() {
            let left = std::cell::RefCell::new(vec![9usize, 3]);
            let all = realms(2);
            let applied = merge_search_backlog(
                &all,
                BATCH,
                &|| false,
                |realm, batch| -> Result<usize, String> {
                    let k = usize::from(realm != &all[0]);
                    let mut left = left.borrow_mut();
                    let n = left[k].min(batch);
                    left[k] -= n;
                    Ok(n)
                },
            );
            assert_eq!(applied, 12);
            assert_eq!(*left.borrow(), vec![0, 0]);
        }

        #[test]
        fn a_shutdown_stops_the_run_after_the_batch_in_progress() {
            let calls = Cell::new(0usize);
            let applied = merge_search_backlog(
                &realms(2),
                BATCH,
                &|| calls.get() >= 3,
                |_, batch| -> Result<usize, String> {
                    calls.set(calls.get() + 1);
                    Ok(batch)
                },
            );
            assert_eq!(calls.get(), 3);
            assert_eq!(applied, 3 * BATCH);
        }

        #[test]
        fn a_failed_merge_moves_to_the_next_realm() {
            let calls = Cell::new(0usize);
            let applied = merge_search_backlog(&realms(2), BATCH, &|| false, |realm, _| {
                calls.set(calls.get() + 1);
                if realm.as_uuid().as_u128() == 1 {
                    Err("storage error".to_string())
                } else {
                    Ok(2)
                }
            });
            assert_eq!(calls.get(), 2);
            assert_eq!(applied, 2);
        }
    }

    mod search_merge_pacing {
        use super::super::{pace_search_merges, SEARCH_MERGE_BATCH};
        use std::cell::Cell;
        use std::rc::Rc;
        use std::time::Duration;

        async fn runs_in(span: Duration, applied: impl Fn(usize) -> usize + 'static) -> usize {
            let runs = Rc::new(Cell::new(0usize));
            let counted = Rc::clone(&runs);
            let pacer = pace_search_merges(
                || false,
                move || {
                    let i = counted.get();
                    counted.set(i + 1);
                    let n = applied(i);
                    async move { n }
                },
            );
            let ended = tokio::time::timeout(span, pacer).await;
            assert!(ended.is_err(), "the pacer must run until it is stopped");
            runs.get()
        }

        #[tokio::test(start_paused = true)]
        async fn an_idle_merger_runs_about_once_a_minute() {
            let runs = runs_in(Duration::from_secs(600), |_| 0).await;
            assert!(
                (10..=20).contains(&runs),
                "an idle merger ran {runs} times in 10 minutes"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_trickle_of_writes_is_merged_about_once_a_minute() {
            let runs = runs_in(Duration::from_secs(600), |_| 3).await;
            assert!(
                (10..=20).contains(&runs),
                "a merger with a small backlog ran {runs} times in 10 minutes"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_backlog_is_merged_every_second() {
            let runs = runs_in(Duration::from_secs(60), |_| SEARCH_MERGE_BATCH).await;
            assert!(
                runs >= 58,
                "a merger with a backlog ran {runs} times in 60 s"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_backlog_after_an_idle_time_is_merged_every_second_again() {
            let runs = runs_in(Duration::from_secs(20 * 60), |i| {
                if i < 20 {
                    0
                } else {
                    SEARCH_MERGE_BATCH
                }
            })
            .await;
            assert!(
                runs >= 79,
                "a merger ran {runs} times in 20 minutes with a backlog in the last ones"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_stop_ends_the_pacer_before_the_next_run() {
            let runs = Rc::new(Cell::new(0usize));
            let counted = Rc::clone(&runs);
            let seen = Rc::clone(&runs);
            let pacer = pace_search_merges(
                move || seen.get() >= 3,
                move || {
                    counted.set(counted.get() + 1);
                    async { 0 }
                },
            );
            tokio::time::timeout(Duration::from_secs(3_600), pacer)
                .await
                .expect("the pacer ends when stopped");
            assert_eq!(runs.get(), 3);
        }
    }

    fn compaction(enabled: bool, interval_secs: u64, max_sst_count: usize) -> CompactionWakes {
        let mut section = Config::default().storage.compaction;
        section.enabled = enabled;
        section.interval_secs = interval_secs;
        section.max_sst_count = max_sst_count;
        compaction_wakes(&section)
    }

    #[test]
    fn compaction_wakes_on_its_interval_and_on_a_flush_notice() {
        let wakes = compaction(true, 300, 8);
        assert!(wakes.periodic);
        assert!(wakes.partial);
    }

    #[test]
    fn a_zero_interval_or_sst_cap_turns_off_only_that_wake() {
        let no_interval = compaction(true, 0, 8);
        assert!(!no_interval.periodic);
        assert!(no_interval.partial);
        let no_cap = compaction(true, 300, 0);
        assert!(no_cap.periodic);
        assert!(!no_cap.partial);
    }

    #[test]
    fn disabled_compaction_never_wakes() {
        let wakes = compaction(false, 300, 8);
        assert!(!wakes.periodic);
        assert!(!wakes.partial);
    }
}
