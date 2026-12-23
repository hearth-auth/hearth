use std::path::PathBuf;
use std::sync::Arc;

use tracing::{error, info, warn};

use hearth::cluster::{ClusterEngine, ClusterStorageAdapter, StartUpReads};
use hearth::config::{ClusterConfig, Config, StorageSection};
use hearth::core::{Clock, SystemClock};
use hearth::identity::migration::realm_with_unlisted_users;
use hearth::storage::{CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tokio::task::JoinHandle;

use super::{shutdown_requested, ShutdownSignal};
use crate::cli::restore_marker;
use crate::report_startup_fatal;

const PRODUCTION_DATA_DIR_MARKER: &str = ".hearth-production";

pub(super) struct NodeStorage {
    pub(super) clock: Arc<dyn Clock>,
    pub(super) inner: Arc<EmbeddedStorageEngine>,
    pub(super) config: StorageConfig,
    pub(super) cluster: Arc<ClusterEngine>,
    pub(super) raft_server: Option<JoinHandle<()>>,
    pub(super) start_up_reads: StartUpReads,
    pub(super) storage: Arc<dyn StorageEngine>,
}

pub(super) async fn open_storage(
    config: &Config,
    shutdown: &ShutdownSignal,
) -> Result<NodeStorage, Box<dyn std::error::Error>> {
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;

    let clustered = config.cluster.is_some();
    let (inner, storage_config) = if config.dev_mode {
        let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
        let data_path = if let Some(dir) =
            resolve_dev_data_dir(env_override.as_deref(), &config.storage.data_dir)
        {
            refuse_production_data_dir_in_dev(&dir)?;
            restore_marker::refuse_unfinished(&dir)?;
            dir
        } else {
            let temp_dir = tempfile::tempdir()?;
            temp_dir.keep()
        };
        info!(path = %data_path.display(), "using data directory (dev mode)");
        let storage_config = dev_storage_config(&config.storage, data_path, &clock);
        let engine = Arc::new(open_node_storage(&storage_config, clustered)?);
        (engine, storage_config)
    } else {
        restore_marker::refuse_unfinished(std::path::Path::new(&config.storage.data_dir))?;
        let storage_config = production_storage_config(&config.storage, &clock);
        let engine = Arc::new(open_node_storage(&storage_config, clustered)?);
        mark_production_data_dir(std::path::Path::new(&config.storage.data_dir))?;
        (engine, storage_config)
    };
    if let Err(e) =
        hearth::metrics::metrics().export_data_dir_space(storage_config.data_dir.clone())
    {
        warn!(error = %e, "the data directory's free space is not on /metrics");
    }
    if let Err(e) = hearth::metrics::metrics().register(Box::new(
        hearth::backup::marker::BackupStatusCollector::new(storage_config.data_dir.clone()),
    )) {
        warn!(error = %e, "the last backup time is not on /metrics");
    }

    let mut raft_server = None;
    let cluster: Arc<ClusterEngine> = if let Some(cluster_cfg) = &config.cluster {
        match ClusterEngine::build_clustered(Arc::clone(&inner), cluster_cfg, &storage_config).await
        {
            Ok(engine) => {
                let engine = Arc::new(engine);
                let handle =
                    spawn_peer_server(cluster_cfg, Arc::clone(&engine), shutdown.clone()).await?;
                raft_server = Some(handle);
                warn!(
                    node_id = cluster_cfg.node_id,
                    peer_address = %cluster_cfg.peer_address,
                    "EXPERIMENTAL: Raft cluster mode active. Multi-node clustering is NOT \
                     production-supported: docs/dev/CONSISTENCY.md lists what does not hold \
                     yet. The supported production topology is single-node: omit the \
                     `cluster:` section. See docs/guides/clustering.md."
                );
                engine
            }
            Err(e) => {
                report_startup_fatal(&format!(
                    "Raft ClusterEngine init failed (cluster section is present — \
                     single-node fallback is not permitted): {e}"
                ));
                return Err(e.into());
            }
        }
    } else {
        Arc::new(ClusterEngine::single_node(Arc::clone(&inner)))
    };

    let start_up_reads = cluster.start_up_reads();

    let storage: Arc<dyn StorageEngine> =
        Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::clone(&cluster),
            config.storage.max_writes_in_flight,
        ));

    Ok(NodeStorage {
        clock,
        inner,
        config: storage_config,
        cluster,
        raft_server,
        start_up_reads,
        storage,
    })
}

fn dev_storage_config(
    section: &StorageSection,
    data_path: PathBuf,
    clock: &Arc<dyn Clock>,
) -> StorageConfig {
    let mut storage_config = StorageConfig::dev(data_path);
    if section.fsync_enabled(true) {
        storage_config.wal_config.sync_mode = hearth::storage::wal::SyncMode::EveryWrite;
        info!("storage.fsync: true honoured in dev mode — WAL uses SyncMode::EveryWrite");
    }
    if let Some(cap) = section.hot_tier_capacity {
        storage_config.set_hot_tier_capacity(cap);
        info!(
            capacity = cap,
            "hot tier capacity overridden from config (dev mode)"
        );
    }
    apply_storage_tuning(storage_config, section, clock)
}

fn production_storage_config(section: &StorageSection, clock: &Arc<dyn Clock>) -> StorageConfig {
    let hot_tier_capacity = section.hot_tier_capacity.unwrap_or_else(|| {
        let cap =
            hearth::storage::auto_size::auto_size_hot_tier_capacity(section.hot_tier_max_memory);
        info!(
            capacity = cap,
            memory_budget = ?section.hot_tier_max_memory,
            "hot tier auto-sized",
        );
        cap
    });

    debug_assert!(
        section.fsync_enabled(false),
        "config validation must reject storage.fsync: false outside dev mode"
    );
    let storage_config = StorageConfig::production(
        PathBuf::from(&section.data_dir),
        section.wal_max_size_bytes,
        section.memtable_flush_bytes,
        hot_tier_capacity,
    );
    apply_storage_tuning(storage_config, section, clock)
}

fn apply_storage_tuning(
    mut storage_config: StorageConfig,
    section: &StorageSection,
    clock: &Arc<dyn Clock>,
) -> StorageConfig {
    storage_config.compaction = CompactionConfig {
        enabled: section.compaction.enabled,
        interval_secs: section.compaction.interval_secs,
        min_sst_count: section.compaction.min_sst_count,
        max_sst_count: section.compaction.max_sst_count,
        merge_min: section.compaction.merge_min,
    };
    storage_config.block_cache_bytes = section.block_cache_bytes;
    storage_config.set_hot_tier_per_realm_metrics(section.hot_tier_per_realm_metrics);
    storage_config.clock = Arc::clone(clock);
    storage_config
}

fn open_node_storage(
    storage_config: &StorageConfig,
    clustered: bool,
) -> Result<EmbeddedStorageEngine, Box<dyn std::error::Error>> {
    refuse_users_missing_from_the_lists(storage_config)?;
    Ok(if clustered {
        hearth::cluster::state_machine::open_storage(
            storage_config.clone(),
            Arc::new(hearth::storage::RealFs),
        )?
    } else {
        EmbeddedStorageEngine::open(storage_config.clone())?
    })
}

fn refuse_users_missing_from_the_lists(
    storage_config: &StorageConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let looked = EmbeddedStorageEngine::look_before_upgrade(storage_config, |store| {
        realm_with_unlisted_users(store)
    })?;
    let Some(realm) = looked.transpose()?.flatten() else {
        return Ok(());
    };
    Err(format!(
        "realm {} in data directory '{}' has users that are missing from its user lists: a \
         release before 4.10.0 wrote them, and no later release completed the lists. The users \
         themselves are complete, and nothing was changed. Take a backup with the release that \
         ran until now and restore it into a new data directory. See \"Check how old the data \
         directory is\" in docs/guides/upgrading.md",
        realm.as_uuid(),
        storage_config.data_dir.display()
    )
    .into())
}

fn mark_production_data_dir(data_dir: &std::path::Path) -> Result<(), String> {
    let marker = data_dir.join(PRODUCTION_DATA_DIR_MARKER);
    if marker.exists() {
        return Ok(());
    }
    std::fs::write(
        &marker,
        "This data directory is used by a production `hearth serve`.\n\
         `hearth serve --dev` refuses to open it: dev mode writes without fsync and\n\
         hashes passwords with test-strength Argon2 parameters.\n",
    )
    .map_err(|e| format!("failed to write {}: {e}", marker.display()))
}

fn refuse_production_data_dir_in_dev(data_dir: &std::path::Path) -> Result<(), String> {
    let marker = data_dir.join(PRODUCTION_DATA_DIR_MARKER);
    if marker.exists() {
        return Err(format!(
            "refusing to start in --dev mode on {}: it holds {PRODUCTION_DATA_DIR_MARKER}, so a \
             production server uses it, and dev mode writes without fsync and hashes passwords \
             with test-strength parameters. Point --dev at a different storage.data_dir (or \
             HEARTH_DEV_DATA_DIR). To debug production data under --dev, copy the directory and \
             delete {PRODUCTION_DATA_DIR_MARKER} from the copy.",
            data_dir.display()
        ));
    }
    Ok(())
}

pub(super) fn resolve_dev_data_dir(
    env_override: Option<&str>,
    config_data_dir: &str,
) -> Option<PathBuf> {
    if let Some(dir) = env_override.map(str::trim).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let config_data_dir = config_data_dir.trim();
    if !config_data_dir.is_empty() && config_data_dir != StorageSection::DEFAULT_DATA_DIR {
        return Some(PathBuf::from(config_data_dir));
    }
    None
}

async fn spawn_peer_server(
    cluster_cfg: &ClusterConfig,
    engine: Arc<ClusterEngine>,
    shutdown: ShutdownSignal,
) -> Result<JoinHandle<()>, Box<dyn std::error::Error>> {
    let peer_server = match hearth::cluster::PeerServer::bind(cluster_cfg).await {
        Ok(peer_server) => peer_server,
        Err(e) => {
            report_startup_fatal(&format!("Raft peer gRPC server cannot start: {e}"));
            return Err(e);
        }
    };
    let shutdown = shutdown_requested(shutdown);
    Ok(tokio::spawn(async move {
        if let Err(e) = peer_server.serve_with_shutdown(engine, shutdown).await {
            error!(error = %e, "Raft peer gRPC server terminated");
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use hearth::config::Config;
    use hearth::core::{Clock, SystemClock};
    use hearth::storage::wal::SyncMode;

    use super::*;

    fn tuned_section() -> hearth::config::StorageSection {
        let mut section = Config::default().storage;
        section.compaction.enabled = false;
        section.compaction.interval_secs = 7;
        section.compaction.min_sst_count = 3;
        section.compaction.max_sst_count = 9;
        section.compaction.merge_min = 2;
        section.block_cache_bytes = 12_345;
        section.hot_tier_capacity = Some(77);
        section
    }

    #[test]
    fn dev_data_dir_env_override_wins() {
        assert_eq!(
            resolve_dev_data_dir(Some("/srv/env"), "./data/config"),
            Some(PathBuf::from("/srv/env"))
        );
    }

    #[test]
    fn dev_data_dir_honors_non_default_config() {
        assert_eq!(
            resolve_dev_data_dir(None, "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
    }

    #[test]
    fn dev_data_dir_default_config_is_ephemeral() {
        assert_eq!(
            resolve_dev_data_dir(None, StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    #[test]
    fn dev_data_dir_blank_env_falls_through_to_config() {
        assert_eq!(
            resolve_dev_data_dir(Some("   "), "./data/tier-miss"),
            Some(PathBuf::from("./data/tier-miss"))
        );
        assert_eq!(
            resolve_dev_data_dir(Some(""), StorageSection::DEFAULT_DATA_DIR),
            None
        );
    }

    #[test]
    fn both_modes_carry_the_operators_compaction_and_block_cache_settings() {
        let section = tuned_section();
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let dev = dev_storage_config(&section, PathBuf::from("/dev-data"), &clock);
        let production = production_storage_config(&section, &clock);
        for config in [&dev, &production] {
            assert!(!config.compaction.enabled);
            assert_eq!(config.compaction.interval_secs, 7);
            assert_eq!(config.compaction.min_sst_count, 3);
            assert_eq!(config.compaction.max_sst_count, 9);
            assert_eq!(config.compaction.merge_min, 2);
            assert_eq!(config.block_cache_bytes, 12_345);
            assert!(Arc::ptr_eq(&config.clock, &clock));
        }
        assert_eq!(dev.data_dir, PathBuf::from("/dev-data"));
        assert_eq!(production.data_dir, PathBuf::from(&section.data_dir));
        assert!(dev.dev_mode);
        assert!(!production.dev_mode);
    }

    #[test]
    fn dev_mode_writes_without_fsync_unless_storage_fsync_is_true() {
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let mut section = tuned_section();
        section.fsync = None;
        let unsynced = dev_storage_config(&section, PathBuf::from("/d"), &clock);
        assert_eq!(unsynced.wal_config.sync_mode, SyncMode::None);
        section.fsync = Some(true);
        let synced = dev_storage_config(&section, PathBuf::from("/d"), &clock);
        assert_eq!(synced.wal_config.sync_mode, SyncMode::EveryWrite);
    }

    #[test]
    fn production_storage_fsyncs_every_write() {
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let production = production_storage_config(&tuned_section(), &clock);
        assert_eq!(production.wal_config.sync_mode, SyncMode::EveryWrite);
    }
}
