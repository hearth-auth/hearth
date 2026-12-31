use std::path::{Path, PathBuf};
use std::sync::Arc;

use hearth::audit::AuditEngine;
use hearth::config::Config;
use hearth::identity::{IdentityConfig, IdentityEngine};
use hearth::rbac::RbacEngine;
use hearth::storage::{StorageEngine, StorageError};

use crate::cli::engines::build_all_engines_with;
use crate::cli::engines::cli_storage_config;
use crate::cli::engines::oidc_config_from;
use crate::cli::engines::token_config_from;
use crate::cli::keys::resolve_storage_kek;
use crate::cli::store::open_store;

pub(crate) struct OfflineStore {
    pub(crate) identity: Arc<dyn IdentityEngine>,
    pub(crate) audit: Arc<dyn AuditEngine>,
    pub(crate) rbac: Arc<dyn RbacEngine>,
    pub(crate) config: Config,
    pub(crate) data_dir: PathBuf,
}

impl OfflineStore {
    pub(crate) fn open(
        command: &str,
        data_dir: Option<&Path>,
        config_path: Option<&Path>,
        sole_cluster_node: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = config_path
            .map(|path| {
                Config::from_file_unchecked(path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))
            })
            .transpose()?;
        let data_dir = data_dir.map_or_else(
            || {
                config.as_ref().map_or_else(
                    || PathBuf::from("data"),
                    |c| PathBuf::from(&c.storage.data_dir),
                )
            },
            Path::to_path_buf,
        );
        if !data_dir.is_dir() {
            return Err(format!(
                "data directory '{}' does not exist; pass --data-dir or a --config whose \
                 storage.data_dir names the node's store",
                data_dir.display()
            )
            .into());
        }
        if !holds_a_store(&data_dir)? {
            return Err(no_store(&data_dir).into());
        }
        if data_dir.join("raft.db").exists() && !sole_cluster_node {
            return Err(format!(
                "'{}' is a cluster node's data directory (it holds raft.db). `{command}` \
                 writes straight into the store, outside Raft: what it writes would exist on \
                 this node only and fork the replicated audit chain. Pass \
                 --sole-cluster-node only when this node next starts as the cluster's only \
                 member and every other node rejoins empty from its snapshot",
                data_dir.display()
            )
            .into());
        }

        let kek = if std::env::var_os("HEARTH_KEK").is_some() {
            resolve_storage_kek(None)?
        } else {
            let from_file = config.as_ref();
            resolve_storage_kek(from_file.and_then(|c| c.security.key_encryption_key.as_deref()))?
        };
        let storage = match open_store(cli_storage_config(&data_dir)) {
            Ok(storage) => Arc::new(storage),
            Err(StorageError::AlreadyLocked { data_dir }) => {
                return Err(format!(
                    "data directory '{}' is locked by another process. `{command}` opens the \
                     store itself: stop `hearth serve` on this node, run the command, then \
                     start the server again",
                    data_dir.display()
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        };
        let config = match config {
            Some(config) => config,
            None => config_of_the_last_start(storage.as_ref())?,
        };
        let (identity, audit, rbac) = build_all_engines_with(
            &(storage as Arc<dyn StorageEngine>),
            IdentityConfig {
                oidc: oidc_config_from(&config),
                token: token_config_from(&config),
                key_encryption_key: kek,
                ..IdentityConfig::default()
            },
        )?;
        Ok(Self {
            identity,
            audit,
            rbac,
            config,
            data_dir,
        })
    }
}

fn config_of_the_last_start(storage: &dyn StorageEngine) -> Result<Config, StorageError> {
    let mut config = Config::default();
    if let Some(last) = hearth::config::reconcile::load_snapshot(storage)? {
        config.oidc.issuer = last.oidc_issuer;
        config.token.issuer = last.token.issuer;
        config.token.audience = last.token.audience;
    }
    Ok(config)
}

pub(crate) fn scratch_without_store(
    data_dir: &Path,
    read_only: bool,
) -> std::io::Result<Option<tempfile::TempDir>> {
    if !read_only || holds_a_store(data_dir)? {
        return Ok(None);
    }
    tempfile::tempdir().map(Some)
}

pub(crate) fn no_store(data_dir: &Path) -> String {
    format!(
        "data directory '{}' holds no store. Check that --data-dir or --config names the right \
         one. For a new server, start `hearth serve` and create the first administrator on the \
         setup page",
        data_dir.display()
    )
}

pub(crate) fn holds_a_store(data_dir: &Path) -> std::io::Result<bool> {
    for file in ["FORMAT", "hearth.wal", "hearth.keys", "hearth.host_key"] {
        if data_dir.join(file).try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}
