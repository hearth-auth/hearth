use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::{error, info, warn};

use hearth::cluster::{ClusterEngine, CONFIG_DIFFERS_WAY_OUT};
use hearth::config::reconcile::{load_applied_files, save_applied_file};
use hearth::config::{shared_digest, Config};
use hearth::storage::StorageEngine;

use super::storage::NodeStorage;
use crate::cli::config_cmd::effective_config_path;

const START_WAIT: Duration = Duration::from_secs(10);
const START_POLL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    Apply,
    Applied,
    Wait,
    Outdated,
}

fn turn(applied: &[String], loaded: &str, leads: bool) -> Turn {
    if applied.last().is_some_and(|last| last == loaded) {
        Turn::Applied
    } else if applied.iter().any(|known| known == loaded) {
        Turn::Outdated
    } else if leads {
        Turn::Apply
    } else {
        Turn::Wait
    }
}

pub(crate) struct ClusterFile {
    cluster: Arc<ClusterEngine>,
    storage: Arc<dyn StorageEngine>,
    path: PathBuf,
    files: Mutex<Files>,
}

struct Files {
    loaded: String,
    refused: String,
    not_reloaded: String,
}

impl ClusterFile {
    pub(super) fn open(
        config: &Config,
        node: &NodeStorage,
        path: Option<&Path>,
    ) -> std::io::Result<Option<Self>> {
        let Some(path) = effective_config_path(path).filter(|_| config.cluster.is_some()) else {
            return Ok(None);
        };
        Ok(Some(Self {
            cluster: Arc::clone(&node.cluster),
            storage: Arc::clone(&node.storage),
            files: Mutex::new(Files {
                loaded: shared_digest(&path)?,
                refused: String::new(),
                not_reloaded: String::new(),
            }),
            path,
        }))
    }

    fn turn(&self, loaded: &str) -> Option<Turn> {
        let leads = self.leads();
        let applied = load_applied_files(self.storage.as_ref()).ok()?;
        Some(turn(&applied, loaded, leads))
    }

    pub(super) async fn turn_at_start(&self) -> Turn {
        let loaded = self.lock().loaded.clone();
        let deadline = tokio::time::Instant::now() + START_WAIT;
        loop {
            match self.turn(&loaded) {
                Some(Turn::Wait) | None if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(START_POLL).await;
                }
                turn => return turn.unwrap_or(Turn::Wait),
            }
        }
    }

    pub(super) fn applied_at_start(&self) {
        self.record(&self.lock().loaded);
    }

    pub(crate) fn reload(&self, apply: impl FnOnce() -> bool) {
        let mut files = self.lock();
        match shared_digest(&self.path) {
            Ok(digest) => files.loaded = digest,
            Err(e) => {
                error!(error = %e, "could not read hearth.yaml");
                return;
            }
        }
        if self.leads() {
            self.apply(&files.loaded, apply);
        }
        self.report(&files.loaded);
    }

    fn apply(&self, loaded: &str, apply: impl FnOnce() -> bool) {
        if apply() || self.leads() {
            self.record(loaded);
        }
    }

    pub(crate) fn follow(&self, apply: impl FnOnce() -> bool, adopt: impl FnOnce() -> bool) {
        let mut files = self.lock();
        match self.turn(&files.loaded) {
            None => return,
            Some(Turn::Apply) => {
                let on_disk = shared_digest(&self.path).unwrap_or_default();
                if on_disk == files.loaded {
                    self.apply(&files.loaded, apply);
                } else if on_disk != files.not_reloaded {
                    warn!(
                        "hearth.yaml changed on the disk after this node read it, so this new \
                         leader applies nothing: run `hearth config reload` here"
                    );
                    files.not_reloaded = on_disk;
                }
            }
            Some(Turn::Applied) => {}
            Some(Turn::Wait | Turn::Outdated) => {
                let on_disk = shared_digest(&self.path).unwrap_or_default();
                if on_disk != files.refused && self.turn(&on_disk) == Some(Turn::Applied) {
                    if adopt() {
                        files.loaded = on_disk;
                    } else {
                        files.refused = on_disk;
                    }
                }
            }
        }
        self.report(&files.loaded);
    }

    fn leads(&self) -> bool {
        self.cluster.accepts_writes()
            && matches!(
                self.cluster.not_ready_reason(),
                None | Some("config_differs")
            )
    }

    fn record(&self, loaded: &str) {
        match save_applied_file(self.storage.as_ref(), loaded) {
            Ok(()) => info!("the cluster applied hearth.yaml of this node"),
            Err(e) => error!(error = %e, "could not store that the cluster applied hearth.yaml"),
        }
    }

    fn report(&self, loaded: &str) {
        let Some(turn) = self.turn(loaded) else {
            return;
        };
        let differs = turn != Turn::Applied;
        if self.cluster.set_config_differs(differs) == differs {
            return;
        }
        if differs {
            warn!(
                "hearth.yaml of this node differs from the file that the cluster applied: \
                 {CONFIG_DIFFERS_WAY_OUT}"
            );
        } else {
            info!("hearth.yaml of this node is the file that the cluster applied");
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::{turn, Turn};

    #[test]
    fn only_a_leader_applies_and_only_a_file_that_the_cluster_never_applied() {
        let applied = ["one", "two"].map(str::to_string);
        for (loaded, leads, expected) in [
            ("two", true, Turn::Applied),
            ("two", false, Turn::Applied),
            ("one", true, Turn::Outdated),
            ("one", false, Turn::Outdated),
            ("three", true, Turn::Apply),
            ("three", false, Turn::Wait),
        ] {
            assert_eq!(turn(&applied, loaded, leads), expected, "{loaded} {leads}");
        }
        assert_eq!(turn(&[], "one", true), Turn::Apply);
    }
}
