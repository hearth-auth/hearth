use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

use hearth::cluster::{ClusterEngine, CONFIG_DIFFERS_WAY_OUT};
use hearth::config::reconcile::{Applied, AppliedFiles, ConfigStatus};
use hearth::config::{shared_digest, Config};
use hearth::core::LockUnpoisoned as _;
use hearth::storage::{StorageEngine, StorageError};

use super::storage::NodeStorage;
use crate::cli::config_cmd::effective_config_path;

const START_WAIT: Duration = Duration::from_secs(10);
const START_POLL: Duration = Duration::from_millis(250);

const RETRY_FIRST: Duration = Duration::from_secs(2);
const RETRY_LAST: Duration = Duration::from_secs(60);
const UNFINISHED: &str = "the leader is not done with the file";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    Apply,
    Applied,
    Retry,
    Wait,
    Outdated,
}

fn turn(applied: &AppliedFiles, loaded: &str, leads: bool) -> Turn {
    if applied.is_last(loaded) {
        if applied.not_applied.is_empty() {
            Turn::Applied
        } else {
            Turn::Retry
        }
    } else if applied.files.iter().any(|known| known == loaded) {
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
    status: Arc<ConfigStatus>,
    path: PathBuf,
    files: Mutex<Files>,
}

struct Files {
    loaded: String,
    refused: String,
    not_reloaded: String,
    retry: Option<Retry>,
}

struct Retry {
    at: Instant,
    pause: Duration,
}

impl Retry {
    fn after(earlier: Option<&Self>) -> Self {
        let pause = earlier.map_or(RETRY_FIRST, |r| (r.pause * 2).min(RETRY_LAST));
        Self {
            at: Instant::now() + pause,
            pause,
        }
    }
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
            status: Arc::clone(&node.config_status),
            files: Mutex::new(Files {
                loaded: shared_digest(&path)?,
                refused: String::new(),
                not_reloaded: String::new(),
                retry: None,
            }),
            path,
        }))
    }

    fn turn(&self, loaded: &str) -> Option<Turn> {
        let leads = self.leads();
        let applied = AppliedFiles::load(self.storage.as_ref()).ok()?;
        Some(turn(&applied, loaded, leads))
    }

    pub(super) async fn turn_at_start(&self) -> Turn {
        let loaded = self.files.lock_unpoisoned().loaded.clone();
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

    pub(super) fn apply_at_start(&self, apply: impl FnOnce() -> Applied) -> Applied {
        self.apply(&mut self.files.lock_unpoisoned(), apply)
    }

    pub(crate) fn reload(&self, apply: impl FnOnce() -> Applied) -> Result<String, String> {
        let mut files = self.files.lock_unpoisoned();
        files.loaded = shared_digest(&self.path)
            .map_err(|e| format!("hearth.yaml could not be read again: {e}"))?;
        if self.leads() {
            let applied = self.apply(&mut files, apply);
            self.report(&files.loaded);
            return applied
                .map(|()| {
                    "hearth.yaml is applied. This node leads the cluster: a node that does not \
                     have this file yet is not ready until it has it"
                        .to_string()
                })
                .map_err(|parts| not_applied(&parts));
        }
        self.report(&files.loaded);
        match self.turn(&files.loaded) {
            Some(Turn::Applied) => Ok("the cluster has applied this hearth.yaml".to_string()),
            Some(Turn::Retry) => Err(not_applied(&self.status.not_applied())),
            Some(_) => Ok(format!(
                "this node has read hearth.yaml, but the cluster has not applied this file, and \
                 this node does not lead: {CONFIG_DIFFERS_WAY_OUT}"
            )),
            None => Err("the store does not say which hearth.yaml is applied".to_string()),
        }
    }

    fn apply(&self, files: &mut Files, apply: impl FnOnce() -> Applied) -> Applied {
        let applied = self
            .begin(&files.loaded)
            .and_then(|()| self.end(&files.loaded, apply()));
        files.retry = applied.is_err().then(|| Retry::after(files.retry.as_ref()));
        applied
    }

    fn begin(&self, loaded: &str) -> Applied {
        let mut applied = AppliedFiles::load(self.storage.as_ref()).map_err(|e| not_stored(&e))?;
        if turn(&applied, loaded, true) == Turn::Retry {
            return Ok(());
        }
        applied.put_last(loaded);
        applied.not_applied = vec![UNFINISHED.to_string()];
        applied
            .save(self.storage.as_ref())
            .map_err(|e| not_stored(&e))
    }

    fn end(&self, loaded: &str, result: Applied) -> Applied {
        let mut applied = AppliedFiles::load(self.storage.as_ref()).map_err(|e| not_stored(&e))?;
        if !applied.is_last(loaded) {
            return Err(vec![
                "another node applied another hearth.yaml at the same time".to_string(),
            ]);
        }
        let parts = result.as_ref().err().cloned().unwrap_or_default();
        if applied.not_applied != parts {
            applied.not_applied = parts;
            applied
                .save(self.storage.as_ref())
                .map_err(|e| not_stored(&e))?;
        }
        if result.is_ok() {
            info!("the cluster applied hearth.yaml of this node");
        }
        result
    }

    pub(crate) fn follow(&self, apply: impl FnOnce() -> Applied, adopt: impl FnOnce() -> bool) {
        let mut files = self.files.lock_unpoisoned();
        match self.turn(&files.loaded) {
            None => return,
            Some(Turn::Apply | Turn::Retry) if self.leads() => {
                let on_disk = shared_digest(&self.path).unwrap_or_default();
                if on_disk == files.loaded {
                    if files.retry.as_ref().is_none_or(|r| Instant::now() >= r.at) {
                        let _ = self.apply(&mut files, apply);
                    }
                } else if on_disk != files.not_reloaded {
                    warn!(
                        "hearth.yaml changed on the disk after this node read it, so this \
                         leader applies nothing: run `hearth config reload` here"
                    );
                    files.not_reloaded = on_disk;
                }
            }
            Some(Turn::Applied | Turn::Apply | Turn::Retry) => files.retry = None,
            Some(Turn::Wait | Turn::Outdated) => {
                files.retry = None;
                let on_disk = shared_digest(&self.path).unwrap_or_default();
                let current = [Some(Turn::Applied), Some(Turn::Retry)];
                if on_disk != files.refused && current.contains(&self.turn(&on_disk)) {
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
                None | Some("config_differs" | "config_not_compared")
            )
    }

    fn report(&self, loaded: &str) {
        let Ok(applied) = AppliedFiles::load(self.storage.as_ref()) else {
            return;
        };
        if self.status.set(&applied.not_applied) {
            if applied.not_applied.is_empty() {
                info!("the cluster has applied its hearth.yaml completely");
            } else if applied.not_applied == [UNFINISHED] {
                info!("the leader of the cluster is applying hearth.yaml");
            } else {
                error!("{}", not_applied(&applied.not_applied));
            }
        }
        let differs = !applied.is_last(loaded);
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
}

pub(crate) fn not_applied(parts: &[String]) -> String {
    format!("hearth.yaml could not be applied: {}", parts.join("; "))
}

fn not_stored(e: &StorageError) -> Vec<String> {
    vec![format!(
        "the store does not take which file is applied: {e}"
    )]
}

#[cfg(test)]
mod tests {
    use super::{turn, AppliedFiles, Retry, Turn, RETRY_LAST};

    #[test]
    fn only_a_leader_applies_and_only_a_file_that_the_cluster_never_applied() {
        let mut applied = AppliedFiles::default();
        assert_eq!(turn(&applied, "one", true), Turn::Apply);
        applied.put_last("one");
        applied.put_last("two");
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
    }

    #[test]
    fn a_file_with_a_part_that_failed_is_tried_again_and_no_earlier_file_comes_back() {
        let mut applied = AppliedFiles::default();
        applied.put_last("one");
        applied.put_last("two");
        applied.not_applied = vec!["realm 'acme', roles.clerk: taken".to_string()];
        assert_eq!(turn(&applied, "two", true), Turn::Retry);
        assert_eq!(turn(&applied, "two", false), Turn::Retry);
        assert_eq!(turn(&applied, "one", true), Turn::Outdated);
    }

    #[test]
    fn the_pause_between_two_tries_grows_to_a_minute() {
        let mut last = Retry::after(None);
        let mut pauses = vec![last.pause.as_secs()];
        for _ in 0..6 {
            last = Retry::after(Some(&last));
            pauses.push(last.pause.as_secs());
        }
        assert_eq!(pauses, [2, 4, 8, 16, 32, 60, RETRY_LAST.as_secs()]);
    }
}
