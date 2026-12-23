use std::path::Path;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::core::{Clock as _, SystemClock};
use crate::identity::error::IdentityError;
use crate::identity::keys::{config_applied_files_key, system_realm_id};
use crate::storage::{StorageEngine, StorageError};

pub type Applied = Result<(), Vec<String>>;

pub fn failed_parts(error: IdentityError) -> Vec<String> {
    match error {
        IdentityError::ConfigNotApplied { parts } => parts,
        other => vec![other.to_string()],
    }
}

const FILES_KEPT: usize = 100;

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedFiles {
    pub files: Vec<String>,
    pub not_applied: Vec<String>,
}

impl AppliedFiles {
    pub fn load(storage: &dyn StorageEngine) -> Result<Self, StorageError> {
        let Some(bytes) = storage.get(&system_realm_id(), &config_applied_files_key())? else {
            return Ok(Self::default());
        };
        serde_json::from_slice(&bytes).map_err(|e| StorageError::DeserializationFailed {
            reason: format!("applied files: {e}"),
        })
    }

    pub fn save(&self, storage: &dyn StorageEngine) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec(self).map_err(|e| StorageError::DeserializationFailed {
            reason: format!("applied files: {e}"),
        })?;
        storage.put_batch(&system_realm_id(), &[(config_applied_files_key(), bytes)])
    }

    pub fn is_last(&self, file: &str) -> bool {
        self.files.last().is_some_and(|last| last == file)
    }

    pub fn put_last(&mut self, file: &str) {
        self.files.retain(|known| known != file);
        self.files.push(file.to_string());
        let too_many = self.files.len().saturating_sub(FILES_KEPT);
        self.files.drain(..too_many);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadAnswer {
    pub started_us: i64,
    pub applied: bool,
    pub message: String,
}

impl ReloadAnswer {
    pub const FILE: &'static str = "hearth.reload";

    pub fn now_us() -> i64 {
        SystemClock.now().as_micros()
    }

    pub fn read(path: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let new = path.with_extension("reload.new");
        std::fs::write(&new, serde_json::to_vec(self)?)?;
        std::fs::rename(new, path)
    }
}

#[derive(Default)]
pub struct ConfigStatus {
    not_applied: Mutex<Vec<String>>,
    answer: watch::Sender<Option<ReloadAnswer>>,
}

impl ConfigStatus {
    pub fn not_applied(&self) -> Vec<String> {
        self.lock().clone()
    }

    pub fn is_applied(&self) -> bool {
        self.lock().is_empty()
    }

    pub fn set(&self, not_applied: &[String]) -> bool {
        let mut known = self.lock();
        if known.as_slice() == not_applied {
            return false;
        }
        crate::metrics::metrics().set_config_not_applied(!not_applied.is_empty());
        *known = not_applied.to_vec();
        true
    }

    pub fn answer(&self, answer: ReloadAnswer) {
        self.answer.send_replace(Some(answer));
    }

    pub async fn answer_since(&self, started_us: i64) -> Option<ReloadAnswer> {
        let mut answers = self.answer.subscribe();
        let answered = answers
            .wait_for(|a| a.as_ref().is_some_and(|a| a.started_us >= started_us))
            .await
            .ok()?;
        answered.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.not_applied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
