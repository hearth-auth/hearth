use std::sync::Arc;

use hearth::cluster::state_machine;
use hearth::identity::migration::realm_with_unlisted_users;
use hearth::storage::{EmbeddedStorageEngine, RealFs, StorageConfig, StorageError};

pub(crate) fn open_store(config: StorageConfig) -> Result<EmbeddedStorageEngine, StorageError> {
    refuse_users_missing_from_the_lists(&config)?;
    EmbeddedStorageEngine::open(config)
}

pub(crate) fn open_cluster_store(
    config: StorageConfig,
) -> Result<EmbeddedStorageEngine, StorageError> {
    refuse_users_missing_from_the_lists(&config)?;
    state_machine::open_storage(config, Arc::new(RealFs))
}

fn refuse_users_missing_from_the_lists(config: &StorageConfig) -> Result<(), StorageError> {
    let looked = EmbeddedStorageEngine::look_before_upgrade(config, |store| {
        realm_with_unlisted_users(store)
    })?;
    let reason = match looked {
        None | Some(Ok(None)) => return Ok(()),
        Some(Ok(Some(realm))) => format!(
            "realm {} has users that are missing from its user lists. A release before 4.10.0 \
             wrote them, and no later release completed the lists. The users themselves are \
             complete. Take a backup with the release that ran until now and restore it into a \
             new data directory. See \"Check how old the data directory is\" in \
             docs/guides/upgrading.md",
            realm.as_uuid()
        ),
        Some(Err(e)) => format!("its users could not be counted: {e}"),
    };
    Err(StorageError::UpgradeRefused {
        data_dir: config.data_dir.clone(),
        reason,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                rust_files(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }

    #[test]
    fn every_command_opens_the_store_through_this_file() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![src.join("main.rs"), src.join("cluster_cli.rs")];
        rust_files(&src.join("cli"), &mut files);
        assert!(files.len() > 15, "{files:?}");

        let others: Vec<&PathBuf> = files
            .iter()
            .filter(|path| !path.ends_with("cli/store.rs") && !path.ends_with("tests.rs"))
            .filter(|path| {
                let text = std::fs::read_to_string(path).expect("read source");
                let shipped = text
                    .split("#[cfg(test)]\nmod tests {")
                    .next()
                    .unwrap_or_default();
                ["StorageEngine::open", "state_machine::open_storage("]
                    .iter()
                    .any(|open| shipped.contains(open))
            })
            .collect();

        assert!(
            others.is_empty(),
            "these open the store themselves: {others:?}"
        );
    }
}
