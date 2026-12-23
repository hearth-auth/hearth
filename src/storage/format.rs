use std::path::Path;

use super::error::StorageError;
use super::fs::Fs;
use super::manifest::{self, Listing, Manifest, MANIFEST_FILE};

pub const STORE_FORMAT_VERSION: u32 = 7;

const PREVIOUS_FORMAT_VERSION: u32 = 6;

pub const FORMAT_FILE: &str = "FORMAT";

const FORMAT_PREFIX: &str = "hearth-store-format ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreFormat {
    Current,
    Previous,
}

pub(crate) fn check_or_init(data_dir: &Path, fs: &dyn Fs) -> Result<StoreFormat, StorageError> {
    let path = data_dir.join(FORMAT_FILE);
    match fs.read(&path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.trim();
            let version = text
                .strip_prefix(FORMAT_PREFIX)
                .and_then(|v| v.parse::<u32>().ok());
            match version {
                Some(STORE_FORMAT_VERSION) => return Ok(StoreFormat::Current),
                Some(PREVIOUS_FORMAT_VERSION) => return previous(data_dir, fs),
                _ => {}
            }
            Err(StorageError::UnsupportedStoreFormat {
                data_dir: data_dir.to_path_buf(),
                found: text.chars().take(64).collect(),
                supported: STORE_FORMAT_VERSION,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if holds_store_files(data_dir, fs)? {
                return Err(StorageError::MissingStoreFormat {
                    data_dir: data_dir.to_path_buf(),
                    supported: STORE_FORMAT_VERSION,
                });
            }
            Manifest::write(data_dir, fs, &Listing::default())?;
            write_format(data_dir, fs)?;
            Ok(StoreFormat::Current)
        }
        Err(e) => Err(StorageError::Io(e)),
    }
}

pub(crate) fn is_previous(data_dir: &Path) -> bool {
    std::fs::read_to_string(data_dir.join(FORMAT_FILE))
        .is_ok_and(|text| text.trim() == format!("{FORMAT_PREFIX}{PREVIOUS_FORMAT_VERSION}"))
}

fn previous(data_dir: &Path, fs: &dyn Fs) -> Result<StoreFormat, StorageError> {
    match fs.read(&data_dir.join(MANIFEST_FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoreFormat::Previous),
        Err(e) => Err(StorageError::Io(e)),
        Ok(_) => Err(manifest::mismatch(
            data_dir,
            format!(
                "FORMAT says store format {PREVIOUS_FORMAT_VERSION}, but there is a MANIFEST \
                 file, which only store format {STORE_FORMAT_VERSION} has"
            ),
        )),
    }
}

fn holds_store_files(data_dir: &Path, fs: &dyn Fs) -> Result<bool, StorageError> {
    Ok(fs.read_dir(data_dir)?.iter().any(|path| {
        path.extension().is_some_and(|ext| ext == "sst")
            || path
                .file_name()
                .is_some_and(|name| name == "hearth.wal" || name == "hearth.keys")
    }))
}

pub(crate) fn write_format(data_dir: &Path, fs: &dyn Fs) -> Result<(), StorageError> {
    let tmp = data_dir.join(format!("{FORMAT_FILE}.new"));
    {
        let mut file = fs.create(&tmp)?;
        file.write_all(format!("{FORMAT_PREFIX}{STORE_FORMAT_VERSION}\n").as_bytes())?;
        file.sync_all()?;
    }
    fs.rename(&tmp, &data_dir.join(FORMAT_FILE))?;
    fs.sync_dir(data_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::fs::RealFs;

    fn format_text(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(FORMAT_FILE)).expect("read FORMAT")
    }

    #[test]
    fn a_new_data_directory_gets_the_current_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        check_or_init(dir.path(), &RealFs).expect("init");
        assert_eq!(
            format_text(dir.path()),
            format!("hearth-store-format {STORE_FORMAT_VERSION}\n")
        );
        check_or_init(dir.path(), &RealFs).expect("reopen");
    }

    #[test]
    fn another_format_version_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let other = STORE_FORMAT_VERSION + 1;
        std::fs::write(
            dir.path().join(FORMAT_FILE),
            format!("hearth-store-format {other}\n"),
        )
        .expect("write");

        let err = check_or_init(dir.path(), &RealFs).expect_err("must refuse");
        let text = err.to_string();
        assert!(
            matches!(err, StorageError::UnsupportedStoreFormat { .. }),
            "got {err:?}"
        );
        assert!(
            text.contains(&format!("format {other}"))
                && text.contains(&format!("format {STORE_FORMAT_VERSION}"))
                && text.contains("upgrading.md"),
            "the error must name both versions and the upgrade guide: {text}"
        );
        assert_eq!(
            format_text(dir.path()),
            format!("hearth-store-format {other}\n"),
            "a refused directory must not be changed"
        );
    }

    #[test]
    fn store_files_without_a_format_file_are_refused() {
        for name in ["hearth.wal", "hearth.keys", "000001.sst"] {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(dir.path().join(name), "x").expect("write");

            let err = check_or_init(dir.path(), &RealFs).expect_err("must refuse");
            let text = err.to_string();
            assert!(
                matches!(err, StorageError::MissingStoreFormat { .. }),
                "{name}: got {err:?}"
            );
            assert!(
                text.contains("no FORMAT file")
                    && text.contains(&format!("format {STORE_FORMAT_VERSION}"))
                    && text.contains("upgrading.md"),
                "the error must name the cause, the format and the upgrade guide: {text}"
            );
            assert!(
                !dir.path().join(FORMAT_FILE).exists(),
                "{name}: a refused directory must not be changed"
            );
        }
    }

    #[test]
    fn a_directory_with_only_unrelated_files_is_new() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["LOCK", "lost+found", "notes.txt", "FORMAT.new"] {
            std::fs::write(dir.path().join(name), "x").expect("write");
        }
        check_or_init(dir.path(), &RealFs).expect("init");
        assert_eq!(
            format_text(dir.path()),
            format!("hearth-store-format {STORE_FORMAT_VERSION}\n")
        );
    }

    #[test]
    fn an_unreadable_format_file_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(FORMAT_FILE), "something else\n").expect("write");
        let err = check_or_init(dir.path(), &RealFs).expect_err("must refuse");
        assert!(
            matches!(err, StorageError::UnsupportedStoreFormat { .. }),
            "got {err:?}"
        );
    }
}
