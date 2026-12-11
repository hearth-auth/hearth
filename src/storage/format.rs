use std::path::Path;

use super::error::StorageError;
use super::fs::Fs;

pub const STORE_FORMAT_VERSION: u32 = 6;

pub const FORMAT_FILE: &str = "FORMAT";

const FORMAT_PREFIX: &str = "hearth-store-format ";

pub(crate) fn check_or_init(data_dir: &Path, fs: &dyn Fs) -> Result<(), StorageError> {
    let path = data_dir.join(FORMAT_FILE);
    match fs.read(&path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.trim();
            let version = text
                .strip_prefix(FORMAT_PREFIX)
                .and_then(|v| v.parse::<u32>().ok());
            if version == Some(STORE_FORMAT_VERSION) {
                return Ok(());
            }
            Err(StorageError::UnsupportedStoreFormat {
                data_dir: data_dir.to_path_buf(),
                found: text.chars().take(64).collect(),
                supported: STORE_FORMAT_VERSION,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => write_format(data_dir, fs),
        Err(e) => Err(StorageError::Io(e)),
    }
}

fn write_format(data_dir: &Path, fs: &dyn Fs) -> Result<(), StorageError> {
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
