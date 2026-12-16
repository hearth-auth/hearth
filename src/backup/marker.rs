use std::path::{Path, PathBuf};

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{GaugeVec, Opts};

use crate::core::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupSource {
    Online,
    Offline,
}

impl BackupSource {
    pub const ALL: [Self; 2] = [Self::Online, Self::Offline];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
        }
    }

    fn file_name(self) -> &'static str {
        match self {
            Self::Online => "backup-last-success-online",
            Self::Offline => "backup-last-success-offline",
        }
    }
}

#[must_use]
pub fn marker_path(data_dir: &Path, source: BackupSource) -> PathBuf {
    data_dir.join(source.file_name())
}

pub fn record_success(data_dir: &Path, source: BackupSource, at: Timestamp) -> std::io::Result<()> {
    let secs = at.as_secs().max(0);
    let target = marker_path(data_dir, source);
    let tmp = data_dir.join(format!(
        ".{}.{}.{}.tmp",
        source.file_name(),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp, format!("{secs}\n"))?;
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[must_use]
pub fn last_success(data_dir: &Path, source: BackupSource) -> Option<u64> {
    std::fs::read_to_string(marker_path(data_dir, source))
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub struct BackupStatusCollector {
    data_dir: PathBuf,
    last_success: GaugeVec,
}

impl BackupStatusCollector {
    #[must_use]
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            last_success: GaugeVec::new(
                Opts::new(
                    "hearth_backup_last_success_timestamp_seconds",
                    "Unix time of the last successful backup, by source (online: POST \
                     /admin/backup, offline: hearth backup create); 0 if none",
                ),
                &["source"],
            )
            .expect("metric descriptor is valid"),
        }
    }
}

impl Collector for BackupStatusCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.last_success.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        for source in BackupSource::ALL {
            let secs = last_success(&self.data_dir, source)
                .map_or(0.0, |s| std::time::Duration::from_secs(s).as_secs_f64());
            self.last_success
                .with_label_values(&[source.as_str()])
                .set(secs);
        }
        self.last_success.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_success_reads_back_per_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let at = Timestamp::from_micros(1_800_000_000_000_000);

        assert_eq!(last_success(dir.path(), BackupSource::Online), None);
        record_success(dir.path(), BackupSource::Online, at).expect("record");

        assert_eq!(
            last_success(dir.path(), BackupSource::Online),
            Some(1_800_000_000)
        );
        assert_eq!(
            last_success(dir.path(), BackupSource::Offline),
            None,
            "an online backup must not set the offline marker"
        );
    }

    #[test]
    fn a_later_success_replaces_the_marker_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        for secs in [1_800_000_000, 1_800_086_400] {
            record_success(
                dir.path(),
                BackupSource::Offline,
                Timestamp::from_micros(secs * 1_000_000),
            )
            .expect("record");
        }
        assert_eq!(
            last_success(dir.path(), BackupSource::Offline),
            Some(1_800_086_400)
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["backup-last-success-offline"], "got {names:?}");
    }

    #[test]
    fn an_unreadable_marker_reads_as_no_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            marker_path(dir.path(), BackupSource::Online),
            "not a time\n",
        )
        .expect("write");
        assert_eq!(last_success(dir.path(), BackupSource::Online), None);
    }
}
