use std::io;
use std::path::Path;

const MIB: u64 = 1024 * 1024;

const MOST_ROOM_KEPT: u64 = 1024 * MIB;

const DISK_PER_RECORD_BYTE: u64 = 12;

pub fn check_room(incoming: u64) -> io::Result<()> {
    check_volume(&std::env::temp_dir(), "temporary directory", incoming)
}

pub(super) fn check_data_room(data_dir: &Path, records: u64) -> io::Result<()> {
    let data_dir = std::path::absolute(data_dir)?;
    let there = data_dir
        .ancestors()
        .find(|dir| dir.exists())
        .unwrap_or(&data_dir);
    let incoming = records
        .saturating_mul(DISK_PER_RECORD_BYTE)
        .saturating_add(MIB);
    check_volume(there, "data directory", incoming)
}

fn check_volume(dir: &Path, name: &str, incoming: u64) -> io::Result<()> {
    let free = fs2::available_space(dir)?;
    let needed = incoming.saturating_add(room_kept(fs2::total_space(dir)?));
    if free >= needed {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::StorageFull,
        format!(
            "the volume of the {name} has too little free space for this archive: {} MiB needed, \
             {} MiB free. Nothing was restored",
            needed.div_ceil(MIB),
            free / MIB
        ),
    ))
}

fn room_kept(total: u64) -> u64 {
    (total / 20).min(MOST_ROOM_KEPT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * MIB;

    #[test]
    fn a_twentieth_of_the_volume_or_one_gibibyte_stays_free() {
        assert_eq!(room_kept(20 * MIB), MIB);
        assert_eq!(room_kept(100 * GIB), GIB);
    }

    #[test]
    fn an_upload_larger_than_the_volume_is_refused_and_a_small_one_is_not() {
        check_room(0).expect("room for nothing");
        let refused = check_room(u64::MAX).expect_err("no volume is that large");

        assert_eq!(refused.kind(), io::ErrorKind::StorageFull);
    }

    #[test]
    fn a_restore_needs_room_where_the_data_directory_is_or_will_be() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = dir.path().join("not/there/yet");

        check_data_room(&new, 0).expect("room for an empty archive");
        let refused = check_data_room(&new, u64::MAX / 2).expect_err("no volume is that large");

        let text = refused.to_string();
        assert!(
            text.contains("data directory") && text.contains("MiB needed"),
            "{text}"
        );
        assert!(!dir.path().join("not").exists());
    }
}
