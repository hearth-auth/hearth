use std::io;

const MOST_ROOM_KEPT: u64 = 1024 * 1024 * 1024;

pub fn check_room(incoming: u64) -> io::Result<()> {
    let dir = std::env::temp_dir();
    if leaves_room(
        fs2::available_space(&dir)?,
        fs2::total_space(&dir)?,
        incoming,
    ) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::StorageFull,
        "the volume of the temporary directory has too little free space for this archive; \
         free some, or point TMPDIR at a larger volume",
    ))
}

fn leaves_room(free: u64, total: u64, incoming: u64) -> bool {
    let kept = (total / 20).min(MOST_ROOM_KEPT);
    free >= incoming.saturating_add(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn a_temporary_file_leaves_a_twentieth_of_the_volume_or_one_gibibyte_free() {
        for (total, free, incoming, fits) in [
            (20 * 1024, 2048, 1024, true),
            (20 * 1024, 2047, 1024, false),
            (100 * GIB, 5 * GIB, 4 * GIB, true),
            (100 * GIB, 5 * GIB, 4 * GIB + 1, false),
            (100 * GIB, 5 * GIB, u64::MAX, false),
        ] {
            assert_eq!(
                leaves_room(free, total, incoming),
                fits,
                "{free} free of {total}, {incoming} to come"
            );
        }
    }

    #[test]
    fn an_upload_larger_than_the_volume_is_refused_and_a_small_one_is_not() {
        check_room(0).expect("room for nothing");
        let refused = check_room(u64::MAX).expect_err("no volume is that large");

        assert_eq!(refused.kind(), io::ErrorKind::StorageFull);
    }
}
