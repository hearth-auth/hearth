#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
use tracing::{info, warn};

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[export_name = "_rjem_malloc_conf"]
pub static MALLOC_CONF: &[u8] = b"tcache_max:4096,narenas_ratio:1\0";

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
pub(crate) fn jemalloc_stats() -> Option<hearth::metrics::AllocatorStats> {
    let mut epoch: u64 = 1;
    // SAFETY: `epoch` is a `uint64_t` control and the new value points at a
    // live `u64` of that size. No old value is read (null pointers).
    let refreshed = unsafe {
        tikv_jemalloc_sys::mallctl(
            c"epoch".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&raw mut epoch).cast(),
            std::mem::size_of::<u64>(),
        )
    };
    if refreshed != 0 {
        return None;
    }
    Some(hearth::metrics::AllocatorStats {
        allocated: jemalloc_stat(c"stats.allocated")?,
        active: jemalloc_stat(c"stats.active")?,
        resident: jemalloc_stat(c"stats.resident")?,
        metadata: jemalloc_stat(c"stats.metadata")?,
        retained: jemalloc_stat(c"stats.retained")?,
        tcache: jemalloc_stat(c"stats.arenas.4096.tcache_bytes")?,
    })
}

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
fn jemalloc_stat(name: &std::ffi::CStr) -> Option<u64> {
    let mut value: usize = 0;
    let mut len = std::mem::size_of::<usize>();
    // SAFETY: `name` is NUL-terminated and names a `size_t` statistic. `value`
    // and `len` are live and writable, and `len` holds `value`'s size. No new
    // value is written (null pointer, length 0).
    let read = unsafe {
        tikv_jemalloc_sys::mallctl(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    u64::try_from(value).ok()
}

#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
fn heap_profile_interval(secs: Option<&str>) -> std::time::Duration {
    const DEFAULT: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    secs.and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map_or(DEFAULT, std::time::Duration::from_secs)
}

#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
pub(crate) fn start_heap_profile_dumps() {
    let mut on = false;
    let mut len = std::mem::size_of::<bool>();
    // SAFETY: `opt.prof` is a `bool` option. `on` and `len` are live and
    // writable, and `len` holds `on`'s size. No new value is written.
    let read = unsafe {
        tikv_jemalloc_sys::mallctl(
            c"opt.prof".as_ptr(),
            (&raw mut on).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 || !on {
        warn!(
            "heap-profile build, but jemalloc's profiler is off: set _RJEM_MALLOC_CONF=prof:true"
        );
        return;
    }
    let interval = heap_profile_interval(
        std::env::var("HEARTH_HEAP_PROFILE_INTERVAL_SECS")
            .ok()
            .as_deref(),
    );
    info!(
        interval_secs = interval.as_secs(),
        "writing a jemalloc heap profile at each interval"
    );
    let spawned = std::thread::Builder::new()
        .name("heap-profile".to_owned())
        .spawn(move || loop {
            std::thread::sleep(interval);
            // SAFETY: `prof.dump` reads no old value, and with no new value
            // (null pointer, length 0) jemalloc names the file itself.
            let dumped = unsafe {
                tikv_jemalloc_sys::mallctl(
                    c"prof.dump".as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                )
            };
            if dumped != 0 {
                warn!(errno = dumped, "jemalloc could not write a heap profile");
            }
        });
    if let Err(e) = spawned {
        warn!(error = %e, "the heap-profile thread did not start");
    }
}

pub(crate) static MALLOC_ARENA_CAP: std::sync::OnceLock<ArenaCap> = std::sync::OnceLock::new();

#[derive(Clone, Copy, Debug)]
pub(crate) enum ArenaCap {
    Capped(usize),
    Operator,
    Refused,
}

fn malloc_arena_limit(cores: usize) -> usize {
    cores.max(2)
}

fn operator_sets_arena_limit(env: impl Fn(&str) -> Option<String>) -> bool {
    env("MALLOC_ARENA_MAX").is_some()
        || env("GLIBC_TUNABLES").is_some_and(|t| t.contains("glibc.malloc.arena_max"))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_malloc_arenas(limit: usize) -> bool {
    let Ok(limit) = libc::c_int::try_from(limit) else {
        return false;
    };
    // SAFETY: `mallopt` takes no pointers. It is not thread-safe: `main` calls it
    // first, before it starts another thread.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, limit) == 1 }
}

pub(crate) fn cap_malloc_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let outcome = if operator_sets_arena_limit(|key| std::env::var(key).ok()) {
            ArenaCap::Operator
        } else {
            let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
            let arenas = malloc_arena_limit(cores);
            if limit_malloc_arenas(arenas) {
                ArenaCap::Capped(arenas)
            } else {
                ArenaCap::Refused
            }
        };
        let _ = MALLOC_ARENA_CAP.set(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    fn glibc_allocated_bytes() -> usize {
        // SAFETY: `mallinfo2` takes no arguments and returns a plain struct.
        let info = unsafe { libc::mallinfo2() };
        info.uordblks + info.hblkhd
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    #[test]
    fn rust_allocations_do_not_reach_glibc() {
        const BLOCK: usize = 8 << 20;
        let before = glibc_allocated_bytes();
        let block = std::hint::black_box(vec![1_u8; BLOCK]);
        let after = glibc_allocated_bytes();
        drop(block);
        assert!(
            after < before + BLOCK,
            "glibc holds {} more bytes while an {BLOCK}-byte Vec is live",
            after.saturating_sub(before)
        );
    }

    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_caches_only_small_objects_per_thread() {
        assert_eq!(
            jemalloc_stat(c"opt.tcache_max"),
            Some(4096),
            "the binary must set jemalloc's tcache_max to 4 KiB"
        );
    }

    #[cfg(all(target_os = "linux", not(hearth_system_allocator)))]
    #[test]
    fn jemalloc_has_one_arena_per_core() {
        let mut arenas: libc::c_uint = 0;
        let mut len = std::mem::size_of::<libc::c_uint>();
        // SAFETY: `opt.narenas` is an `unsigned` control. `arenas` and `len` are
        // live and writable, and `len` holds the size of `arenas`. No new value
        // is written (null pointer, length 0).
        let read = unsafe {
            tikv_jemalloc_sys::mallctl(
                c"opt.narenas".as_ptr(),
                (&raw mut arenas).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(read, 0, "jemalloc refused to give opt.narenas");
        // SAFETY: `cpu_set_t` is a plain bit set, for which all zeros is valid.
        let mut cores: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `cores` is live and writable, and the size is its own.
        let read = unsafe {
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut cores)
        };
        assert_eq!(read, 0, "sched_getaffinity failed");
        // SAFETY: the call above filled `cores`; the macro only reads it.
        let cores = unsafe { libc::CPU_COUNT(&cores) };
        assert_eq!(
            libc::c_int::try_from(arenas),
            Ok(cores),
            "each arena keeps address space and records that it never gives back"
        );
    }

    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    #[test]
    fn jemalloc_stats_follow_a_live_allocation() {
        const BLOCK: u64 = 64 << 20;
        const SLACK: u64 = 1 << 20;
        let read = || {
            jemalloc_stats()
                .expect("jemalloc refused a statistics read: is its `stats` feature on?")
        };
        let before = read();
        let block = std::hint::black_box(vec![1_u8; usize::try_from(BLOCK).expect("fits")]);
        let during = read();
        drop(block);
        let after = read();
        assert!(
            during.allocated + SLACK >= before.allocated + BLOCK,
            "allocated {} -> {} while a {BLOCK}-byte Vec is live",
            before.allocated,
            during.allocated
        );
        assert!(
            after.allocated + BLOCK <= during.allocated + SLACK,
            "allocated {} -> {} after the Vec dropped",
            during.allocated,
            after.allocated
        );
        assert!(
            during.allocated <= during.active && during.active < during.resident,
            "{during:?}"
        );
        assert!(during.metadata > 0, "{during:?}");
    }

    #[cfg(all(
        feature = "heap-profile",
        not(any(target_env = "msvc", hearth_system_allocator))
    ))]
    #[test]
    fn the_heap_profile_interval_defaults_to_fifteen_minutes() {
        use std::time::Duration;
        assert_eq!(heap_profile_interval(None), Duration::from_secs(900));
        assert_eq!(heap_profile_interval(Some("60")), Duration::from_secs(60));
        assert_eq!(heap_profile_interval(Some("0")), Duration::from_secs(900));
        assert_eq!(
            heap_profile_interval(Some("soon")),
            Duration::from_secs(900)
        );
    }

    #[cfg(hearth_sanitizer)]
    #[test]
    fn sanitizer_builds_allocate_through_the_sanitizer() {
        extern "C" {
            fn __sanitizer_get_ownership(ptr: *const std::ffi::c_void) -> std::ffi::c_int;
        }
        let block = std::hint::black_box(vec![1_u8; 4096]);
        // SAFETY: a `-Zsanitizer` build links the sanitizer runtime, which
        // exports this function. It only reads the allocator's metadata for
        // the pointer, which stays live until `block` drops.
        let owned = unsafe { __sanitizer_get_ownership(block.as_ptr().cast()) };
        assert_eq!(
            owned, 1,
            "a Vec's block does not belong to the sanitizer's allocator, so the \
             leak check cannot see the binary's Rust allocations"
        );
    }

    #[test]
    fn malloc_arena_limit_is_one_per_core_with_a_floor_of_two() {
        assert_eq!(malloc_arena_limit(1), 2);
        assert_eq!(malloc_arena_limit(2), 2);
        assert_eq!(malloc_arena_limit(16), 16);
    }

    #[test]
    fn an_operator_arena_setting_is_detected() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(operator_sets_arena_limit(env(&[("MALLOC_ARENA_MAX", "4")])));
        assert!(operator_sets_arena_limit(env(&[(
            "GLIBC_TUNABLES",
            "glibc.malloc.trim_threshold=1:glibc.malloc.arena_max=4"
        )])));
        assert!(!operator_sets_arena_limit(env(&[(
            "GLIBC_TUNABLES",
            "glibc.malloc.trim_threshold=131072"
        )])));
        assert!(!operator_sets_arena_limit(env(&[])));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn malloc_heap_count() -> usize {
        let mut buf: *mut libc::c_char = std::ptr::null_mut();
        let mut len: libc::size_t = 0;
        // SAFETY: `buf` and `len` are valid out-pointers that outlive the stream.
        let stream = unsafe { libc::open_memstream(&raw mut buf, &raw mut len) };
        assert!(!stream.is_null(), "open_memstream failed");
        // SAFETY: `stream` is the open stream returned above.
        let rc = unsafe { libc::malloc_info(0, stream) };
        // SAFETY: closes the stream once; `buf`/`len` then hold the written bytes.
        unsafe { libc::fclose(stream) };
        assert_eq!(rc, 0, "malloc_info failed");
        // SAFETY: `buf` points at `len` initialised bytes owned by this function.
        let xml = unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), len) };
        let heaps = String::from_utf8_lossy(xml).matches("<heap nr=").count();
        // SAFETY: open_memstream's buffer is malloc'd and released with free.
        unsafe { libc::free(buf.cast()) };
        heaps
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", not(hearth_system_allocator)))]
    fn stop_jemalloc_background_threads() {
        let mut on = false;
        // SAFETY: `background_thread` is a `bool` control and the new value points
        // at a live `bool` of that size. No old value is read (null pointers).
        let stopped = unsafe {
            tikv_jemalloc_sys::mallctl(
                c"background_thread".as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                (&raw mut on).cast(),
                std::mem::size_of::<bool>(),
            )
        };
        assert_eq!(
            stopped, 0,
            "jemalloc refused to stop its background threads"
        );
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn capped_malloc_arenas_bound_the_heaps_threads_allocate_from() {
        const THREADS: usize = 8;
        #[cfg(not(hearth_system_allocator))]
        stop_jemalloc_background_threads();
        assert!(
            limit_malloc_arenas(2),
            "mallopt(M_ARENA_MAX) refused the cap"
        );
        let existing = malloc_heap_count();
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let blocks: Vec<*mut libc::c_void> = (0..256)
                        .map(|_| {
                            // SAFETY: `malloc` takes no pointers; every block
                            // is freed once, below.
                            unsafe { libc::malloc(4096) }
                        })
                        .collect();
                    barrier.wait();
                    let held = blocks.iter().filter(|block| !block.is_null()).count();
                    for block in blocks {
                        // SAFETY: `block` came from `malloc` above and is
                        // freed once (`free` accepts null).
                        unsafe { libc::free(block) };
                    }
                    held
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().expect("allocating thread panicked"), 256);
        }
        let heaps = malloc_heap_count();
        let bound = existing.max(2);
        assert!(
            heaps <= bound,
            "glibc used {heaps} heaps; the cap is 2 and {existing} existed before it"
        );
    }
}
