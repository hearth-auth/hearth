pub(crate) fn release_free_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let start = std::time::Instant::now();
        // SAFETY: `malloc_trim` takes no pointers; glibc locks each arena while
        // it trims it, so it is safe to call while other threads allocate.
        let released = unsafe { libc::malloc_trim(0) } == 1;
        tracing::debug!(
            released,
            elapsed_us = start.elapsed().as_micros(),
            "returned free heap memory to the system"
        );
    }
}
