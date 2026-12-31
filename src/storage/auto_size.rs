const ESTIMATED_BYTES_PER_HOT_ENTRY: usize = 1024;

const MIN_HOT_TIER_CAPACITY: usize = 1_000;

const MARGIN_FLOOR_BYTES: usize = 2 * 1024 * 1024 * 1024;

const CGROUP_V1_UNLIMITED_THRESHOLD: usize = 100 * 1024 * 1024 * 1024 * 1024;

#[must_use]
pub fn detect_available_memory() -> Option<usize> {
    let read = |path| std::fs::read_to_string(path).ok();
    available_memory(
        read("/proc/meminfo").as_deref(),
        read("/sys/fs/cgroup/memory.max").as_deref(),
        read("/sys/fs/cgroup/memory/memory.limit_in_bytes").as_deref(),
    )
}

fn available_memory(
    meminfo: Option<&str>,
    cgroup_v2: Option<&str>,
    cgroup_v1: Option<&str>,
) -> Option<usize> {
    [
        meminfo.and_then(parse_meminfo_available),
        cgroup_v2.and_then(parse_cgroup_v2_max),
        cgroup_v1.and_then(parse_cgroup_v1_limit),
    ]
    .into_iter()
    .flatten()
    .min()
}

pub fn auto_size_hot_tier_capacity(override_max_memory: Option<usize>) -> usize {
    let budget = match override_max_memory {
        Some(b) => b,
        None => detect_available_memory().unwrap_or(0),
    };

    if budget == 0 {
        return MIN_HOT_TIER_CAPACITY;
    }

    let margin = (budget * 20 / 100).max(MARGIN_FLOOR_BYTES);
    let hot_bytes = budget.saturating_sub(margin);

    if hot_bytes == 0 {
        return MIN_HOT_TIER_CAPACITY;
    }

    (hot_bytes / ESTIMATED_BYTES_PER_HOT_ENTRY).max(MIN_HOT_TIER_CAPACITY)
}

pub(crate) fn parse_meminfo_available(contents: &str) -> Option<usize> {
    for line in contents.lines() {
        if line.starts_with("MemAvailable:") {
            let kb = line.split_whitespace().nth(1)?.parse::<usize>().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

pub(crate) fn parse_cgroup_v1_limit(contents: &str) -> Option<usize> {
    let limit = contents.trim().parse::<usize>().ok()?;
    if limit >= CGROUP_V1_UNLIMITED_THRESHOLD {
        None
    } else {
        Some(limit)
    }
}

pub(crate) fn parse_cgroup_v2_max(contents: &str) -> Option<usize> {
    let trimmed = contents.trim();
    if trimmed == "max" {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_meminfo_realistic() {
        let contents = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    12288000 kB\n";
        assert_eq!(parse_meminfo_available(contents), Some(12_582_912_000));
    }

    #[test]
    fn parse_meminfo_no_available_line() {
        let contents = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\n";
        assert_eq!(parse_meminfo_available(contents), None);
    }

    #[test]
    fn parse_meminfo_empty() {
        assert_eq!(parse_meminfo_available(""), None);
    }

    #[test]
    fn parse_cgroup_v1_limited() {
        assert_eq!(parse_cgroup_v1_limit("4294967296\n"), Some(4_294_967_296));
    }

    #[test]
    fn parse_cgroup_v1_limited_with_newline() {
        assert_eq!(parse_cgroup_v1_limit("4294967296\n\n"), Some(4_294_967_296));
    }

    #[test]
    fn parse_cgroup_v1_unlimited_near_max() {
        assert_eq!(
            parse_cgroup_v1_limit("9223372036854771712\n"),
            None,
            "8 EiB sentinel should be treated as unlimited"
        );
    }

    #[test]
    fn parse_cgroup_v1_unlimited_threshold() {
        let threshold: usize = 100 * 1024 * 1024 * 1024 * 1024;
        assert_eq!(parse_cgroup_v1_limit(&format!("{threshold}\n")), None);
    }

    #[test]
    fn parse_cgroup_v1_under_threshold() {
        let under: usize = 99 * 1024 * 1024 * 1024 * 1024;
        assert_eq!(parse_cgroup_v1_limit(&format!("{under}\n")), Some(under));
    }

    #[test]
    fn parse_cgroup_v2_limited() {
        assert_eq!(parse_cgroup_v2_max("8589934592\n"), Some(8_589_934_592));
    }

    #[test]
    fn parse_cgroup_v2_max_string_unlimited() {
        assert_eq!(parse_cgroup_v2_max("max\n"), None);
    }

    #[test]
    fn parse_cgroup_v2_max_string_unlimited_no_newline() {
        assert_eq!(parse_cgroup_v2_max("max"), None);
    }

    #[test]
    fn parse_cgroup_v2_garbage() {
        assert_eq!(parse_cgroup_v2_max("not-a-number\n"), None);
    }

    #[test]
    fn parse_cgroup_v2_empty() {
        assert_eq!(parse_cgroup_v2_max(""), None);
    }

    #[test]
    fn the_container_limit_wins_over_the_memory_of_the_host() {
        let host = Some("MemAvailable:   14680064 kB\n");
        let limit = Some("536870912\n");
        assert_eq!(available_memory(host, limit, None), Some(536_870_912));
        assert_eq!(available_memory(host, None, limit), Some(536_870_912));
    }

    #[test]
    fn the_free_memory_wins_over_a_larger_or_absent_limit() {
        let host = Some("MemAvailable:    1048576 kB\n");
        let free = Some(1_073_741_824);
        assert_eq!(available_memory(host, Some("8589934592\n"), None), free);
        assert_eq!(available_memory(host, Some("max\n"), None), free);
        assert_eq!(
            available_memory(host, None, Some("9223372036854771712\n")),
            free
        );
        assert_eq!(available_memory(None, None, None), None);
    }

    #[test]
    fn zero_budget_returns_floor() {
        assert_eq!(auto_size_hot_tier_capacity(Some(0)), 1_000);
    }

    #[test]
    fn tiny_budget_below_margin_returns_floor() {
        let budget = 1024 * 1024 * 1024;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 1_000);
    }

    #[test]
    fn three_gib_budget() {
        let budget = 3 * 1024 * 1024 * 1024;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 1_048_576);
    }

    #[test]
    fn four_gib_budget() {
        let budget = 4 * 1024 * 1024 * 1024;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 2_097_152);
    }

    #[test]
    fn thirty_two_gib_budget() {
        let budget = 34_359_738_368usize;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 26_843_545);
    }

    #[test]
    fn ten_gib_budget_margin_is_percentage() {
        let budget = 10 * 1024 * 1024 * 1024;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 8_388_608);
    }

    #[test]
    fn exactly_margin_floor() {
        let budget = MARGIN_FLOOR_BYTES;
        assert_eq!(auto_size_hot_tier_capacity(Some(budget)), 1_000);
    }
}
