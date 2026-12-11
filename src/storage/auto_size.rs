const ESTIMATED_BYTES_PER_HOT_ENTRY: usize = 1024;

const MIN_HOT_TIER_CAPACITY: usize = 1_000;

const MARGIN_FLOOR_BYTES: usize = 2 * 1024 * 1024 * 1024;

const CGROUP_V1_UNLIMITED_THRESHOLD: usize = 100 * 1024 * 1024 * 1024 * 1024;

pub(crate) fn detect_available_memory() -> Option<usize> {
    if let Ok(contents) = std::fs::read_to_string("/proc/meminfo") {
        if let Some(bytes) = parse_meminfo_available(&contents) {
            return Some(bytes);
        }
    }

    if let Ok(contents) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        if let Some(bytes) = parse_cgroup_v2_max(&contents) {
            return Some(bytes);
        }
    }

    if let Ok(contents) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Some(bytes) = parse_cgroup_v1_limit(&contents) {
            let total_mem = std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|m| parse_meminfo_total(&m));
            if let Some(total) = total_mem {
                if bytes < total {
                    return Some(bytes);
                }
            } else if bytes < 256 * 1024 * 1024 * 1024 * 1024 {
                return Some(bytes);
            }
        }
    }

    None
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

pub(crate) fn parse_meminfo_total(contents: &str) -> Option<usize> {
    for line in contents.lines() {
        if line.starts_with("MemTotal:") {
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
    fn parse_meminfo_total_present() {
        let contents = "MemTotal:       16384000 kB\nMemAvailable:    12288000 kB\n";
        assert_eq!(parse_meminfo_total(contents), Some(16_777_216_000));
    }

    #[test]
    fn parse_meminfo_total_absent() {
        assert_eq!(parse_meminfo_total("MemAvailable:    12288000 kB\n"), None);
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
