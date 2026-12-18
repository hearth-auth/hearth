pub(super) fn format_ts(ts: crate::core::Timestamp) -> String {
    super::super::format_ts(ts)
}

pub(super) fn format_ts_relative(
    ts: crate::core::Timestamp,
    now: crate::core::Timestamp,
) -> String {
    super::super::format_ts_relative(ts, now)
}

pub(super) fn format_micros_human(micros: i64) -> String {
    let secs = micros / 1_000_000;
    if secs <= 0 {
        return "0s".to_string();
    }
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if s > 0 || parts.is_empty() {
        parts.push(format!("{s}s"));
    }
    parts.join(" ")
}

pub(super) fn format_kib_human(kib: u32) -> String {
    if kib >= 1024 {
        let mib = f64::from(kib) / 1024.0;
        if (mib.fract()).abs() < f64::EPSILON {
            format!("{} MiB ({kib} KiB)", kib / 1024)
        } else {
            format!("{mib:.1} MiB ({kib} KiB)")
        }
    } else {
        format!("{kib} KiB")
    }
}
