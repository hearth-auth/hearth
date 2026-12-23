pub(super) fn format_ts(ts: crate::core::Timestamp) -> String {
    let secs = ts.as_micros() / 1_000_000;
    let rem = secs.rem_euclid(86_400);
    let days = secs.div_euclid(86_400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let (y, mo, d) = web_civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC")
}

pub(super) fn format_ts_iso(ts: crate::core::Timestamp) -> String {
    let secs = ts.as_micros().div_euclid(1_000_000);
    let rem = secs.rem_euclid(86_400);
    let days = secs.div_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = web_civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(super) fn format_ts_relative(
    ts: crate::core::Timestamp,
    now: crate::core::Timestamp,
) -> String {
    let diff_secs = now.as_micros().saturating_sub(ts.as_micros()) / 1_000_000;
    if diff_secs < 60 {
        return "just now".to_string();
    }
    if diff_secs < 3_600 {
        let mins = diff_secs / 60;
        return format!("{mins}m ago");
    }
    if diff_secs < 86_400 {
        let hours = diff_secs / 3_600;
        return format!("{hours}h ago");
    }
    let secs = ts.as_micros() / 1_000_000;
    let days = secs.div_euclid(86_400);
    let (_, mo, d) = web_civil_from_days(days);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mo_idx = usize::try_from(mo).unwrap_or(1).saturating_sub(1).min(11);
    format!("{} {d}", MONTHS[mo_idx])
}

fn web_civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
