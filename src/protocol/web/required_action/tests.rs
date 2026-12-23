fn build_redirect_location(base: &str, params: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;
    let mut out = base.to_string();
    let mut first = true;
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        first = false;
        for b in k.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                _ => {
                    let _ = write!(out, "%{b:02X}");
                }
            }
        }
        out.push('=');
        for b in v.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char);
                }
                _ => {
                    let _ = write!(out, "%{b:02X}");
                }
            }
        }
    }
    out
}

#[test]
fn build_redirect_location_appends_params() {
    let loc = build_redirect_location(
        "https://app/cb",
        &[("code", "abc"), ("state", "xyz"), ("iss", "https://hearth")],
    );
    assert!(loc.starts_with("https://app/cb?code=abc&state=xyz&iss="));
}

#[test]
fn build_redirect_location_skips_empty_values() {
    let loc = build_redirect_location("https://app/cb", &[("code", "abc"), ("state", "")]);
    assert_eq!(loc, "https://app/cb?code=abc");
}
