pub const REDACTED: &str = "[redacted]";

const SENSITIVE_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "dpop",
    "www-authenticate",
    "proxy-authenticate",
];

const SENSITIVE_MARKERS: &[&str] = &[
    "api-key",
    "apikey",
    "auth",
    "credential",
    "password",
    "private",
    "secret",
    "signature",
    "token",
];

#[must_use]
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if SENSITIVE_NAMES.iter().any(|n| *n == lower) {
        return true;
    }
    SENSITIVE_MARKERS.iter().any(|m| lower.contains(m))
}

#[must_use]
pub fn redact_header_value(name: &str, value: &str) -> String {
    if is_sensitive_header(name) {
        REDACTED.to_string()
    } else {
        value.to_string()
    }
}

#[must_use]
pub fn redacted_headers<N, V>(headers: &[(N, V)]) -> String
where
    N: AsRef<str>,
    V: AsRef<str>,
{
    let mut out = String::new();
    for (name, value) in headers {
        if !out.is_empty() {
            out.push_str("; ");
        }
        let name = name.as_ref();
        out.push_str(name);
        out.push_str(": ");
        out.push_str(&redact_header_value(name, value.as_ref()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{is_sensitive_header, redact_header_value, redacted_headers};

    #[test]
    fn benign_headers_are_not_treated_as_sensitive() {
        for name in [
            "Content-Type",
            "Content-Length",
            "Accept",
            "User-Agent",
            "Host",
            "Date",
            "Keep-Alive",
        ] {
            assert!(
                !is_sensitive_header(name),
                "{name} must keep its value in a log line"
            );
        }
    }

    #[test]
    fn matching_ignores_header_name_case() {
        assert!(is_sensitive_header("AUTHORIZATION"));
        assert!(is_sensitive_header("authorization"));
        assert!(is_sensitive_header("Authorization"));
    }

    #[test]
    fn an_empty_header_list_renders_empty() {
        let headers: Vec<(String, String)> = Vec::new();
        assert_eq!(redacted_headers(&headers), "");
    }

    #[test]
    fn a_sensitive_value_never_survives_rendering() {
        let secret = "sk-live-0123456789";
        assert_eq!(redact_header_value("X-Api-Key", secret), "[redacted]");
        let rendered = redacted_headers(&[("X-Api-Key", secret)]);
        assert!(!rendered.contains(secret), "leaked: {rendered}");
    }
}
