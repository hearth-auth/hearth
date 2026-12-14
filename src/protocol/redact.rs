use std::fmt;

pub struct Redact<T>(pub T);

impl<T> fmt::Display for Redact<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Debug for Redact<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub(crate) struct LogSafeError<'a>(pub &'a crate::identity::IdentityError);

impl fmt::Display for LogSafeError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let debug = format!("{:?}", self.0);
        let kind = debug
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or_default();
        write!(f, "{kind}: {}", sanitize_log_text(&self.0.to_string()))
    }
}

pub(crate) use crate::telemetry::log_text::sanitize_log_text;
