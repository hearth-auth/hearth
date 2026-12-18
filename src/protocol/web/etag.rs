use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha256};

pub(super) fn etag_for(data: &str) -> String {
    etag_for_bytes(data.as_bytes())
}

pub(super) fn is_not_modified(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == etag)
}

#[must_use]
pub fn etag_for_bytes(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let hex = hash[..8]
        .iter()
        .fold(String::with_capacity(16), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
    format!("\"{hex}\"")
}
