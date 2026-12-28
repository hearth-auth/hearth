use super::EmbeddedIdentityEngine;

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub(super) struct StackKeyBuf {
    pub(super) buf: [u8; 128],
    pub(super) len: usize,
    pub(super) overflow: bool,
}

impl StackKeyBuf {
    pub(super) fn new() -> Self {
        Self {
            buf: [0; 128],
            len: 0,
            overflow: false,
        }
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        if self.overflow {
            return None;
        }
        std::str::from_utf8(&self.buf[..self.len]).ok()
    }
}

impl std::fmt::Write for StackKeyBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            self.overflow = true;
            return Err(std::fmt::Error);
        };
        if end > self.buf.len() {
            self.overflow = true;
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn sha256_hex(data: &[u8]) -> String {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
        hex_encode(digest.as_ref())
    }
}
