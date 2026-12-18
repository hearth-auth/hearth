use std::io::Read as _;

use flate2::read::GzDecoder;

pub const MAX_JSON_DEPTH: usize = 128;

pub const MAX_JSON_ARRAY_LEN: usize = 65_536;

pub const MAX_DECOMPRESSED_SIZE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyGuardError {
    #[error("JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH})")]
    JsonDepthExceeded,
    #[error("JSON array length exceeds maximum ({MAX_JSON_ARRAY_LEN})")]
    JsonArrayTooLong,
    #[error("decompressed body exceeds maximum size ({MAX_DECOMPRESSED_SIZE} bytes)")]
    DecompressedSizeExceeded,
    #[error("decompression failed: {0}")]
    DecompressError(String),
}

pub fn check_json_depth(bytes: &[u8]) -> Result<(), BodyGuardError> {
    check_json_depth_raw(bytes)
}

fn check_json_depth_raw(bytes: &[u8]) -> Result<(), BodyGuardError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escape_next = false;
    let mut array_lens: Vec<usize> = Vec::new();

    for &b in bytes {
        if escape_next {
            escape_next = false;
            continue;
        }
        if in_string {
            match b {
                b'\\' => escape_next = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(BodyGuardError::JsonDepthExceeded);
                }
                array_lens.push(usize::MAX);
            }
            b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(BodyGuardError::JsonDepthExceeded);
                }
                array_lens.push(1);
            }
            b',' => {
                if let Some(top) = array_lens.last_mut() {
                    if *top != usize::MAX {
                        *top += 1;
                        if *top >= MAX_JSON_ARRAY_LEN {
                            return Err(BodyGuardError::JsonArrayTooLong);
                        }
                    }
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                array_lens.pop();
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn check_decompressed_size(gzip_bytes: &[u8]) -> Result<Vec<u8>, BodyGuardError> {
    let mut decoder = GzDecoder::new(gzip_bytes);
    let mut buf = Vec::with_capacity(std::cmp::min(gzip_bytes.len() * 4, MAX_DECOMPRESSED_SIZE));
    let cap_plus_one = MAX_DECOMPRESSED_SIZE + 1;
    let mut limited = (&mut decoder).take(cap_plus_one as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| BodyGuardError::DecompressError(e.to_string()))?;
    if buf.len() > MAX_DECOMPRESSED_SIZE {
        return Err(BodyGuardError::DecompressedSizeExceeded);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_json_passes() {
        let json = br#"{"key": "value", "n": 42}"#;
        assert!(check_json_depth(json).is_ok());
    }

    #[test]
    fn nested_json_within_limit() {
        let mut s = String::new();
        for _ in 0..10 {
            s.push_str(r#"{"x":"#);
        }
        s.push('1');
        for _ in 0..10 {
            s.push('}');
        }
        assert!(check_json_depth(s.as_bytes()).is_ok());
    }

    #[test]
    fn deeply_nested_json_rejected() {
        let mut s = String::new();
        for _ in 0..=MAX_JSON_DEPTH {
            s.push_str(r#"{"x":"#);
        }
        s.push('1');
        for _ in 0..=MAX_JSON_DEPTH {
            s.push('}');
        }
        assert_eq!(
            check_json_depth(s.as_bytes()),
            Err(BodyGuardError::JsonDepthExceeded)
        );
    }

    #[test]
    fn huge_array_rejected() {
        let elements = (0..MAX_JSON_ARRAY_LEN)
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        let json = format!("[{}]", elements.join(","));
        assert_eq!(
            check_json_depth(json.as_bytes()),
            Err(BodyGuardError::JsonArrayTooLong)
        );
    }

    #[test]
    fn decompression_roundtrip() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"hello world").expect("encode");
        let compressed = encoder.finish().expect("finish");
        let result = check_decompressed_size(&compressed).expect("decompress");
        assert_eq!(result, b"hello world");
    }

    #[test]
    fn decompression_bomb_rejected() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        let bomb = vec![0u8; MAX_DECOMPRESSED_SIZE + 1];
        encoder.write_all(&bomb).expect("encode");
        let compressed = encoder.finish().expect("finish");
        assert_eq!(
            check_decompressed_size(&compressed),
            Err(BodyGuardError::DecompressedSizeExceeded)
        );
    }
}
