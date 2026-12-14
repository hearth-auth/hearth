pub const MAX_CUSTOM_CSS_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustomCssError {
    NotAFile,
    WrongExtension,
    TooLarge { bytes: u64 },
    NotUtf8,
    NotCss { reason: &'static str },
    Io(String),
}

impl std::fmt::Display for CustomCssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFile => write!(f, "not found or not a regular file"),
            Self::WrongExtension => write!(f, "filename must end in `.css`"),
            Self::TooLarge { bytes } => write!(
                f,
                "file is {bytes} bytes; the limit is {MAX_CUSTOM_CSS_BYTES} bytes"
            ),
            Self::NotUtf8 => write!(f, "file is not valid UTF-8, so it is not a stylesheet"),
            Self::NotCss { reason } => write!(f, "file does not look like CSS: {reason}"),
            Self::Io(e) => write!(f, "could not be read: {e}"),
        }
    }
}

impl std::error::Error for CustomCssError {}

pub fn load_custom_css(path: &str) -> Result<String, CustomCssError> {
    let meta = std::fs::metadata(path).map_err(|_| CustomCssError::NotAFile)?;
    if !meta.is_file() {
        return Err(CustomCssError::NotAFile);
    }
    if !has_css_extension(path) {
        return Err(CustomCssError::WrongExtension);
    }
    if meta.len() > MAX_CUSTOM_CSS_BYTES {
        return Err(CustomCssError::TooLarge { bytes: meta.len() });
    }
    let bytes = std::fs::read(path).map_err(|e| CustomCssError::Io(e.to_string()))?;
    let len = bytes.len() as u64;
    if len > MAX_CUSTOM_CSS_BYTES {
        return Err(CustomCssError::TooLarge { bytes: len });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| CustomCssError::NotUtf8)?;
    validate_custom_css_text(text)?;
    Ok(crate::abuse::sanitize::sanitize_css(text))
}

fn has_css_extension(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("css"))
}

pub fn validate_custom_css_text(text: &str) -> Result<(), CustomCssError> {
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{c}'))
    {
        return Err(CustomCssError::NotCss {
            reason: "contains control characters",
        });
    }
    for marker in ["<!", "</", "<?"] {
        if text.contains(marker) {
            return Err(CustomCssError::NotCss {
                reason: "contains markup",
            });
        }
    }
    let stripped = strip_css_comments(text);
    if stripped.trim().is_empty() {
        return Ok(());
    }
    if !(stripped.contains('{') && stripped.contains('}')) {
        return Err(CustomCssError::NotCss {
            reason: "no declaration block",
        });
    }
    Ok(())
}

fn strip_css_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        match rest[start + 2..].find("*/") {
            Some(end) => rest = &rest[start + 2 + end + 2..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(name: &str, contents: &[u8]) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(name);
        std::fs::write(&path, contents).expect("write temp file");
        let as_str = path.to_str().expect("utf-8 temp path").to_string();
        (dir, as_str)
    }

    #[test]
    fn custom_css_accepts_a_real_stylesheet() {
        let (_dir, path) = write_temp("brand.css", b":root { --ht-content-brand: #abcdef; }\n");
        let css = load_custom_css(&path).expect("valid stylesheet must load");
        assert!(css.contains("--ht-content-brand"));
    }

    #[test]
    fn custom_css_rejects_a_file_over_the_size_cap() {
        let oversize = usize::try_from(MAX_CUSTOM_CSS_BYTES).expect("cap fits usize") + 1;
        let mut body = Vec::with_capacity(oversize);
        body.extend_from_slice(b"a { b: c; }");
        body.resize(oversize, b' ');
        let (_dir, path) = write_temp("huge.css", &body);
        assert!(
            matches!(load_custom_css(&path), Err(CustomCssError::TooLarge { .. })),
            "a file over {MAX_CUSTOM_CSS_BYTES} bytes must not be served to anonymous clients"
        );
    }

    #[test]
    fn custom_css_rejects_a_non_css_extension() {
        let (_dir, path) = write_temp("secrets.env", b"API_KEY=hunter2\n");
        assert_eq!(load_custom_css(&path), Err(CustomCssError::WrongExtension));
    }

    #[test]
    fn custom_css_rejects_a_secret_file_renamed_to_css() {
        for body in [
            &b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                [..],
            &b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n"[..],
            &b"HEARTH_AUTH__TOKEN__SIGNING_KEY=abc123\n"[..],
        ] {
            let (_dir, path) = write_temp("theme.css", body);
            assert!(
                matches!(load_custom_css(&path), Err(CustomCssError::NotCss { .. })),
                "a non-stylesheet must not be served at /ui/static/theme.css"
            );
        }
    }

    #[test]
    fn custom_css_rejects_binary_and_markup() {
        let (_dir, bin) = write_temp("blob.css", &[0x7f, 0x45, 0x4c, 0x46, 0x02, 0x00, 0x00]);
        assert!(matches!(
            load_custom_css(&bin),
            Err(CustomCssError::NotCss { .. } | CustomCssError::NotUtf8)
        ));

        let (_dir2, html) = write_temp("page.css", b"<!DOCTYPE html><html><body>{}</body></html>");
        assert!(matches!(
            load_custom_css(&html),
            Err(CustomCssError::NotCss { .. })
        ));
    }

    #[test]
    fn custom_css_rejects_a_missing_path() {
        assert_eq!(
            load_custom_css("/nonexistent/hearth/brand.css"),
            Err(CustomCssError::NotAFile)
        );
    }

    #[test]
    fn custom_css_allows_media_query_range_syntax() {
        let (_dir, path) = write_temp(
            "range.css",
            b"@media (400px <= width <= 700px) { :root { --ht-divider: #fff; } }",
        );
        assert!(load_custom_css(&path).is_ok());
    }

    #[test]
    fn custom_css_allows_a_comment_only_file() {
        let (_dir, path) = write_temp("notes.css", b"/* intentionally blank for now */\n");
        assert_eq!(
            load_custom_css(&path).expect("comment-only file is not a leak"),
            "/* intentionally blank for now */\n"
        );
    }
}
