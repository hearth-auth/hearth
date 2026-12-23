pub const MAX_LOGO_BYTES: u64 = 1024 * 1024;

pub fn load_logo_file(path: &str) -> Result<(Vec<u8>, &'static str), String> {
    let content_type = match std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        _ => return Err("filename must end in .svg, .png, .jpg or .jpeg".to_string()),
    };
    let meta = std::fs::metadata(path).map_err(|e| format!("could not be read: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_LOGO_BYTES {
        return Err(format!(
            "file is {} bytes; the limit is {MAX_LOGO_BYTES} bytes",
            meta.len()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("could not be read: {e}"))?;
    Ok((bytes, content_type))
}
