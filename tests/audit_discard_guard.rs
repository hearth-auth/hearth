use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "generated") {
                continue;
            }
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

struct CallScan {
    calls: usize,
    discards: Vec<String>,
}

fn scan_src_for(call: &str) -> CallScan {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&root, &mut files);
    assert!(
        files.len() > 50,
        "the scan found only {} files under {}: the walk is broken, not the code",
        files.len(),
        root.display()
    );
    files.sort();

    let mut scan = CallScan {
        calls: 0,
        discards: Vec::new(),
    };
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            if !line.contains(call) {
                continue;
            }
            scan.calls += 1;
            if line.trim_start().starts_with("let _ = ") {
                scan.discards.push(format!("{}:{}", file.display(), i + 1));
            }
        }
    }
    scan
}

#[test]
fn no_audit_record_result_is_discarded() {
    let scan = scan_src_for("record_audit(");
    assert!(
        scan.calls > 50,
        "the scan saw only {} `record_audit(` lines: the pattern no longer matches the API",
        scan.calls
    );
    assert!(
        scan.discards.is_empty(),
        "{} `record_audit` result(s) discarded with `let _ =`. Propagate it with `?`, or \
         consume its `AuditGap` with a named method (`already_failing`, \
         `revocation_must_complete`):\n  {}",
        scan.discards.len(),
        scan.discards.join("\n  ")
    );
}

#[test]
fn no_session_revocation_result_is_discarded() {
    let scan = scan_src_for("revoke_session(");
    assert!(
        scan.calls > 5,
        "the scan saw only {} `revoke_session(` lines: the pattern no longer matches the API",
        scan.calls
    );
    assert!(
        scan.discards.is_empty(),
        "{} `revoke_session` result(s) discarded with `let _ =`. A discarded revocation \
         leaves the session live while the caller reports the control as applied. \
         Propagate it, or handle it:\n  {}",
        scan.discards.len(),
        scan.discards.join("\n  ")
    );
}
