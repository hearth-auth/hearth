use std::path::{Path, PathBuf};
use std::process::Command;

const GUIDES: &[&str] = &[
    "docs/guides/upgrading.md",
    "docs/guides/disaster-recovery.md",
    "docs/guides/clustering.md",
];

const KNOWN_BROKEN: &[(&str, &str, &str)] = &[];

fn hearth_bin() -> PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[derive(Debug)]
struct Invocation {
    guide: String,
    line: usize,
    text: String,
    path: Vec<String>,
    long_flags: Vec<String>,
}

fn normalize(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in ["$ ", "sudo "] {
        s = s.strip_prefix(prefix).unwrap_or(s);
    }
    let s = match s.find(" #") {
        Some(idx) => &s[..idx],
        None => s,
    };
    s.trim().to_string()
}

fn parse_invocation(guide: &str, line_no: usize, raw: &str) -> Option<Invocation> {
    if raw.trim_start().starts_with('#') {
        return None;
    }
    let text = normalize(raw);
    let mut tokens = text.split_whitespace();
    let first = tokens.next()?;
    if first != "hearth" && !first.ends_with("/hearth") {
        return None;
    }

    let rest: Vec<&str> = tokens.collect();
    let path: Vec<String> = rest
        .iter()
        .take_while(|t| !t.starts_with('-'))
        .map(|t| (*t).to_string())
        .collect();
    let long_flags: Vec<String> = rest
        .iter()
        .filter(|t| t.starts_with("--") && t.len() > 2)
        .map(|t| t.split('=').next().unwrap_or(t).to_string())
        .collect();

    Some(Invocation {
        guide: guide.to_string(),
        line: line_no,
        text,
        path,
        long_flags,
    })
}

fn extract_invocations(guide: &str) -> Vec<Invocation> {
    let full = repo_root().join(guide);
    let body = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("guide {} must be readable: {e}", full.display()));

    let mut found = Vec::new();
    let mut in_fence = false;
    let mut pending: Option<(usize, String)> = None;

    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;

        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            pending = None;
            continue;
        }

        if in_fence {
            let trimmed = line.trim_end();
            let (fragment, continues) = match trimmed.strip_suffix('\\') {
                Some(head) => (head.trim_end(), true),
                None => (trimmed, false),
            };

            let (start_line, mut acc) = pending.take().unwrap_or((line_no, String::new()));
            if acc.is_empty() {
                acc.push_str(fragment.trim());
            } else {
                acc.push(' ');
                acc.push_str(fragment.trim());
            }

            if continues {
                pending = Some((start_line, acc));
            } else if let Some(inv) = parse_invocation(guide, start_line, &acc) {
                found.push(inv);
            }
            continue;
        }

        let mut rest = line;
        while let Some(open) = rest.find('`') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('`') else { break };
            if let Some(inv) = parse_invocation(guide, line_no, &after[..close]) {
                found.push(inv);
            }
            rest = &after[close + 1..];
        }
    }

    found
}

fn help_for(path: &[String]) -> (bool, String) {
    let output = Command::new(hearth_bin())
        .args(path)
        .arg("--help")
        .output()
        .expect("hearth binary must be executable — run via `cargo nextest run`");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

fn check(inv: &Invocation) -> Result<(), String> {
    let (ok, help) = help_for(&inv.path);
    if !ok {
        return Err(format!(
            "subcommand path `{}` is not accepted by the CLI",
            inv.path.join(" ")
        ));
    }
    for flag in &inv.long_flags {
        if !help.contains(flag.as_str()) {
            return Err(format!(
                "flag `{flag}` is not accepted by `hearth {}`",
                inv.path.join(" ")
            ));
        }
    }
    Ok(())
}

#[test]
fn extractor_finds_invocations_in_every_guide() {
    for guide in GUIDES {
        let found = extract_invocations(guide);
        assert!(
            found.len() >= 3,
            "expected at least 3 `hearth` invocations in {guide}, found {} — the \
             extractor is probably broken, which would make the guard vacuous",
            found.len()
        );
    }
}

#[test]
fn documented_cli_invocations_are_accepted_by_the_real_cli() {
    let mut failures = Vec::new();

    for guide in GUIDES {
        for inv in extract_invocations(guide) {
            if KNOWN_BROKEN.iter().any(|(text, _, _)| *text == inv.text) {
                continue;
            }
            if let Err(reason) = check(&inv) {
                failures.push(format!(
                    "{}:{}: `{}` — {reason}",
                    inv.guide, inv.line, inv.text
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "documented CLI invocations rejected by the real parser \
         (fix the guide, or quarantine in KNOWN_BROKEN with an owning issue):\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn known_broken_invocations_are_still_broken_and_still_documented() {
    let documented: Vec<Invocation> = GUIDES.iter().flat_map(|g| extract_invocations(g)).collect();

    for (text, why, issue) in KNOWN_BROKEN {
        let inv = documented
            .iter()
            .find(|i| i.text == *text)
            .unwrap_or_else(|| {
                panic!(
                    "KNOWN_BROKEN entry `{text}` ({issue}) no longer appears in any guide — \
                 the doc was fixed; delete this entry from KNOWN_BROKEN"
                )
            });

        assert!(
            check(inv).is_err(),
            "KNOWN_BROKEN entry `{text}` ({issue}) is now accepted by the CLI — \
             the command was implemented; delete this entry from KNOWN_BROKEN. \
             Recorded reason was: {why}"
        );
    }
}

fn output_arg(text: &str) -> Option<&str> {
    let mut tokens = text.split_whitespace();
    while let Some(tok) = tokens.next() {
        if let Some(v) = tok.strip_prefix("--output=") {
            return Some(v);
        }
        if tok == "--output" || tok == "-o" {
            return tokens.next();
        }
    }
    None
}

#[test]
fn runbook_backups_that_can_be_restored_are_created_signed() {
    let mut unsigned = Vec::new();
    let mut checked = 0usize;

    for guide in GUIDES {
        for inv in extract_invocations(guide) {
            if inv.path != ["backup", "create"] || inv.long_flags.is_empty() {
                continue;
            }
            checked += 1;
            let scratch = output_arg(&inv.text).is_some_and(|o| o.starts_with("/tmp/"));
            if !scratch && !inv.long_flags.iter().any(|f| f == "--sign-key") {
                unsigned.push(format!("{}:{}: `{}`", inv.guide, inv.line, inv.text));
            }
        }
    }

    assert!(
        checked >= 3,
        "expected at least 3 `hearth backup create` invocations across the runbooks, \
         found {checked} — the guard would be vacuous"
    );
    assert!(
        unsigned.is_empty(),
        "runbook backups created without --sign-key cannot be restored outside dev mode \
         (restore refuses unsigned archives):\n  {}",
        unsigned.join("\n  ")
    );
}
