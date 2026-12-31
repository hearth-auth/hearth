use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use hearth_test_support::docs::{self, Page};

const RUNBOOKS: &[&str] = &[
    "docs/guides/upgrading.md",
    "docs/guides/disaster-recovery.md",
    "docs/guides/clustering.md",
];

const KNOWN_BROKEN: &[(&str, &str)] = &[(
    "hearth serve --allow-reflection-in-prod",
    "the configuration reference says that the flag is gone",
)];

fn hearth_bin() -> PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

#[derive(Debug)]
struct Invocation {
    guide: String,
    line: usize,
    text: String,
    path: Vec<String>,
    long_flags: Vec<String>,
}

fn parse_invocation(guide: &str, line: usize, raw: &str) -> Option<Invocation> {
    let command = raw.split(" #").next()?.trim();
    let mut words = command
        .trim_start_matches("$ ")
        .split_whitespace()
        .skip_while(|w| *w == "sudo" || w.contains('=') && !w.starts_with('-'))
        .peekable();
    if words.next_if_eq(&"-u").is_some() {
        words.next();
    }
    let mut program = words.next()?;
    if matches!(program, "docker" | "podman") && words.next_if_eq(&"run").is_some() {
        program = words.find(|w| w.contains("/hearth-auth/hearth"))?;
        program = program.split([':', '@']).next()?;
    }
    if program != "hearth" && !program.ends_with("/hearth") {
        return None;
    }
    let words: Vec<&str> = words
        .map(|w| w.trim_matches(['[', ']', '"', '\'']))
        .filter(|w| !w.is_empty())
        .take_while(|w| !w.starts_with('>') && !w.starts_with("2>") && *w != "&")
        .collect();
    let path = words
        .iter()
        .take_while(|w| {
            w.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !w.starts_with('-')
        })
        .map(ToString::to_string)
        .collect();
    let long_flags = words
        .iter()
        .filter(|w| w.starts_with("--") && w.len() > 2)
        .map(|w| w.split('=').next().unwrap_or(w).to_string())
        .collect();
    Some(Invocation {
        guide: guide.to_string(),
        line,
        text: command.to_string(),
        path,
        long_flags,
    })
}

fn extract_invocations(page: &Page) -> Vec<Invocation> {
    let mut found = Vec::new();
    let mut read = |line: usize, text: &str| {
        let parts = text.split(" && ").flat_map(|t| t.split(" | "));
        found.extend(parts.filter_map(|part| parse_invocation(&page.name, line, part)));
    };
    for block in docs::blocks(page) {
        if !matches!(
            block.language.as_str(),
            "bash" | "sh" | "shell" | "console" | "zsh" | ""
        ) {
            continue;
        }
        let mut command = String::new();
        let mut start = block.line;
        for (offset, line) in block.body.lines().enumerate() {
            if command.is_empty() {
                start = block.line + offset;
            }
            command.push_str(line.trim().trim_end_matches('\\'));
            command.push(' ');
            if !line.trim_end().ends_with('\\') {
                read(start, &std::mem::take(&mut command));
            }
        }
    }
    for (number, line) in page.text.lines().enumerate() {
        for code in line.split('`').skip(1).step_by(2) {
            read(number + 1, code);
        }
    }
    found
}

fn every_invocation() -> Vec<Invocation> {
    docs::pages().iter().flat_map(extract_invocations).collect()
}

fn runbooks() -> impl Iterator<Item = Page> {
    docs::pages()
        .into_iter()
        .filter(|page| RUNBOOKS.contains(&page.name.as_str()))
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

fn check(
    inv: &Invocation,
    helps: &mut BTreeMap<Vec<String>, (bool, String)>,
) -> Result<(), String> {
    let (ok, help) = helps
        .entry(inv.path.clone())
        .or_insert_with(|| help_for(&inv.path));
    if !*ok {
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
fn extractor_finds_invocations_in_every_runbook() {
    assert_eq!(runbooks().count(), RUNBOOKS.len());
    for page in runbooks() {
        let found = extract_invocations(&page).len();
        assert!(found >= 3, "only {found} commands found in {}", page.name);
    }
    let in_a_container = parse_invocation(
        "page.md",
        1,
        "docker run --rm x.io/hearth-auth/hearth:v1 serve --dev",
    )
    .expect("a command");
    assert_eq!(in_a_container.path, ["serve"]);
    assert_eq!(in_a_container.long_flags, ["--dev"]);
}

#[test]
fn documented_cli_invocations_are_accepted_by_the_real_cli() {
    let mut helps = BTreeMap::new();
    let documented = every_invocation();
    assert!(documented.len() >= 200, "only {} found", documented.len());
    let failures: Vec<String> = documented
        .iter()
        .filter(|inv| !KNOWN_BROKEN.iter().any(|(text, _)| *text == inv.text))
        .filter_map(|inv| {
            let reason = check(inv, &mut helps).err()?;
            Some(format!(
                "{}:{}: `{}`: {reason}",
                inv.guide, inv.line, inv.text
            ))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "the guides name commands that the program refuses:\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn known_broken_invocations_are_still_broken_and_still_documented() {
    let mut helps = BTreeMap::new();
    let documented = every_invocation();
    for (text, why) in KNOWN_BROKEN {
        let inv = documented
            .iter()
            .find(|inv| inv.text == *text)
            .unwrap_or_else(|| panic!("no guide names `{text}` any more: delete the entry"));
        assert!(
            check(inv, &mut helps).is_err(),
            "`{text}` is accepted now, delete the entry ({why})"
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

    for page in runbooks() {
        for inv in extract_invocations(&page) {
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
