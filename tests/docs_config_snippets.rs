use std::path::{Path, PathBuf};

use hearth::config::Config;

const DOC_SOURCES: &[&str] = &["docs/guides/configuration-reference.md"];

const FILE_SOURCES: &[&str] = &["hearth.example.yaml", "hearth.maximal.yaml"];

const KNOWN_BROKEN_SNIPPETS: &[(&str, &str, &str)] = &[
    (
        "docs/guides/configuration-reference.md",
        "adaptive_mfa:",
        "adaptive_mfa has no realm YAML key (src/config/types/realm_conversion.rs maps it to ::default())",
    ),
    (
        "docs/guides/configuration-reference.md",
        "breach_check:",
        "breach_check has no realm YAML key (src/config/types/realm_conversion.rs maps it to ::default())",
    ),
    (
        "docs/guides/configuration-reference.md",
        "pre_token_webhook:",
        "pre_token_webhook has no realm YAML key (src/config/types/realm_conversion.rs maps it to None)",
    ),
];

struct Snippet {
    source: String,
    line: usize,
    body: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn extract_yaml_blocks(source: &str, text: &str) -> Vec<Snippet> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let indent_len = line.len() - line.trim_start().len();
        let trimmed = line.trim_start();
        let is_yaml_fence = trimmed
            .strip_prefix("```")
            .is_some_and(|rest| matches!(rest.trim_end(), "yaml" | "yml"));
        if !is_yaml_fence {
            i += 1;
            continue;
        }
        let body_start = i + 1;
        let mut j = body_start;
        while j < lines.len() && lines[j].trim_start() != "```" {
            j += 1;
        }
        let body = lines[body_start..j.min(lines.len())]
            .iter()
            .map(|l| {
                if l.len() >= indent_len && l[..indent_len].chars().all(char::is_whitespace) {
                    &l[indent_len..]
                } else {
                    l.trim_start()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        out.push(Snippet {
            source: source.to_string(),
            line: body_start + 1,
            body,
        });
        i = j + 1;
    }
    out
}

fn all_snippets() -> Vec<Snippet> {
    let root = repo_root();
    let mut snippets = Vec::new();
    for doc in DOC_SOURCES {
        let path = root.join(doc);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("doc source {} must be readable: {e}", path.display()));
        snippets.extend(extract_yaml_blocks(doc, &text));
    }
    for file in FILE_SOURCES {
        let path = root.join(file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("example config {} must be readable: {e}", path.display()));
        snippets.push(Snippet {
            source: (*file).to_string(),
            line: 1,
            body: text,
        });
    }
    snippets
}

fn quarantine_reason(snippet: &Snippet) -> Option<&'static str> {
    KNOWN_BROKEN_SNIPPETS
        .iter()
        .find(|(source, needle, _)| *source == snippet.source && snippet.body.contains(needle))
        .map(|(_, _, why)| *why)
}

fn is_effectively_empty(body: &str) -> bool {
    body.lines()
        .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
}

#[test]
fn every_documented_yaml_snippet_parses() {
    let snippets = all_snippets();
    assert!(
        snippets.len() >= 40,
        "extractor found only {} snippets — the fence walker is probably broken",
        snippets.len()
    );

    let mut failures: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for snippet in &snippets {
        if is_effectively_empty(&snippet.body) {
            continue;
        }
        let outcome = Config::from_yaml_str_unchecked(&snippet.body);
        match (quarantine_reason(snippet), outcome) {
            (None, Err(e)) => failures.push(format!(
                "{}:{} — {e}\n    first line: {}",
                snippet.source,
                snippet.line,
                snippet.body.lines().next().unwrap_or("<empty>")
            )),
            (Some(why), Ok(_)) => failures.push(format!(
                "{}:{} — quarantined as \"{why}\" but it now PARSES; delete the \
                 KNOWN_BROKEN_SNIPPETS entry",
                snippet.source, snippet.line
            )),
            _ => {}
        }
        checked += 1;
    }

    assert!(
        failures.is_empty(),
        "{} of {checked} documented YAML snippets do not deserialize into `Config`.\n\
         An operator who copies one of these gets a server that refuses to boot.\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

#[test]
fn fence_extractor_finds_indented_and_plain_blocks() {
    let text = "prose\n```yaml\nserver:\n  port: 1\n```\n- item\n  ```yaml\n  storage:\n    data_dir: \"/x\"\n  ```\n";
    let blocks = extract_yaml_blocks("synthetic.md", text);
    assert_eq!(blocks.len(), 2, "both fences must be found");
    assert_eq!(blocks[0].body, "server:\n  port: 1");
    assert_eq!(
        blocks[1].body, "storage:\n  data_dir: \"/x\"",
        "an indented fence must have its indentation stripped"
    );
}

#[test]
fn declared_sources_exist() {
    let root = repo_root();
    for source in DOC_SOURCES.iter().chain(FILE_SOURCES.iter()) {
        let path: &Path = &root.join(source);
        assert!(path.is_file(), "declared source {source} does not exist");
    }
}
