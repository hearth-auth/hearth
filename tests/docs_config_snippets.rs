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

fn with_secrets_filled_in(body: &str, apple_key: &str) -> String {
    let mut parts = body.split("${");
    let mut filled = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let (name, rest) = part.split_once('}').expect("a reference is closed");
        if name == "APPLE_PRIVATE_KEY_PEM" {
            filled += &apple_key.replace('\n', "\\n");
        } else {
            filled += &"ab".repeat(32);
        }
        filled += rest;
    }
    filled
}

fn offers_passkeys_nobody_can_register(config: &Config) -> bool {
    let lists = |list: &Option<Vec<String>>, method: &str| {
        list.as_ref()
            .map(|methods| methods.iter().any(|m| m == method))
    };
    config
        .realms
        .iter()
        .flat_map(|realms| realms.values())
        .filter_map(|realm| realm.auth.as_ref())
        .any(|auth| {
            let mfa_methods = auth
                .mfa_methods
                .as_ref()
                .or(config.auth.mfa_methods.as_ref());
            lists(&auth.allowed_auth_methods, "passkey") == Some(true)
                && lists(&mfa_methods.cloned(), "webauthn") == Some(false)
        })
}

#[test]
fn every_example_in_the_guides_passes_the_check() {
    let dir = repo_root().join("docs/guides/hearth-yaml-examples");
    let apple_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("generate a P-256 key")
        .serialize_pem();
    let mut checked = 0usize;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("examples directory") {
        let path = entry.expect("entry").path();
        let name = path.display().to_string();
        let text = std::fs::read_to_string(&path).expect("example page");
        for snippet in extract_yaml_blocks(&name, &text) {
            let body = with_secrets_filled_in(&snippet.body, &apple_key);
            let at = format!("{}:{}", snippet.source, snippet.line);
            checked += 1;
            match Config::from_yaml_str_unchecked(&body) {
                Err(e) => failures.push(format!("{at}: {e}")),
                Ok(mut config) => {
                    config.dev_mode = true;
                    config.server.bind_address = "127.0.0.1".to_string();
                    for issue in config.validate_all() {
                        failures.push(format!("{at}: {}: {}", issue.field, issue.reason));
                    }
                    if offers_passkeys_nobody_can_register(&config) {
                        failures.push(format!("{at}: mfa_methods has no webauthn"));
                    }
                }
            }
        }
    }
    assert!(checked >= 30, "only {checked} examples found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
