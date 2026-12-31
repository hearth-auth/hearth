use std::path::PathBuf;

use hearth::config::Config;
use hearth_test_support::docs::{self, Block};

const OTHER_YAML: &[(&str, &str)] = &[
    ("services", "Docker Compose"),
    ("route_config", "Envoy"),
    ("paths", "OpenAPI"),
    ("config", "values of the Helm chart"),
    ("alert", "a Prometheus rule"),
];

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

const LEFT_TO_THE_READER: &[&str] = &[
    "production mode requires a key-encryption key",
    "not found or not a regular file",
    "is not a usable RSA signing certificate",
    "must decode to exactly 32 bytes",
    "must be 64 hex characters",
];

struct Snippet {
    source: String,
    line: usize,
    body: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn is_other_yaml(body: &str) -> bool {
    let first = |l: &str| {
        l.trim_start_matches("- ")
            .split(':')
            .next()
            .map(str::to_string)
    };
    body.lines()
        .filter(|l| !l.starts_with([' ', '#']))
        .filter_map(first)
        .any(|key| OTHER_YAML.iter().any(|(k, _)| *k == key))
}

fn yaml_of_the_guides() -> Vec<Snippet> {
    docs::pages()
        .iter()
        .flat_map(docs::blocks)
        .filter(|b| matches!(b.language.as_str(), "yaml" | "yml") && !is_other_yaml(&b.body))
        .map(
            |Block {
                 page, line, body, ..
             }| Snippet {
                source: page,
                line,
                body,
            },
        )
        .collect()
}

fn all_snippets() -> Vec<Snippet> {
    let files = FILE_SOURCES.iter().map(|file| Snippet {
        source: (*file).to_string(),
        line: 1,
        body: std::fs::read_to_string(repo_root().join(file)).expect("a readable example"),
    });
    yaml_of_the_guides().into_iter().chain(files).collect()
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
        snippets.len() >= 100,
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

fn is_for_production(snippet: &Snippet, config: &Config) -> bool {
    snippet.source.contains("hearth-yaml-examples/")
        && (config.server.tls_cert_path.is_some() || config.server.trust_forwarded_proto)
}

#[test]
fn every_example_in_the_guides_passes_the_check() {
    let apple_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("generate a P-256 key")
        .serialize_pem();
    let mut checked = 0usize;
    let mut failures = Vec::new();
    for snippet in yaml_of_the_guides() {
        if docs::BEING_CORRECTED.contains(&snippet.source.as_str()) {
            continue;
        }
        let body = with_secrets_filled_in(&snippet.body, &apple_key);
        let at = format!("{}:{}", snippet.source, snippet.line);
        checked += 1;
        match Config::from_yaml_str_unchecked(&body) {
            Err(e) => failures.push(format!("{at}: {e}")),
            Ok(mut config) => {
                config.dev_mode = !is_for_production(&snippet, &config);
                if config.dev_mode {
                    config.server.bind_address = "127.0.0.1".to_string();
                }
                failures.extend(
                    config
                        .validate_all()
                        .iter()
                        .filter(|i| !LEFT_TO_THE_READER.iter().any(|t| i.reason.contains(t)))
                        .map(|i| format!("{at}: {}: {}", i.field, i.reason)),
                );
                if offers_passkeys_nobody_can_register(&config) {
                    failures.push(format!("{at}: mfa_methods has no webauthn"));
                }
            }
        }
    }
    assert!(checked >= 30, "only {checked} examples found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_reader_finds_indented_and_plain_blocks() {
    let text = "prose\n```yaml\nserver:\n  port: 1\n```\n- item\n  ```yaml\n  storage:\n    data_dir: \"/x\"\n  ```\n";
    let page = docs::Page {
        name: "page.md".to_string(),
        text: text.to_string(),
    };
    let blocks: Vec<(usize, String)> = docs::blocks(&page)
        .into_iter()
        .map(|b| (b.line, b.body))
        .collect();
    assert_eq!(
        blocks,
        [
            (3, "server:\n  port: 1".to_string()),
            (8, "storage:\n  data_dir: \"/x\"".to_string()),
        ]
    );
}

#[test]
fn yaml_for_other_programs_is_told_apart() {
    assert!(is_other_yaml("services:\n  hearth:\n    image: x"));
    assert!(is_other_yaml("- alert: Down\n  expr: up == 0"));
    assert!(!is_other_yaml("rbac:\n  roles: {}"));
    assert!(!is_other_yaml("server:\n  paths: 1"));
}
