#![cfg(feature = "dev-endpoints")]

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hearth_test_support::docs::{self, Page};
use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

const HEARTH_HOSTS: &[&str] = &[
    ":8420",
    "auth.example.com",
    "hearth.example.com",
    "$HEARTH",
    "${HEARTH",
    "$SCIM_BASE",
];

const LOCAL_HOSTS: &[&str] = &["localhost", "127.0.0.1"];

const HEARTH_ROOTS: &[&str] = &[
    ".well-known",
    "admin",
    "as",
    "authorize",
    "certs",
    "clients",
    "dev",
    "device_authorization",
    "end_session",
    "health",
    "healthz",
    "introspect",
    "jwks",
    "metrics",
    "oauth",
    "openapi.json",
    "openapi.yaml",
    "orgs",
    "par",
    "readyz",
    "realms",
    "register",
    "revoke",
    "scim",
    "token",
    "ui",
    "userinfo",
    "v1",
    "webauthn",
];

const SCIM_ROOTS: &[&str] = &[
    "Users",
    "Groups",
    "Bulk",
    "Me",
    "ServiceProviderConfig",
    "Schemas",
    "ResourceTypes",
];

const NOT_HEARTH: &[(&str, &str)] = &[
    ("/api/", "a route of Auth0 or of the reader's own app"),
    ("/hearth-events", "the reader's webhook receiver"),
];

const NAMED_AS_ABSENT: &[(&str, &str, &str)] = &[];

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &std::path::Path) -> (Server, String) {
    let port = free_port();
    let config = dir.join("hearth.yaml");
    std::fs::write(
        &config,
        format!(
            "server:\n  bind_address: \"127.0.0.1\"\n  port: {port}\n\
             storage:\n  data_dir: \"{}\"\n\
             agent_auth:\n  capabilities:\n    identity: true\n    approval: true\n    advanced: true\n",
            dir.join("data").display()
        ),
    )
    .expect("write the configuration");
    let child = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["serve", "--dev", "-c"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start hearth");
    let server = Server(child);
    poll::blocking::eventually(Duration::from_secs(30), || {
        std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
    });
    (server, format!("http://127.0.0.1:{port}"))
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct Mention {
    page: String,
    line: usize,
    method: Option<&'static str>,
    path: String,
}

fn method(word: &str) -> Option<&'static str> {
    METHODS.iter().find(|m| **m == word).copied()
}

fn split_url(word: &str) -> Option<(&str, &str)> {
    let word = word.trim_start_matches(['"', '\'', '`', '(', '<']);
    let end = word
        .find(['"', '\'', '`', ')', '|', ',', ';', '\\', ' ', '─'])
        .unwrap_or(word.len());
    let word = &word[..end];
    let after_scheme = word.find("://").map_or(0, |at| at + 3);
    let slash = word[after_scheme..].find('/')? + after_scheme;
    Some((&word[..slash], &word[slash..]))
}

fn first_segment(path: &str) -> &str {
    path[1..].split(['/', '?', '#']).next().unwrap_or_default()
}

fn hearth_path(host: &str, path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next()?.trim_end_matches(['.', ':']);
    if NOT_HEARTH.iter().any(|(start, _)| path.starts_with(start)) || path.len() < 2 {
        return None;
    }
    let root = first_segment(path);
    let known_root = HEARTH_ROOTS.contains(&root) || SCIM_ROOTS.contains(&root);
    let maybe_hearth = host.starts_with('$') || LOCAL_HOSTS.iter().any(|h| host.contains(h));
    let hearth = HEARTH_HOSTS.iter().any(|h| host.contains(h));
    if !(host.is_empty() || hearth || maybe_hearth && known_root) {
        return None;
    }
    if path.contains("{endpoint}")
        || path.contains('*')
        || path.contains("...")
        || path.contains('…')
    {
        return None;
    }
    let path = if host.contains("SCIM") || SCIM_ROOTS.contains(&root) {
        format!("/scim/v2{path}")
    } else {
        path.to_string()
    };
    Some(path)
}

fn curl_method(command: &str) -> &'static str {
    let words: Vec<&str> = command.split_whitespace().collect();
    for pair in words.windows(2) {
        if matches!(pair[0], "-X" | "--request") {
            return method(pair[1].trim_matches(['"', '\''])).unwrap_or("GET");
        }
    }
    if let Some(m) = words
        .iter()
        .find_map(|w| method(w.strip_prefix("-X").unwrap_or_default()))
    {
        return m;
    }
    let sends = |w: &&str| {
        w.starts_with("-d")
            || w.starts_with("--data")
            || w.starts_with("--json")
            || w.starts_with("--form")
            || w.starts_with("-F")
    };
    if words.iter().any(|w| sends(w)) && !words.contains(&"-G") {
        "POST"
    } else {
        "GET"
    }
}

fn curl_mentions(page: &Page) -> Vec<Mention> {
    let mut found = Vec::new();
    for block in docs::blocks(page) {
        let mut command = String::new();
        let mut start = 0;
        for (offset, line) in block.body.lines().enumerate() {
            if command.is_empty() {
                start = offset;
            }
            let line = line.trim_end();
            command.push_str(line.strip_suffix('\\').unwrap_or(line));
            command.push(' ');
            if line.ends_with('\\') {
                continue;
            }
            let whole = std::mem::take(&mut command);
            for call in whole.split("curl ").skip(1) {
                let url = call.split_whitespace().find_map(|word| {
                    let (host, path) = split_url(word)?;
                    (host.contains("://") || host.starts_with('$')).then_some((host, path))
                });
                if let Some(path) = url.and_then(|(host, path)| hearth_path(host, path)) {
                    found.push(Mention {
                        page: block.page.clone(),
                        line: block.line + start,
                        method: Some(curl_method(call)),
                        path,
                    });
                }
            }
        }
    }
    found
}

fn written_mentions(page: &Page) -> Vec<Mention> {
    let mut found = Vec::new();
    for (number, line) in page.text.lines().enumerate() {
        let mut mention = |method: Option<&'static str>, path: String| {
            found.push(Mention {
                page: page.name.clone(),
                line: number + 1,
                method,
                path,
            });
        };
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            let named = method(pair[0].trim_start_matches(['"', '\'', '`', '(', '|', '*']));
            if let (Some(m), Some((host, path))) = (named, split_url(pair[1])) {
                if let Some(path) = hearth_path(host, path) {
                    mention(Some(m), path);
                }
            }
        }
        for code in line.split('`').skip(1).step_by(2) {
            if code.starts_with('/') && HEARTH_ROOTS.contains(&first_segment(code)) {
                if let Some(path) = split_url(code).and_then(|(host, path)| hearth_path(host, path))
                {
                    mention(None, path);
                }
            }
        }
    }
    found
}

fn mentions() -> Vec<Mention> {
    let mut all: BTreeSet<Mention> = BTreeSet::new();
    for page in docs::pages() {
        all.extend(curl_mentions(&page));
        all.extend(written_mentions(&page));
    }
    all.into_iter().collect()
}

fn concrete(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.contains(['{', '<', '$', ':']) {
                "00000000-0000-0000-0000-000000000000"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

async fn served_methods(client: &reqwest::Client, base: &str, path: &str) -> Option<String> {
    let probe = reqwest::Method::from_bytes(b"PROBE").expect("a method token");
    let url = format!("{base}{}", concrete(path));
    let answer = client
        .request(probe, url)
        .send()
        .await
        .expect("the server answers");
    let allow = answer.headers().get("allow")?;
    Some(allow.to_str().expect("a readable header").to_string())
}

fn has_routes_below(prefix: &str, answers: &BTreeMap<String, Option<String>>) -> bool {
    let shape = |path: &str| -> Vec<String> {
        let mut after_realms = false;
        concrete(path.trim_end_matches('/'))
            .split('/')
            .map(|segment| {
                let any_realm = std::mem::replace(&mut after_realms, segment == "realms");
                if any_realm { "*" } else { segment }.to_string()
            })
            .collect()
    };
    let prefix = shape(prefix);
    answers.iter().any(|(path, allowed)| {
        let path = shape(path);
        allowed.is_some() && path.len() > prefix.len() && path.starts_with(&prefix)
    })
}

#[test]
fn the_reader_finds_every_way_to_name_a_route() {
    let page = Page {
        name: "page.md".to_string(),
        text: "Call `POST /admin/users` or see `/ui/login?x=1`, not `/etc/hearth`.\n\
               ```bash\ncurl -s \\\n  -d '{}' \"https://auth.example.com/realms/<realm>/token\"\n\
               curl https://api.github.com/user\n```\n\
               | `DELETE /admin/users/{id}` | `GET $SCIM_BASE/Users/42` |\n"
            .to_string(),
    };
    let named: Vec<(Option<&str>, String)> = curl_mentions(&page)
        .into_iter()
        .chain(written_mentions(&page))
        .map(|m| (m.method, m.path))
        .collect();
    let expected: Vec<(Option<&str>, String)> = [
        (Some("POST"), "/realms/<realm>/token"),
        (Some("POST"), "/admin/users"),
        (None, "/ui/login"),
        (Some("DELETE"), "/admin/users/{id}"),
        (Some("GET"), "/scim/v2/Users/42"),
    ]
    .map(|(m, p)| (m, p.to_string()))
    .to_vec();
    assert_eq!(named, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_route_that_a_guide_names_is_served() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_server, base) = start(dir.path());
    let client = reqwest::Client::new();
    let mentions = mentions();
    assert!(mentions.len() > 400, "only {} routes found", mentions.len());

    let mut answers: BTreeMap<String, Option<String>> = BTreeMap::new();
    for mention in &mentions {
        if !answers.contains_key(&mention.path) {
            let allowed = served_methods(&client, &base, &mention.path).await;
            answers.insert(mention.path.clone(), allowed);
        }
    }

    let mut wrong = Vec::new();
    let mut unused: BTreeSet<_> = NAMED_AS_ABSENT.iter().collect();
    for mention in &mentions {
        if docs::BEING_CORRECTED.contains(&mention.page.as_str()) {
            continue;
        }
        if mention.method.is_none() && has_routes_below(&mention.path, &answers) {
            continue;
        }
        let problem = match (&answers[&mention.path], mention.method) {
            (None, _) => "no such route".to_string(),
            (Some(allowed), Some(m)) if !allowed.split(',').any(|a| a == m) => {
                format!("the route takes {allowed}")
            }
            _ => continue,
        };
        let text = format!("{} {}", mention.method.unwrap_or("-"), mention.path);
        let known = NAMED_AS_ABSENT
            .iter()
            .find(|(page, route, _)| *page == mention.page && *route == text);
        if let Some(known) = known {
            unused.remove(known);
        } else {
            wrong.push(format!(
                "{}:{}: {text}: {problem}",
                mention.page, mention.line
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} routes in the guides are not served:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(
        unused.is_empty(),
        "exceptions that nothing needs any more: {unused:?}"
    );
}
