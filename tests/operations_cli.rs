#![cfg(unix)]

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use hearth::backup::BackupArchive;
use hearth::webhook::outbound;
use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

const MASTER_KEY: &str = "a11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0de";

struct Server {
    dir: tempfile::TempDir,
    port: u16,
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hearth(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
    command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("HEARTH_KEK", "33".repeat(32))
        .env("HEARTH_BACKUP_PASSPHRASE", "passphrase of the tests")
        .env_remove("NO_COLOR")
        .env_remove("RUST_LOG");
    command
}

fn agent() -> ureq::Agent {
    let wait = Duration::from_secs(30);
    let calls = outbound::config(wait, wait).http_status_as_error(false);
    outbound::agent_for_one_call(calls.build())
}

fn text(out: &Output) -> String {
    let all = [&*out.stdout, &*out.stderr].concat();
    String::from_utf8_lossy(&all).into_owned()
}

fn yaml(port: u16, tokens: &str) -> String {
    format!(
        "server:\n  bind_address: \"127.0.0.1\"\n  port: {port}\n  trust_forwarded_proto: true\n  \
         trusted_proxies: [\"127.0.0.1\"]\nstorage:\n  data_dir: data\noidc:\n  issuer: \
         \"https://auth.example.com/\"\nemail:\n  transport: log\n  \
         allow_log_transport_in_production: true\nonboarding:\n  enabled: false\n\
         realms:\n  acme: {{}}\n  other: {{}}\nsecurity:\n  allowed_hosts: [\"127.0.0.1\"]\n\
         {tokens}"
    )
}

fn new_token(dir: &Path, name: &str) -> (String, String) {
    let file = dir.join(format!("{name}.token"));
    let args = ["backup", "token", "--name", name, "--output"];
    let made = hearth(dir, &args).arg(&file).output().expect("run");
    let said = text(&made);
    assert_eq!(made.status.code(), Some(0), "{said}");
    let written = std::fs::metadata(&file).expect("token file");
    assert_eq!(written.permissions().mode() & 0o777, 0o600);
    let token = std::fs::read_to_string(&file).expect("read the token");
    assert!(!said.contains(&token), "the token is only in the file");

    let again = hearth(dir, &args).arg(&file).output().expect("run");
    assert_eq!(again.status.code(), Some(2), "{}", text(&again));
    assert_eq!(std::fs::read_to_string(&file).expect("read"), token);

    let lines = said.split_once("\nsecurity:\n").expect("the YAML lines").1;
    let lines: Vec<_> = lines.lines().take(3).collect();
    (token, format!("{}\n", lines.join("\n")))
}

impl Server {
    fn start(tokens: impl Fn(&Path) -> String) -> Self {
        Self::start_in(tempfile::tempdir().expect("tempdir"), tokens)
    }

    fn start_in(dir: tempfile::TempDir, tokens: impl Fn(&Path) -> String) -> Self {
        let port = free_port();
        std::fs::write(
            dir.path().join("hearth.yaml"),
            yaml(port, &tokens(dir.path())),
        )
        .expect("write hearth.yaml");
        let log = std::fs::File::create(dir.path().join("log")).expect("log file");
        let child = hearth(dir.path(), &["serve"])
            .stdout(log.try_clone().expect("clone log"))
            .stderr(log)
            .spawn()
            .expect("spawn hearth");
        let mut server = Self { dir, port, child };
        poll::blocking::eventually(Duration::from_secs(60), || {
            let ended = server.child.try_wait().expect("server state");
            let log = std::fs::read_to_string(server.dir.path().join("log")).expect("log");
            assert!(ended.is_none(), "the server stopped: {ended:?}\n{log}");
            std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
        });
        server
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).expect("log")
    }

    fn post(&self, path: &str, token: &str, realm: Option<&str>) -> (u16, Vec<u8>) {
        let mut request = agent()
            .post(format!("http://127.0.0.1:{}{path}", self.port))
            .header("authorization", format!("Bearer {token}"));
        if let Some(realm) = realm {
            request = request.header("x-realm-id", realm);
        }
        let answer = request.send_empty().expect("answer");
        let status = answer.status().as_u16();
        let mut body = Vec::new();
        let mut reader = answer.into_body().into_reader();
        reader.read_to_end(&mut body).expect("body");
        (status, body)
    }

    fn realms_in(&self, archive: &[u8]) -> Vec<String> {
        let path: PathBuf = self.dir.path().join("a.hearth-backup");
        std::fs::write(&path, archive).expect("write");
        let archive = BackupArchive::open(&path).expect("open the archive");
        let mut names: Vec<_> = archive.realms().iter().map(|r| r.slug.clone()).collect();
        names.sort();
        names
    }

    fn reload_with(&self, tokens: &str) {
        std::fs::write(self.dir.path().join("hearth.yaml"), yaml(self.port, tokens))
            .expect("edit hearth.yaml");
        let out = hearth(self.dir.path(), &["config", "reload"])
            .output()
            .expect("run");
        let said = text(&out);
        assert_eq!(out.status.code(), Some(0), "{said}");
        assert!(!said.contains("NOT in force"), "{said}");
    }
}

#[test]
fn a_job_backs_up_a_running_server_until_its_token_is_taken_out_of_the_file() {
    let made = std::cell::OnceCell::new();
    let server = Server::start(|dir| {
        let (token, lines) = new_token(dir, "nightly");
        made.set(token).expect("once");
        lines
    });
    let token = made.get().expect("a token");

    let (status, archive) = server.post("/admin/backup", token, None);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&archive));
    assert_eq!(server.realms_in(&archive), ["acme", "other", "system"]);
    let (status, archive) = server.post("/admin/backup?realm=acme", token, None);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&archive));
    assert_eq!(server.realms_in(&archive), ["acme"]);

    let one_realm = uuid::Uuid::new_v4().to_string();
    let (status, _) = server.post("/admin/backup", token, Some(&one_realm));
    assert_eq!(status, 403, "a named realm is not silently every realm");
    let (status, _) = server.post("/admin/backup/restore", token, None);
    assert_eq!(status, 400, "the restore asks for a realm before it looks");
    let system = uuid::Uuid::nil().to_string();
    let (status, _) = server.post("/admin/backup/restore", token, Some(&system));
    assert_eq!(status, 401);

    let (second, lines) = new_token(server.dir.path(), "weekly");
    server.reload_with(&lines);
    let (status, _) = server.post("/admin/backup", token, None);
    assert_eq!(status, 401, "revoked by the reload");
    let (status, _) = server.post("/admin/backup", &second, None);
    assert_eq!(status, 200, "a new token needs no restart");
}

#[test]
fn a_token_that_stands_in_the_wrong_place_is_refused_and_never_printed() {
    let mut server = Server::start(|dir| new_token(dir, "nightly").1);
    let lines = new_token(server.dir.path(), "weekly").1;
    let token_file = server.dir.path().join("weekly.token");
    let token = std::fs::read_to_string(token_file).expect("read the token");
    let sha256 = lines.split('"').nth(1).expect("the hash").to_string();
    let block = |inner: &str| format!("  backup:\n    {inner}\n");
    for (wrong, field) in [
        (
            lines.replace(&sha256, &token),
            "security.backup.tokens.weekly",
        ),
        (
            lines.replace("weekly", "\"two words\""),
            "security.backup.tokens.two words",
        ),
        (
            block(&format!("tokens: \"{token}\"")),
            "security.backup.tokens",
        ),
        (
            block(&format!("tokens: {{\"{token}\": \"{sha256}\"}}")),
            "security.backup.tokens",
        ),
        (block(&format!("{token}: \"x\"")), "security.backup"),
        (block(&format!("- \"{token}\"")), "security.backup"),
        (format!("{token}: \"x\"\n"), "unknown field"),
    ] {
        let path = server.dir.path().join("hearth.yaml");
        std::fs::write(path, yaml(server.port, &wrong)).expect("write");
        for args in [["config", "validate"], ["config", "reload"]] {
            let out = hearth(server.dir.path(), &args).output().expect("run");
            let said = text(&out);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
            assert!(said.contains(field), "{args:?}: {said}");
            assert!(!said.contains(&token), "{args:?}: {said}");
        }
        let refusals = |log: &str| log.matches("hearth.yaml was not loaded").count();
        let before = refusals(&server.log());
        let pid = server.child.id().to_string();
        let sent = Command::new("kill").args(["-HUP", &pid]).status();
        assert!(sent.expect("run kill").success());
        poll::blocking::eventually(Duration::from_secs(20), || {
            let after = refusals(&server.log());
            (after > before)
                .then_some(())
                .ok_or("the server has not answered")
        });
    }
    let _ = server.child.kill();
    let _ = server.child.wait();
    let holds_it = files_in(server.dir.path())
        .into_iter()
        .filter(|path| !path.ends_with("weekly.token") && !path.ends_with("hearth.yaml"))
        .filter(|path| {
            let bytes = std::fs::read(path).expect("read");
            bytes
                .windows(token.len())
                .any(|part| part == token.as_bytes())
        });
    assert_eq!(holds_it.collect::<Vec<_>>(), Vec::<PathBuf>::new());
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).expect("list");
    entries
        .flat_map(|entry| {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                files_in(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

#[test]
fn a_token_in_a_broken_env_file_or_inside_a_name_is_not_printed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, lines) = new_token(dir.path(), "nightly");
    let token = std::fs::read_to_string(dir.path().join("nightly.token")).expect("read");
    for (tokens, env) in [
        (lines.replace("nightly", &format!("my_{token}")), ""),
        (lines.clone(), token.as_str()),
    ] {
        std::fs::write(dir.path().join("hearth.yaml"), yaml(1, &tokens)).expect("write");
        std::fs::write(dir.path().join(".env"), env).expect("write");
        let args = ["config", "validate"];
        let out = hearth(dir.path(), &args).output().expect("run");
        let said = text(&out);
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(!said.contains(&token), "{said}");
    }
}

#[test]
fn each_backup_token_has_its_own_hourly_limit() {
    let made = std::cell::OnceCell::new();
    let server = Server::start(|dir| {
        let ((nightly, first), (weekly, second)) =
            (new_token(dir, "nightly"), new_token(dir, "weekly"));
        made.set([nightly, weekly]).expect("once");
        let second = second.lines().last().expect("the entry");
        let limit = "  backup:\n    export_rate_limit: 1\n";
        format!("{}{second}\n", first.replacen("  backup:\n", limit, 1))
    });
    let [nightly, weekly] = made.get().expect("the tokens");
    let calls = [nightly, nightly, weekly, weekly];
    let answers = calls.map(|token| server.post("/admin/backup", token, None).0);
    assert_eq!(answers, [200, 429, 200, 429]);
}

#[test]
fn the_hash_is_printed_at_every_log_level() {
    let dir = tempfile::tempdir().expect("tempdir");
    let args = ["backup", "token", "--name", "quiet", "--output", "t"];
    let out = hearth(dir.path(), &args)
        .env("RUST_LOG", "error")
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(said.contains("      quiet: \""), "{said}");
    assert!(said.contains("every node"), "{said}");
}

#[test]
fn a_first_start_logs_plain_text_and_only_warnings_that_the_operator_can_act_on() {
    let server = Server::start(|_| String::new());
    let log = server.log();
    assert!(log.contains("WARN"), "the log level still shows: {log}");
    for unwanted in ["\u{1b}", "password_policy", "data_dir changed"] {
        assert!(!log.contains(unwanted), "{unwanted:?} in {log}");
    }

    let mode = std::fs::metadata(server.dir.path().join("data"))
        .expect("data directory")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700, "only Hearth's account reads the store");

    let address = format!(
        "http://127.0.0.1:{}/realms/acme/.well-known/openid-configuration",
        server.port
    );
    let answer = agent().get(address).call().expect("discovery");
    let discovery: serde_json::Value = outbound::json(answer).expect("JSON");
    assert_eq!(
        discovery["issuer"], "https://auth.example.com/realms/acme",
        "a slash at the end of oidc.issuer is not doubled"
    );
}

#[test]
fn an_imported_realm_that_the_file_does_not_name_is_reported_with_the_line_to_add() {
    let dir = tempfile::tempdir().expect("tempdir");
    let export = r#"{"realm": "kcrealm", "id": "b0000000-0000-4000-8000-000000000001",
        "users": [{"username": "alice", "email": "alice@kc.test"}], "clients": []}"#;
    std::fs::write(dir.path().join("kc.json"), export).expect("write the export");
    let import = [
        "migrate",
        "keycloak",
        "--file",
        "kc.json",
        "--data-dir",
        "data",
    ];
    let out = hearth(dir.path(), &import).output().expect("run");
    let said = text(&out);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("`realms.kcrealm`"), "{said}");

    let server = Server::start_in(dir, |_| String::new());
    let log = server.log();
    let warning = log
        .lines()
        .find(|line| line.contains("orphaned realm detected"))
        .unwrap_or_else(|| panic!("no warning in {log}"));
    let (add, delete) = (
        warning.find("`realms.kcrealm`"),
        warning.find("hearth realm delete kcrealm"),
    );
    assert!(add.is_some() && add < delete, "{warning}");
    assert_eq!(warning.matches("--url").count(), 2, "{warning}");
    assert_eq!(warning.matches("--token-env").count(), 2, "{warning}");
}

fn failure(dir: &Path, args: &[&str], names: &str) {
    let out = hearth(dir, args).output().expect("run");
    assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains(names), "{args:?}: {said:?}");
}

#[test]
fn the_example_file_never_replaces_a_file_and_a_failure_is_printed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("hearth.yaml");
    std::fs::write(&file, "mine").expect("write");
    failure(
        dir.path(),
        &["config", "example", "-o", "hearth.yaml"],
        "hearth.yaml",
    );
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "mine");
    failure(
        dir.path(),
        &["config", "example", "-o", "no/a.yaml"],
        "no/a.yaml",
    );
    let new = ["config", "example", "-o", "new.yaml"];
    let out = hearth(dir.path(), &new).output().expect("run");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(dir.path().join("new.yaml").exists());
}

#[test]
fn a_reader_that_stops_early_does_not_make_completions_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = hearth(dir.path(), &["completions", "bash"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hearth");
    drop(child.stdout.take());
    let out = child.wait_with_output().expect("wait");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!((out.status.code(), &*said), (Some(0), ""));
}

#[test]
fn rbac_orphans_refuses_a_directory_without_a_store_and_creates_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    for action in [&["list"][..], &["purge", "--dry-run"], &["purge"]] {
        let args = [&["rbac", "orphans"], action, &["--data-dir", "typo"]].concat();
        let out = hearth(dir.path(), &args).output().expect("run");
        let said = text(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
        assert!(said.contains("'typo'"), "{args:?}: {said}");
        assert!(!dir.path().join("typo").exists(), "{args:?} made a store");
    }
}

#[test]
fn config_validate_refuses_certificate_files_that_stop_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pair = |name: &str| {
        let made = rcgen::generate_simple_self_signed(["auth.example.com".to_string()])
            .expect("certificate");
        let file = |end: &str| dir.path().join(format!("{name}.{end}"));
        std::fs::write(file("crt"), made.cert.pem()).expect("write");
        std::fs::write(file("key"), made.signing_key.serialize_pem()).expect("write");
    };
    pair("a");
    pair("b");
    std::fs::write(dir.path().join("text.crt"), "no certificate").expect("write");
    let validate = |cert: &str, key: &str| {
        let tls = format!("server:\n  tls_cert_path: {cert}\n  tls_key_path: {key}\n");
        let yaml = yaml(8420, "").replacen("server:\n", &tls, 1);
        std::fs::write(dir.path().join("hearth.yaml"), yaml).expect("write");
        let out = hearth(dir.path(), &["config", "validate"]);
        let out = { out }.output().expect("run");
        (out.status.code(), text(&out))
    };
    let (code, said) = validate("a.crt", "a.key");
    assert_eq!(code, Some(0), "{said}");
    for (cert, key) in [
        ("a.crt", "b.key"),
        ("text.crt", "a.key"),
        ("a.crt", "b.crt"),
    ] {
        let (code, said) = validate(cert, key);
        assert_eq!(code, Some(1), "{cert} with {key}: {said}");
        assert!(said.contains("server.tls_cert_path"), "{said}");
    }
}

fn one_answer(status: &'static str, body: &'static str) -> (u16, std::thread::JoinHandle<String>) {
    use std::io::Write as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let served = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut chunk = [0; 4096];
        while !request.ends_with(b"}") {
            let read = stream.read(&mut chunk).expect("read");
            request.extend_from_slice(&chunk[..read]);
        }
        let length = body.len();
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: \
             {length}\r\nconnection: close\r\n\r\n{body}"
        )
        .expect("answer");
        String::from_utf8(request).expect("text").to_lowercase()
    });
    (port, served)
}

fn app_create(dir: &Path, server: &str, more: &[&str]) -> Output {
    let realm = "b0000000-0000-4000-8000-000000000001";
    let mut args = vec!["app", "create", "--server", server, "--realm-id", realm];
    args.extend(["--name", "Shop", "--redirect-uri", "https://shop.test/cb"]);
    args.extend(more);
    hearth(dir, &args)
        .env("APP_TOKEN", "secret-of-the-test")
        .output()
        .expect("run")
}

#[test]
fn app_create_takes_the_token_from_the_environment_and_says_why_it_failed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let from_env = ["--token-env", "APP_TOKEN"];

    let (port, request) = one_answer("201 Created", r#"{"client_id":"c1"}"#);
    let server = format!("http://127.0.0.1:{port}");
    let out = app_create(dir.path(), &server, &from_env);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains(r#""client_id":"c1""#));
    let request = request.join().expect("served");
    assert!(request.starts_with("post /clients "), "{request}");
    assert!(request.contains("authorization: bearer secret-of-the-test"));

    let (port, request) = one_answer("403 Forbidden", r#"{"error":"insufficient_scope"}"#);
    let server = format!("http://127.0.0.1:{port}");
    let out = app_create(dir.path(), &server, &from_env);
    request.join().expect("served");
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("403") && said.contains("insufficient_scope"),
        "{said}"
    );

    let closed = format!("http://127.0.0.1:{}", free_port());
    let with_ca = ["--token-env", "APP_TOKEN", "--ca-cert", "no-ca.pem"];
    for (more, names) in [
        (&from_env[..], "error: "),
        (&["--token-env", "NOT_SET"], "NOT_SET"),
        (&with_ca, "no-ca.pem"),
        (&[], "--token-env"),
    ] {
        let out = app_create(dir.path(), &closed, more);
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{more:?}");
        assert!(said.contains(names), "{more:?}: {said:?}");
    }
}
