use hearth_test_support::poll;

use hearth::core::{Clock, SystemClock};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

fn find_available_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind to port 0");
    listener.local_addr().expect("local addr").port()
}

struct ServerGuard {
    child: Child,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ServerGuard {
    fn stop(&mut self) -> String {
        use std::io::Read as _;

        let _ = self.child.kill();
        let mut stdout = Vec::new();
        if let Some(mut pipe) = self.child.stdout.take() {
            pipe.read_to_end(&mut stdout)
                .expect("collect server stdout");
        }
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            pipe.read_to_end(&mut stderr)
                .expect("collect server stderr");
        }
        let _ = self.child.wait();
        format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    }
}

struct StillRunning<'a>(&'a Path);

impl std::fmt::Debug for StillRunning<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (_, tail) = logged_output(self.0);
        write!(f, "serve is still running; output ends: {tail}")
    }
}

fn logged_output(dir: &Path) -> (String, String) {
    let output = ["out.log", "err.log"]
        .map(|f| std::fs::read_to_string(dir.join(f)).unwrap_or_default())
        .concat();
    let skip = output.chars().count().saturating_sub(4000);
    let tail: String = output.chars().skip(skip).collect();
    (output, tail)
}

fn hearth_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

fn start_server_dev(port: u16) -> ServerGuard {
    let child = Command::new(hearth_bin())
        .args(["serve", "--dev", "--port", &port.to_string()])
        .env("RUST_LOG", "info")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hearth server");
    ServerGuard { child }
}

#[track_caller]
fn wait_for_server(port: u16, timeout: Duration) {
    poll::blocking::eventually(timeout, || {
        std::net::TcpStream::connect(format!("127.0.0.1:{port}")).map(drop)
    });
}

#[tokio::test]
async fn serve_dev_starts_and_accepts_connections() {
    let port = find_available_port();
    let _guard = start_server_dev(port);

    wait_for_server(port, Duration::from_secs(10));

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("health request");

    assert_eq!(resp.status(), 200, "health endpoint should return 200 OK");
}

#[tokio::test]
async fn serve_dev_exposes_oidc_discovery() {
    let port = find_available_port();
    let _guard = start_server_dev(port);

    wait_for_server(port, Duration::from_secs(10));

    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://127.0.0.1:{port}/.well-known/openid-configuration"
        ))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("discovery request");

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("parse JSON");
    assert!(body.get("issuer").is_some(), "discovery should have issuer");
    assert!(
        body.get("jwks_uri").is_some(),
        "discovery should have jwks_uri"
    );
}

#[tokio::test]
async fn serve_dev_exposes_jwks() {
    let port = find_available_port();
    let _guard = start_server_dev(port);

    wait_for_server(port, Duration::from_secs(10));

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/jwks"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("jwks request");

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("parse JSON");
    assert!(body.get("keys").is_some(), "JWKS should have keys array");
}

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
fn scraped_value(body: &str, name: &str) -> Option<f64> {
    body.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
#[tokio::test]
async fn serve_dev_exports_the_allocator_memory_on_metrics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("hearth.yaml");
    std::fs::write(&config, "metrics:\n  enabled: true\n").expect("write config");
    let port = find_available_port();
    let child = Command::new(hearth_bin())
        .args(["serve", "--dev", "--port", &port.to_string(), "--config"])
        .arg(&config)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn hearth server");
    let _guard = ServerGuard { child };

    wait_for_server(port, Duration::from_secs(10));

    let resp = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("metrics request");
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.expect("metrics body");

    let read = |name: &str| {
        scraped_value(&body, name).unwrap_or_else(|| panic!("no {name} series in:\n{body}"))
    };
    let allocated = read("hearth_allocator_allocated_bytes");
    let active = read("hearth_allocator_active_bytes");
    let resident = read("hearth_allocator_resident_bytes");
    let metadata = read("hearth_allocator_metadata_bytes");
    read("hearth_allocator_retained_bytes");
    let tcache = read("hearth_allocator_tcache_bytes");
    assert!(
        allocated > 0.0 && allocated <= active && active < resident && metadata > 0.0,
        "allocated {allocated}, active {active}, resident {resident}, metadata {metadata}"
    );
    assert!(
        tcache <= allocated,
        "tcache {tcache} above allocated {allocated}"
    );
}

#[test]
fn cli_no_subcommand_exits_with_error() {
    let output = Command::new(hearth_bin())
        .output()
        .expect("run hearth without args");

    assert!(
        !output.status.success(),
        "hearth with no subcommand should exit non-zero"
    );
}

#[test]
fn cli_invalid_subcommand_exits_with_error() {
    let output = Command::new(hearth_bin())
        .arg("nonexistent-command")
        .output()
        .expect("run hearth with invalid subcommand");

    assert!(
        !output.status.success(),
        "hearth with invalid subcommand should exit non-zero"
    );
}

#[test]
fn cli_serve_invalid_port_exits_with_error() {
    let output = Command::new(hearth_bin())
        .args(["serve", "--port", "not-a-number"])
        .output()
        .expect("run hearth serve with invalid port");

    assert!(
        !output.status.success(),
        "hearth serve with invalid port should exit non-zero"
    );
}

#[test]
fn cli_serve_missing_config_file_exits_with_error() {
    let output = Command::new(hearth_bin())
        .args(["serve", "--config", "/nonexistent/hearth.yaml"])
        .output()
        .expect("run hearth serve with missing config");

    assert!(
        !output.status.success(),
        "hearth serve with missing config file should exit non-zero"
    );
}

#[test]
fn serve_cluster_init_failure_is_fatal() {
    use std::io::Write;

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("hearth.yaml");

    let cfg_yaml = r#"
cluster:
  node_id: 1
  experimental_opt_in: true
  peer_address: "127.0.0.1:19001"
  peers:
    - id: 2
      address: "127.0.0.1:19002"
  tls_cert_path: "/nonexistent/cert.pem"
  tls_key_path: "/nonexistent/key.pem"
  tls_ca_cert_path: "/nonexistent/ca.pem"
"#;
    std::fs::File::create(&cfg_path)
        .expect("create config")
        .write_all(cfg_yaml.as_bytes())
        .expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "serve",
            "--dev",
            "--config",
            cfg_path.to_str().expect("path"),
        ])
        .output()
        .expect("spawn hearth serve");

    assert!(
        !output.status.success(),
        "hearth serve with failing cluster config must exit non-zero (got 0); \
         stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        all.contains("Raft ClusterEngine init failed"),
        "the output must report the cluster init failure; got: {all}"
    );
}

fn write_peer_tls(dir: &std::path::Path) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca = ca_params.self_signed(&ca_key).expect("ca cert");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
    leaf_params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::Ia5String::try_from("urn:hearth:node:1").expect("node uri"),
    ));
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca, &ca_key)
        .expect("leaf cert");
    std::fs::write(dir.join("ca.crt"), ca.pem()).expect("write ca");
    std::fs::write(dir.join("node.crt"), leaf.pem()).expect("write leaf");
    std::fs::write(dir.join("node.key"), leaf_key.serialize_pem()).expect("write key");
}

#[test]
fn serve_exits_when_the_peer_server_cannot_bind() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_peer_tls(dir.path());
    let taken = TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let peer_address = taken.local_addr().expect("addr");
    let cfg_path = dir.path().join("hearth.yaml");
    let tls = dir.path().display();
    std::fs::write(
        &cfg_path,
        format!(
            "server:\n  port: {http_port}\nstorage:\n  data_dir: \"{tls}/data\"\n\
             cluster:\n  node_id: 1\n  experimental_opt_in: true\n  \
             peer_address: \"{peer_address}\"\n  peers:\n    \
             - id: 2\n      address: \"127.0.0.1:{peer_port}\"\n  \
             tls_cert_path: \"{tls}/node.crt\"\n  tls_key_path: \"{tls}/node.key\"\n  \
             tls_ca_cert_path: \"{tls}/ca.crt\"\n",
            http_port = find_available_port(),
            peer_port = find_available_port(),
        ),
    )
    .expect("write config");

    let mut server = ServerGuard {
        child: Command::new(hearth_bin())
            .args([
                "serve",
                "--dev",
                "--config",
                cfg_path.to_str().expect("path"),
            ])
            .stdout(std::fs::File::create(dir.path().join("out.log")).expect("stdout file"))
            .stderr(std::fs::File::create(dir.path().join("err.log")).expect("stderr file"))
            .spawn()
            .expect("spawn hearth serve"),
    };
    let status = poll::blocking::eventually(Duration::from_secs(30), || {
        server
            .child
            .try_wait()
            .expect("try_wait")
            .ok_or(StillRunning(dir.path()))
    });
    drop(taken);
    let (output, tail) = logged_output(dir.path());
    assert!(
        !status.success(),
        "serve must exit non-zero; output ends: {tail}"
    );
    assert!(
        output.contains(&peer_address.to_string()),
        "the error must name the peer address {peer_address}; output ends: {tail}"
    );
}

#[test]
fn serve_refuses_cluster_mode_without_the_experimental_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_peer_tls(dir.path());
    let cfg_path = dir.path().join("hearth.yaml");
    let tls = dir.path().display();
    std::fs::write(
        &cfg_path,
        format!(
            "server:\n  port: {http_port}\nstorage:\n  data_dir: \"{tls}/data\"\n\
             cluster:\n  node_id: 1\n  peer_address: \"127.0.0.1:{own_port}\"\n  peers:\n    \
             - id: 2\n      address: \"127.0.0.1:{peer_port}\"\n  \
             tls_cert_path: \"{tls}/node.crt\"\n  tls_key_path: \"{tls}/node.key\"\n  \
             tls_ca_cert_path: \"{tls}/ca.crt\"\n",
            http_port = find_available_port(),
            own_port = find_available_port(),
            peer_port = find_available_port(),
        ),
    )
    .expect("write config");

    let mut server = ServerGuard {
        child: Command::new(hearth_bin())
            .args([
                "serve",
                "--dev",
                "--config",
                cfg_path.to_str().expect("path"),
            ])
            .stdout(std::fs::File::create(dir.path().join("out.log")).expect("stdout file"))
            .stderr(std::fs::File::create(dir.path().join("err.log")).expect("stderr file"))
            .spawn()
            .expect("spawn hearth serve"),
    };
    let status = poll::blocking::eventually(Duration::from_secs(20), || {
        server
            .child
            .try_wait()
            .expect("try_wait")
            .ok_or(StillRunning(dir.path()))
    });
    let (output, tail) = logged_output(dir.path());
    assert!(
        !status.success(),
        "serve must exit non-zero; output ends: {tail}"
    );
    assert!(
        output.contains("cluster.experimental_opt_in"),
        "the error must name the key; output ends: {tail}"
    );
}

#[test]
fn cli_realm_create_generates_uuid() {
    let output = Command::new(hearth_bin())
        .args(["realm", "create"])
        .output()
        .expect("run hearth realm create");

    assert!(
        output.status.success(),
        "realm create should exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let body: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("realm create output should be JSON");
    let realm_id = body["realm_id"].as_str().expect("should have realm_id");
    assert!(
        uuid::Uuid::parse_str(realm_id).is_ok(),
        "realm_id should be a valid UUID, got: {realm_id}"
    );
}

#[cfg(not(feature = "dev-endpoints"))]
#[test]
fn serve_dev_without_dev_endpoints_feature_says_bootstrap_is_unavailable() {
    let port = find_available_port();
    let mut server = ServerGuard {
        child: Command::new(hearth_bin())
            .args(["serve", "--dev", "--port", &port.to_string()])
            .env("RUST_LOG", "info")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hearth server"),
    };
    wait_for_server(port, Duration::from_secs(20));
    let logs = server.stop();
    assert!(
        logs.contains("WITHOUT the `dev-endpoints` cargo feature")
            && logs.contains("--features dev-endpoints"),
        "startup logs must say /admin/bootstrap is unavailable and how to get it; got:\n{logs}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn cli_app_create_against_running_server() {
    let port = find_available_port();
    let _guard = start_server_dev(port);

    wait_for_server(port, Duration::from_secs(10));

    let client = reqwest::Client::new();
    let boot: serde_json::Value = client
        .post(format!("http://127.0.0.1:{port}/admin/bootstrap"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("bootstrap request")
        .json()
        .await
        .expect("parse bootstrap JSON");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let admin_token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let output = Command::new(hearth_bin())
        .args([
            "app",
            "create",
            "--server",
            &format!("http://127.0.0.1:{port}"),
            "--realm-id",
            &realm_id,
            "--name",
            "CLI Test App",
            "--redirect-uri",
            "https://cli-test.example.com/callback",
            "--token",
            &admin_token,
        ])
        .output()
        .expect("run hearth app create");

    assert!(
        output.status.success(),
        "app create should exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let body: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("app create output should be JSON");
    assert!(
        body["client_id"].as_str().is_some(),
        "should have client_id in output"
    );
    assert_eq!(
        body["client_name"].as_str().unwrap_or(""),
        "CLI Test App",
        "client_name should match"
    );
}

fn write_temp_config(tag: &str, content: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    let pid = std::process::id();
    let unique = uuid::Uuid::new_v4().simple();
    path.push(format!("hearth-cli-{tag}-{pid}-{unique}.yaml"));
    std::fs::write(&path, content).expect("write temp config");
    path
}

#[test]
fn cli_completions_zsh_generates_script() {
    let output = Command::new(hearth_bin())
        .args(["completions", "zsh"])
        .output()
        .expect("run hearth completions zsh");
    assert!(
        output.status.success(),
        "completions zsh should exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("#compdef hearth") || stdout.contains("_hearth"),
        "zsh completion must reference the hearth command; got:\n{stdout}"
    );
}

#[test]
fn cli_completions_bash_generates_script() {
    let output = Command::new(hearth_bin())
        .args(["completions", "bash"])
        .output()
        .expect("run hearth completions bash");
    assert!(
        output.status.success(),
        "completions bash should exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hearth"),
        "bash completion must reference the hearth command"
    );
}

#[test]
fn cli_config_example_prints_yaml() {
    let output = Command::new(hearth_bin())
        .args(["config", "example"])
        .output()
        .expect("run hearth config example");
    assert!(
        output.status.success(),
        "config example should exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("server:") && stdout.contains("storage:"),
        "example config must contain the documented top-level sections"
    );
}

#[test]
fn cli_config_validate_accepts_valid_file() {
    let path = write_temp_config(
        "valid",
        concat!(
            "server:\n  bind_address: \"127.0.0.1\"\n  port: 8420\n",
            "  trust_forwarded_proto: true\n  trusted_proxies: [\"127.0.0.1\"]\n",
            "storage:\n  data_dir: \"/tmp/hearth-cli-validate\"\n",
            "oidc:\n  issuer: \"https://auth.example.com\"\n",
            "security:\n  key_encryption_key: \"",
            "1111111111111111111111111111111111111111111111111111111111111111\"\n",
            "email:\n  transport: smtp\n  from: \"auth@example.com\"\n",
            "  smtp:\n    host: \"mail.example.com\"\n    port: 587\n",
        ),
    );
    let output = Command::new(hearth_bin())
        .args(["config", "validate"])
        .arg(&path)
        .output()
        .expect("run hearth config validate");
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "config validate should exit 0 for a valid file; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("valid"),
        "success output must confirm the config is valid; got:\n{stdout}"
    );
}

#[test]
fn cli_config_validate_rejects_invalid_file() {
    let path = write_temp_config("invalid", "server:\n  port: 0\n");
    let output = Command::new(hearth_bin())
        .args(["config", "validate"])
        .arg(&path)
        .output()
        .expect("run hearth config validate");
    let _ = std::fs::remove_file(&path);
    assert!(
        !output.status.success(),
        "config validate must exit non-zero for an invalid file"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid") || stderr.contains("error"),
        "failure output must explain the validation error; got:\n{stderr}"
    );
}

#[test]
fn backup_verify_failure_reports_the_reason() {
    let missing = std::env::temp_dir().join("hearth-no-such-archive-4f2a.tar.gz");
    let _ = std::fs::remove_file(&missing);

    let out = Command::new(hearth_bin())
        .args(["backup", "verify", "--input"])
        .arg(&missing)
        .output()
        .expect("run hearth backup verify");

    assert_eq!(
        out.status.code(),
        Some(3),
        "a failed verify exits 3; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        output.contains("integrity failure"),
        "the failure reason must be emitted, got: {output:?}"
    );
}

#[test]
fn backup_create_lock_failure_reports_the_reason() {
    use fs2::FileExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("LOCK"))
        .expect("open LOCK");
    lock_file.try_lock_exclusive().expect("hold the lock");

    let out = Command::new(hearth_bin())
        .args(["backup", "create", "--data-dir"])
        .arg(&data_dir)
        .arg("--output")
        .arg(dir.path().join("archive.tar.gz"))
        .output()
        .expect("run hearth backup create");

    assert_ne!(out.status.code(), Some(0), "create must fail on the lock");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        output.contains("locked"),
        "a lock failure must name the lock, got: {output:?}"
    );
    assert_eq!(
        hearth::backup::marker::last_success(
            &data_dir,
            hearth::backup::marker::BackupSource::Offline
        ),
        None,
        "a failed backup must not record a success (#648)"
    );
}

#[test]
fn configured_backup_verify_key_reaches_the_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = find_available_port();
    let config_path = dir.path().join("hearth.yaml");
    let data_dir = dir.path().join("data");
    std::fs::write(
        &config_path,
        format!(
            r#"
server:
  port: {port}
  bind_address: "127.0.0.1"
dev_mode: true
storage:
  data_dir: "{}"
oidc:
  issuer: "http://127.0.0.1:{port}"
email:
  transport: log
security:
  backup:
    verify_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
            data_dir.display()
        ),
    )
    .expect("write config");

    let mut server = ServerGuard {
        child: Command::new(hearth_bin())
            .args(["serve", "--dev", "-c"])
            .arg(&config_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hearth server"),
    };

    wait_for_server(port, Duration::from_secs(30));
    let logs = server.stop();
    assert!(
        logs.contains("backup restore signature verification ENABLED"),
        "the configured verify key must reach the server; logs: {logs}"
    );
}

fn write_empty_archive(path: &std::path::Path) {
    let writer = hearth::backup::BackupArchive::create(path).expect("create archive");
    writer
        .finish(hearth::backup::BackupManifest::new(
            vec![],
            SystemClock.now(),
        ))
        .expect("finish archive");
}

fn run_hearth(args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    let out = Command::new(hearth_bin())
        .args(args)
        .env_remove("HEARTH_KEK")
        .env(
            "HEARTH_MASTER_KEY",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        )
        .output()
        .expect("run hearth");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), text)
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

#[test]
fn backup_restore_refuses_without_a_verify_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("a.hearth-backup");
    let data_dir = dir.path().join("data");
    write_empty_archive(&archive);

    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
    ]);
    assert_eq!(code, Some(2), "restore must refuse; output: {out}");
    assert!(
        out.contains("security.backup.verify_key") && out.contains("--allow-unsigned"),
        "the refusal must say how to configure the key and how to opt out: {out}"
    );
    assert!(
        !data_dir.exists(),
        "the refusal must come before anything is written"
    );

    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
        os("--allow-unsigned"),
    ]);
    assert_eq!(
        code,
        Some(0),
        "--allow-unsigned must restore; output: {out}"
    );
    assert!(
        out.contains("WITHOUT signature verification"),
        "an unverified restore must say so: {out}"
    );
}

#[test]
fn backup_keygen_sign_and_verified_restore_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_file = dir.path().join("backup-signing.pem");
    let archive = dir.path().join("a.hearth-backup");
    write_empty_archive(&archive);

    let (code, out) = run_hearth(&[
        os("backup"),
        os("keygen"),
        os("--output"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "keygen: {out}");
    let key = hearth::backup::BackupSigningKey::from_pem(
        &std::fs::read_to_string(&key_file).expect("key file written"),
    )
    .expect("keygen writes a key the library reads");
    let verify_key = key.verify_key_b64();
    assert!(
        out.contains(&verify_key),
        "keygen must print the verify key to configure: {out}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_file)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "private key must not be group/world readable"
        );
    }
    let (code, _) = run_hearth(&[
        os("backup"),
        os("keygen"),
        os("--output"),
        key_file.as_os_str(),
    ]);
    assert_ne!(code, Some(0), "keygen must refuse to overwrite a key");

    let (code, out) = run_hearth(&[
        os("backup"),
        os("sign"),
        os("--input"),
        archive.as_os_str(),
        os("--key-file"),
        key_file.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "sign: {out}");

    let data_dir = dir.path().join("data");
    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
    ]);
    assert_eq!(code, Some(0), "signed archive must restore; output: {out}");
    assert!(out.contains("signature verified"), "{out}");

    let (other, _) = hearth::backup::BackupSigningKey::generate().expect("generate");
    let other_key = other.verify_key_b64();
    let data_dir2 = dir.path().join("data2");
    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir2.as_os_str(),
        os(&format!("--verify-key={other_key}")),
        os("--allow-unsigned"),
    ]);
    assert_eq!(code, Some(2), "wrong key must refuse; output: {out}");
    assert!(out.contains("signature is invalid"), "{out}");
}

#[test]
fn backup_restore_reads_the_verify_key_from_config_and_it_is_authoritative() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("a.hearth-backup");
    write_empty_archive(&archive);
    let (key, _) = hearth::backup::BackupSigningKey::generate().expect("generate");
    let config = dir.path().join("hearth.yaml");
    std::fs::write(
        &config,
        format!(
            "server:\n  port: 8420\n  bind_address: \"127.0.0.1\"\nstorage:\n  data_dir: \"{}\"\n\
             oidc:\n  issuer: \"http://127.0.0.1:8420\"\nemail:\n  transport: log\n\
             security:\n  backup:\n    verify_key: \"{}\"\n",
            dir.path().join("unused").display(),
            key.verify_key_b64()
        ),
    )
    .expect("write config");

    let data_dir = dir.path().join("data");
    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
        os("--config"),
        config.as_os_str(),
        os("--allow-unsigned"),
    ]);
    assert_eq!(
        code,
        Some(2),
        "unsigned archive must be refused; output: {out}"
    );
    assert!(out.contains("archive is unsigned"), "{out}");
}

fn swap_member(path: &std::path::Path, name: &str, bytes: &[u8]) {
    use std::io::Read as _;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let decoder = zstd::Decoder::new(std::fs::File::open(path).expect("open")).expect("dec");
    for entry in tar::Archive::new(decoder).entries().expect("entries") {
        let mut entry = entry.expect("entry");
        let p = entry.path().expect("path").to_string_lossy().into_owned();
        let mut b = Vec::new();
        entry.read_to_end(&mut b).expect("read");
        entries.push((p, b));
    }
    let encoder = zstd::Encoder::new(std::fs::File::create(path).expect("create"), 0).expect("enc");
    let mut builder = tar::Builder::new(encoder);
    for (p, b) in entries {
        let data = if p == name { bytes.to_vec() } else { b };
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, &p, data.as_slice())
            .expect("append");
    }
    builder
        .into_inner()
        .expect("into_inner")
        .finish()
        .expect("finish");
}

#[test]
fn backup_restore_refuses_skip_verify_when_the_signature_is_checked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let archive = dir.path().join("a.hearth-backup");
    let mut writer = hearth::backup::BackupArchive::create(&archive).expect("create archive");
    writer
        .add_file("realms/ghost/users.ndjson", b"{\"id\":\"original\"}\n")
        .expect("add member");
    writer
        .finish(hearth::backup::BackupManifest::new(
            vec![],
            SystemClock.now(),
        ))
        .expect("finish archive");
    let (key, _) = hearth::backup::BackupSigningKey::generate().expect("generate");
    hearth::backup::sign_archive(&archive, &archive, &key).expect("sign");
    swap_member(
        &archive,
        "realms/ghost/users.ndjson",
        b"{\"id\":\"attacker\"}\n",
    );
    let verify_key = key.verify_key_b64();

    let data_dir = dir.path().join("data");
    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
        os("--skip-verify"),
    ]);
    assert_eq!(
        code,
        Some(2),
        "--skip-verify must not bypass member authentication; output: {out}"
    );
    assert!(
        out.contains("--skip-verify"),
        "the refusal must name the flag: {out}"
    );
    assert!(
        !out.contains("signature verified"),
        "nothing may claim the archive was verified: {out}"
    );
    assert!(
        !data_dir.exists(),
        "the refusal must come before anything is written"
    );

    let (code, out) = run_hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        data_dir.as_os_str(),
        os(&format!("--verify-key={verify_key}")),
    ]);
    assert_eq!(code, Some(2), "tampered member must be refused: {out}");
    assert!(out.contains("realms/ghost/users.ndjson"), "{out}");
    assert!(!data_dir.exists(), "nothing may be written");
}

fn run_orphans_without_master_key(verb: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("create data dir");
    std::fs::write(data_dir.join("hearth.host_key"), [0u8; 72]).expect("write host key");

    let out = Command::new(hearth_bin())
        .args(["rbac", "orphans", verb, "--data-dir"])
        .arg(&data_dir)
        .env_remove("HEARTH_MASTER_KEY")
        .env_remove("HEARTH_KEK")
        .output()
        .expect("run hearth rbac orphans");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), text)
}

#[test]
fn rbac_orphans_list_failure_reports_the_reason() {
    let (code, out) = run_orphans_without_master_key("list");
    assert_eq!(code, Some(1), "a failed list exits 1; output: {out:?}");
    assert!(
        out.contains("HEARTH_MASTER_KEY is not set"),
        "the refusal must be reported and name HEARTH_MASTER_KEY, got: {out:?}"
    );
    assert!(
        out.contains("ignored"),
        "the refusal must say the host key file was ignored, got: {out:?}"
    );
}

#[test]
fn rbac_orphans_purge_failure_reports_the_reason() {
    let (code, out) = run_orphans_without_master_key("purge");
    assert_eq!(code, Some(1), "a failed purge exits 1; output: {out:?}");
    assert!(
        out.contains("HEARTH_MASTER_KEY is not set"),
        "the refusal must be reported and name HEARTH_MASTER_KEY, got: {out:?}"
    );
}

const MASTER_KEY: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

fn peppered_store(data_dir: &Path, key: [u8; 32]) {
    use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
    use hearth::core::{Clock, SystemClock};
    use hearth::identity::prelude::*;
    use hearth::identity::{
        BreachCheckConfig, CleartextPassword, CreateRealmRequest, CreateUserRequest,
        CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, PepperConfig, PepperKey,
        RealmConfig,
    };
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::production(
            data_dir.to_path_buf(),
            1 << 20,
            1 << 20,
            64,
        ))
        .expect("storage"),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig {
            pepper: Some(PepperConfig {
                active_version: 3,
                active_key: PepperKey::new(key.to_vec()).expect("key"),
                previous_version: None,
                previous_key: None,
            }),
            ..CredentialConfig::fast_for_testing()
        },
        ..IdentityConfig::default()
    };
    let identity =
        EmbeddedIdentityEngine::new(storage, clock, config, audit).expect("identity engine");
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "peppered".to_string(),
            config: Some(RealmConfig {
                breach_check: BreachCheckConfig {
                    enabled: false,
                    ..BreachCheckConfig::default()
                },
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                ..Default::default()
            },
        )
        .expect("user");
    identity
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("correct horse battery staple".to_string()),
        )
        .expect("password");
}

#[test]
fn backup_restore_reads_the_pepper_from_its_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = [7_u8; 32];
    peppered_store(&dir.path().join("source"), key);
    let config = dir.path().join("hearth.yaml");
    let hex = "07".repeat(32);
    std::fs::write(
        &config,
        format!(
            "server:\n  port: 8420\n  bind_address: \"127.0.0.1\"\noidc:\n  issuer: \"http://127.0.0.1:8420\"\n\
             email:\n  transport: log\nsecurity:\n  password:\n    pepper:\n      version: 3\n      key_hex: \"{hex}\"\n"
        ),
    )
    .expect("write config");
    let archive = dir.path().join("a.hearth-backup");
    let source = dir.path().join("source");
    let run = |args: &[&std::ffi::OsStr]| {
        let output = Command::new(hearth_bin())
            .args(args)
            .env("RUST_LOG", "info")
            .env_remove("HEARTH_KEK")
            .env("HEARTH_MASTER_KEY", MASTER_KEY)
            .env("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the test")
            .output()
            .expect("run hearth");
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    };
    let (code, out) = run(&[
        os("backup"),
        os("create"),
        os("--encrypt"),
        os("--output"),
        archive.as_os_str(),
        os("--data-dir"),
        source.as_os_str(),
    ]);
    assert_eq!(code, Some(0), "create: {out}");

    for (with_config, warned) in [(true, false), (false, true)] {
        let target = dir.path().join(format!("target-{with_config}"));
        let mut args = vec![
            os("backup"),
            os("restore"),
            os("--allow-unsigned"),
            os("--input"),
            archive.as_os_str(),
            os("--data-dir"),
            target.as_os_str(),
        ];
        if with_config {
            args.extend([os("--config"), config.as_os_str()]);
        }
        let (code, out) = run(&args);
        assert_eq!(code, Some(0), "restore: {out}");
        assert_eq!(
            out.contains("not in security.password.pepper"),
            warned,
            "with the config: {with_config}: {out}"
        );
    }
}
