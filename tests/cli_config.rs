use hearth::core::{Clock, SystemClock};
use std::process::Command;

fn hearth_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

const VALID_CONFIG: &str = r#"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-test"
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: smtp
  from: "auth@example.com"
  smtp:
    host: "mail.example.com"
    port: 587
"#;

const INVALID_CONFIG_EMPTY_DATA_DIR: &str = r#"
storage:
  data_dir: ""
"#;

const INVALID_CONFIG_SMTP_MISSING_BLOCK: &str = r#"
storage:
  data_dir: "/tmp/hearth-test"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: smtp
  from: "auth@example.com"
"#;

#[test]
fn validate_returns_0_for_valid_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, VALID_CONFIG).expect("write config");

    let status = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .status()
        .expect("spawn hearth");

    assert!(
        status.success(),
        "hearth config validate should exit 0 for a valid config"
    );
}

#[test]
fn validate_prints_summary_on_success() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, VALID_CONFIG).expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Configuration valid"),
        "stdout should contain 'Configuration valid', got: {stdout}"
    );
    assert!(
        stdout.contains("storage:") || stdout.contains("/tmp/hearth-test"),
        "stdout should include storage path summary, got: {stdout}"
    );
    assert!(
        stdout.contains("email transport:"),
        "stdout should include email transport, got: {stdout}"
    );
    assert!(
        stdout.contains("TLS:"),
        "stdout should include TLS mode, got: {stdout}"
    );
}

#[test]
fn validate_checks_the_networks_of_login_providers_and_warns_about_a_private_provider() {
    let provider = r#"
realms:
  acme:
    federation:
      providers:
        corp:
          type: oidc
          issuer: "https://10.20.0.5"
          authorization_endpoint: "https://10.20.0.5/auth"
          token_endpoint: "https://10.20.0.5/token"
          jwks_uri: "https://10.20.0.5/jwks"
          client_id: "hearth"
          client_secret: "s"
"#;
    let with = |named: &str| {
        let security = format!("security:\n  login_providers: {named}\n");
        let config = VALID_CONFIG.replace("security:\n", &security);
        let output = run_validate(&format!("{config}{provider}"));
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8(text).expect("UTF-8"),
        )
    };
    let (valid, said) = with("{}");
    assert!(valid, "{said}");
    assert!(
        said.contains("! realms.acme.federation.providers.corp.token_endpoint"),
        "{said}"
    );

    let (valid, said) = with(r#"{allowed_networks: ["10.20.0.0/16"]}"#);
    assert!(valid && !said.contains("corp.token_endpoint"), "{said}");

    let (valid, said) = with(r#"{allowed_networks: ["0.0.0.0/0"]}"#);
    assert!(
        !valid && said.contains("security.login_providers.allowed_networks"),
        "{said}"
    );

    let (valid, said) = with(r#"{ca_file: "/dev/zero"}"#);
    assert!(!valid && said.contains("not a regular file"), "{said}");

    let (valid, said) = with(r#"{ca_file: "/nowhere/ca.pem"}"#);
    assert!(
        !valid && said.contains("security.login_providers.ca_file"),
        "{said}"
    );
}

#[test]
fn validate_returns_1_for_empty_data_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, INVALID_CONFIG_EMPTY_DATA_DIR).expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth");

    assert!(
        !output.status.success(),
        "hearth config validate should exit 1 for invalid config"
    );
    assert_eq!(output.status.code(), Some(1));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid") || stderr.contains("storage.data_dir"),
        "stderr should mention the invalid field, got: {stderr}"
    );
}

#[test]
fn validate_returns_1_for_missing_smtp_block() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, INVALID_CONFIG_SMTP_MISSING_BLOCK).expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth");

    assert!(
        !output.status.success(),
        "hearth config validate should exit 1 for smtp without smtp block"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("email.smtp"),
        "stderr should mention email.smtp, got: {stderr}"
    );
}

#[test]
fn validate_returns_1_for_bad_yaml_syntax() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, "server:\n  port: [unclosed").expect("write config");

    let status = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .status()
        .expect("spawn hearth");

    assert_eq!(status.code(), Some(1), "bad YAML should exit 1");
}

#[test]
fn validate_returns_1_for_nonexistent_file() {
    let status = Command::new(hearth_bin())
        .args(["config", "validate", "/nonexistent/hearth.yaml"])
        .status()
        .expect("spawn hearth");

    assert_eq!(status.code(), Some(1));
}

#[test]
fn validate_prints_parse_error_for_bad_yaml_syntax() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, "server:\n  port: [unclosed").expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("parse error"),
        "bad YAML should print a parse error to stderr, got: {stderr}"
    );
}

const SERVE_CONFIG_MISSING_ISSUER: &str = r#"
storage:
  data_dir: "/tmp/hearth-test-hea2011"
"#;

#[test]
fn serve_prints_field_level_diagnostic_when_config_invalid() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    std::fs::write(&config_path, SERVE_CONFIG_MISSING_ISSUER).expect("write config");

    let output = Command::new(hearth_bin())
        .args([
            "serve",
            "-c",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth serve");

    assert_eq!(
        output.status.code(),
        Some(1),
        "serve should exit 1 on invalid config"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("oidc.issuer"),
        "serve must name the offending config field on stderr, got: {stderr:?}"
    );
    assert!(
        stderr.contains("Configuration invalid"),
        "serve should print the same field-level report as `config validate`, got: {stderr:?}"
    );
}

fn config_with_saml_idp_certificate(pem: &str) -> String {
    format!(
        concat!(
            "{base}realms:\n",
            "  acme:\n",
            "    federation:\n",
            "      providers:\n",
            "        corp:\n",
            "          type: saml\n",
            "          entity_id: \"https://idp.corp.example\"\n",
            "          sso_url: \"https://idp.corp.example/sso\"\n",
            "          idp_certificate_pem: {pem:?}\n",
        ),
        base = VALID_CONFIG,
        pem = pem,
    )
}

fn certificate_pem(name: &str) -> String {
    use base64::Engine as _;
    let key = hearth::identity::tokens::RsaSigningKey::generate(name, 365, SystemClock.now())
        .expect("key");
    let b64 = base64::engine::general_purpose::STANDARD.encode(key.cert_der());
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn run_validate(config: &str) -> std::process::Output {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");
    for name in ["peer.crt", "peer.key", "ca.crt"] {
        std::fs::write(dir.path().join(name), "").expect("write a TLS file");
    }
    let config = config.replace("/etc/hearth", &dir.path().display().to_string());
    std::fs::write(&config_path, config).expect("write config");
    Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .output()
        .expect("spawn hearth")
}

#[test]
fn validate_returns_1_for_a_missing_peer_certificate() {
    let config = config_with_peer_address("10.0.0.1:8421").replace("peer.crt", "absent.crt");
    let output = run_validate(&config);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("cluster.tls_cert_path") && stderr.contains("absent.crt"),
        "the report must name the key and the file: {stderr}"
    );
}

#[test]
fn validate_returns_1_for_an_unusable_saml_idp_certificate() {
    let output = run_validate(&config_with_saml_idp_certificate(
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
    ));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("realms.acme.federation.providers.corp.idp_certificate_pem"),
        "the report must name the field: {stderr}"
    );
    assert!(
        stderr.contains("'corp'") && stderr.contains("'acme'"),
        "the report must name the IdP and the realm: {stderr}"
    );
}

#[test]
fn validate_accepts_a_saml_idp_certificate_bundle() {
    let bundle = format!("{}{}", certificate_pem("old"), certificate_pem("new"));
    let output = run_validate(&config_with_saml_idp_certificate(&bundle));
    assert!(
        output.status.success(),
        "a two-certificate bundle must validate; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn config_with_peer_address(addr: &str) -> String {
    format!(
        "{VALID_CONFIG}cluster:\n  node_id: 1\n  experimental_opt_in: true\n  \
         peer_address: \"{addr}\"\n  peers:\n    \
         - id: 2\n      address: \"hearth-2.internal:8421\"\n  \
         tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
         tls_key_path: \"/etc/hearth/peer.key\"\n  \
         tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
    )
}

#[test]
fn validate_returns_1_for_a_host_name_peer_address() {
    let output = run_validate(&config_with_peer_address("hearth-1.internal:8421"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("cluster.peer_address") && stderr.contains("'hearth-1.internal:8421'"),
        "the report must name the field and the value: {stderr}"
    );
}

#[test]
fn validate_accepts_an_ip_peer_address() {
    let output = run_validate(&config_with_peer_address("10.0.0.1:8421"));
    assert!(
        output.status.success(),
        "an IP peer_address must validate; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn config_with_read_lag_threshold(threshold_ms: u64) -> String {
    format!(
        "{}  read_lag_threshold_ms: {threshold_ms}\n",
        config_with_peer_address("10.0.0.1:8421")
    )
}

#[test]
fn validate_returns_1_for_a_read_lag_threshold_below_three_ticks_and_a_margin() {
    let output = run_validate(&config_with_read_lag_threshold(1249));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("cluster.read_lag_threshold_ms") && stderr.contains("1250"),
        "the report must name the field and the floor: {stderr}"
    );
}

#[test]
fn validate_returns_1_for_the_former_floors() {
    for former in [500, 1000] {
        let output = run_validate(&config_with_read_lag_threshold(former));
        assert_eq!(
            output.status.code(),
            Some(1),
            "{former} ms; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn cluster_config_with_request_timeout(secs: u64, write_timeout_ms: Option<u64>) -> String {
    let write_timeout =
        write_timeout_ms.map_or_else(String::new, |ms| format!("  write_timeout_ms: {ms}\n"));
    format!(
        "{}{write_timeout}operational:\n  request_timeout_secs: {secs}\n",
        config_with_peer_address("10.0.0.1:8421")
    )
}

#[test]
fn validate_refuses_a_request_timeout_that_ends_before_a_cluster_write_can() {
    for (secs, write_timeout_ms, smallest) in
        [(13, None, 14), (5, Some(2_500), 6), (5, Some(2_000), 6)]
    {
        let output = run_validate(&cluster_config_with_request_timeout(secs, write_timeout_ms));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
        assert!(
            stderr.contains("operational.request_timeout_secs")
                && stderr.contains(&format!("at least {smallest}")),
            "the report must name the field and the smallest value: {stderr}"
        );
        let output = run_validate(&cluster_config_with_request_timeout(
            smallest,
            write_timeout_ms,
        ));
        assert!(
            output.status.success(),
            "{smallest} s with a write bound of {write_timeout_ms:?} ms must validate; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn validate_accepts_a_read_lag_threshold_at_the_floor() {
    let output = run_validate(&config_with_read_lag_threshold(1250));
    assert!(
        output.status.success(),
        "a 1250 ms threshold must validate; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn config_joining_with_peers(peers: &str) -> String {
    format!(
        "{VALID_CONFIG}cluster:\n  node_id: 4\n  experimental_opt_in: true\n  \
         join_existing: true\n  peer_address: \"10.0.0.4:8421\"\n{peers}  \
         tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
         tls_key_path: \"/etc/hearth/peer.key\"\n  \
         tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
    )
}

#[test]
fn validate_accepts_join_existing_with_empty_peers() {
    let output = run_validate(&config_joining_with_peers(""));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "join_existing with no peers must validate; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !stdout.contains("join_existing"),
        "no warning without peers: {stdout}"
    );
}

#[test]
fn validate_warns_when_join_existing_and_peers_are_both_set() {
    let output = run_validate(&config_joining_with_peers(
        "  peers:\n    - id: 1\n      address: \"10.0.0.1:8421\"\n",
    ));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "a warning, not an error; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("! cluster.join_existing:") && stdout.contains("cluster.peers"),
        "the warning names both keys: {stdout}"
    );
}

#[test]
fn example_output_is_valid_yaml() {
    let output = Command::new(hearth_bin())
        .args(["config", "example"])
        .output()
        .expect("spawn hearth");

    assert!(
        output.status.success(),
        "hearth config example should exit 0"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.is_empty(),
        "hearth config example should produce output"
    );

    let parsed: serde_norway::Value =
        serde_norway::from_str(&stdout).expect("example output must be valid YAML");
    assert!(
        parsed.is_mapping(),
        "example YAML root must be a mapping, got: {parsed:?}"
    );
}

#[test]
fn example_output_contains_key_sections() {
    let output = Command::new(hearth_bin())
        .args(["config", "example"])
        .output()
        .expect("spawn hearth");

    let stdout = String::from_utf8_lossy(&output.stdout);

    for section in &["server:", "storage:", "observability:", "email:"] {
        assert!(
            stdout.contains(section),
            "example YAML should contain section '{section}'"
        );
    }
}

#[test]
fn example_output_file_option_writes_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("hearth.yaml");

    let status = Command::new(hearth_bin())
        .args([
            "config",
            "example",
            "--output",
            out_path.to_str().expect("valid UTF-8 path"),
        ])
        .status()
        .expect("spawn hearth");

    assert!(
        status.success(),
        "hearth config example --output should exit 0"
    );

    let content = std::fs::read_to_string(&out_path).expect("output file should exist");
    assert!(!content.is_empty(), "output file should not be empty");

    serde_norway::from_str::<serde_norway::Value>(&content)
        .expect("written example must be valid YAML");
}

#[test]
fn example_written_config_fails_validate_naming_production_gaps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("hearth.yaml");

    Command::new(hearth_bin())
        .args([
            "config",
            "example",
            "--output",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .status()
        .expect("spawn hearth for example");

    let output = Command::new(hearth_bin())
        .args([
            "config",
            "validate",
            config_path.to_str().expect("valid UTF-8 path"),
        ])
        .env_remove("HEARTH_KEK")
        .output()
        .expect("spawn hearth for validate");

    assert!(
        !output.status.success(),
        "the out-of-the-box example must not validate as a production config"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("security.key_encryption_key") && stderr.contains("HEARTH_KEK"),
        "report must name the missing KEK and the env-var fix; got: {stderr}"
    );
    assert!(
        stderr.contains("server.tls_cert_path") && stderr.contains("trust_forwarded_proto"),
        "report must name both TLS remediations; got: {stderr}"
    );
}

#[cfg(unix)]
fn reload_in(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(hearth_bin())
        .args(["config", "reload"])
        .args(args)
        .env("PATH", "")
        .current_dir(dir)
        .output()
        .expect("run hearth config reload")
}

#[cfg(unix)]
#[test]
fn reload_finds_the_server_through_the_configured_data_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("store");
    std::fs::create_dir(&store).expect("store");
    let yaml = VALID_CONFIG.replace("/tmp/hearth-test", &store.display().to_string());
    std::fs::write(dir.path().join("custom.yaml"), &yaml).expect("config");

    let missing = reload_in(dir.path(), &["--config", "custom.yaml"]);
    assert_eq!(missing.status.code(), Some(1));
    let message = String::from_utf8_lossy(&missing.stderr);
    assert!(message.contains("store/hearth.pid"), "{message}");

    let answers = "trap 'cp answer store/hearth.reload; exit 0' HUP; echo ready; \
                   while :; do sleep 0.1; done";
    let mut server = Command::new("sh")
        .args(["-c", answers])
        .current_dir(dir.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("stand-in");
    let mut ready = String::new();
    let stdout = server.stdout.take().expect("piped");
    std::io::BufRead::read_line(&mut std::io::BufReader::new(stdout), &mut ready).expect("ready");
    assert_eq!(ready, "ready\n", "the stand-in listens for the signal");
    let answer = |started_us: i64, applied: bool, message: &str| {
        serde_json::json!({ "started_us": started_us, "applied": applied, "message": message })
            .to_string()
    };
    let earlier = answer(1, true, "an earlier answer");
    std::fs::write(store.join("hearth.reload"), earlier).expect("an earlier answer");
    let failed = answer(i64::MAX, false, "realm 'acme', roles.clerk: taken");
    std::fs::write(dir.path().join("answer"), failed).expect("the answer to this reload");
    std::fs::write(store.join("hearth.pid"), server.id().to_string()).expect("pid file");
    let lock = std::fs::File::create(store.join("LOCK")).expect("lock file");

    std::fs::write(dir.path().join("copy.pid"), server.id().to_string()).expect("pid file");
    let unknown = ["--config", "custom.yaml", "--pid-file", "copy.pid"];
    let unknown = reload_in(dir.path(), &unknown);
    assert_eq!(unknown.status.code(), Some(1));
    let message = String::from_utf8_lossy(&unknown.stderr);
    assert!(message.contains("no `LOCK`"), "{message}");

    let stale = reload_in(dir.path(), &["--config", "custom.yaml"]);
    assert_eq!(stale.status.code(), Some(1));
    let message = String::from_utf8_lossy(&stale.stderr);
    assert!(message.contains("no server is running"), "{message}");
    assert!(
        server.try_wait().expect("stand-in state").is_none(),
        "a process that is not the server must not get the signal"
    );

    fs2::FileExt::lock_exclusive(&lock).expect("hold the lock as a server does");
    let sent = reload_in(dir.path(), &["--config", "custom.yaml"]);
    assert_eq!(sent.status.code(), Some(1), "{sent:?}");
    let message = String::from_utf8_lossy(&sent.stdout);
    assert!(message.contains("to reload"), "{message}");
    let message = String::from_utf8_lossy(&sent.stderr);
    assert!(message.contains("roles.clerk: taken"), "{message}");
    assert!(server.wait().expect("signalled").success());
}

#[cfg(unix)]
#[test]
fn reload_looks_for_a_dev_server_where_a_dev_server_keeps_its_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("hearth.yaml"), "server: { port: 9000 }\n").expect("config");
    for (variable, value, expected) in [
        (
            "HEARTH_DEV_DATA_DIR",
            "/srv/dev-store",
            "/srv/dev-store/hearth.pid",
        ),
        (
            "TMPDIR",
            "/srv/tmp",
            "/srv/tmp/hearth-dev-onboarding/hearth.pid",
        ),
    ] {
        let missing = Command::new(hearth_bin())
            .args(["config", "reload", "--dev"])
            .env_remove("HEARTH_DEV_DATA_DIR")
            .env(variable, value)
            .current_dir(dir.path())
            .output()
            .expect("run hearth config reload");
        assert_eq!(missing.status.code(), Some(1));
        let message = String::from_utf8_lossy(&missing.stderr);
        assert!(message.contains(expected), "{variable}: {message}");
    }
}

#[track_caller]
fn assert_refused_with(realms: &str, expected: &[&str]) {
    let out = run_validate(&format!("{VALID_CONFIG}realms:\n{realms}"));
    let text = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{text}");
    for part in expected {
        assert!(text.contains(part), "no {part:?} in: {text}");
    }
}

#[test]
fn validate_names_every_removed_key_at_once() {
    let realms = "  aa: { organizations: [] }\n  bb: { organizations: [], fapi_profile: x }\n";
    assert_refused_with(
        realms,
        &[
            "'realms.aa.organizations'",
            "'realms.bb.organizations'",
            "'realms.bb.fapi_profile'",
        ],
    );
}

#[test]
fn validate_says_that_a_permission_was_removed() {
    let realms = "  aa: { roles: [{ name: r, permissions: [hearth.sv_feed] }] }\n";
    assert_refused_with(realms, &["hearth.sv_feed", "was removed in Hearth 5.0.0"]);
}

#[test]
fn validate_names_both_ways_out_for_a_reserved_realm_name() {
    for name in ["login", "users"] {
        assert_refused_with(
            &format!("  {name}: {{}}\n"),
            &[
                "reserved",
                "security.reserved_slugs",
                "hearth realm move-users",
            ],
        );
    }
}

#[test]
fn validate_names_the_command_for_a_one_time_action() {
    for (key, value, command) in [
        ("archive_drop", "true", "hearth realm delete"),
        (
            "rotate_signing_key",
            "true",
            "hearth realm rotate-signing-key",
        ),
        ("migrate_from", "old", "hearth realm move-users"),
        ("copy_from", "old", "hearth realm copy-users"),
        ("migrate", "{ orgs: false }", "--without-organizations"),
    ] {
        assert_refused_with(
            &format!("  aa: {{ {key}: {value} }}\n"),
            &[key, "was removed in Hearth 5.0.0", command],
        );
    }
}
