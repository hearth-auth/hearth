use std::fs::File;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hearth_test_support::poll;
use hearth_test_support::ports::free_port_pair;

const METRICS_TOKEN: &str = "metrics-scrape-token-0123456789abcdef";
const KEK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const MASTER_KEY: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const SYSTEM_REALM: &str = "00000000-0000-0000-0000-000000000000";
const TOKEN_REQUESTS_PER_MINUTE: usize = 3;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Certificates {
    ca_pem: String,
    client_identity_pem: String,
}

fn write_certificates(dir: &Path) -> Certificates {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca = ca_params.self_signed(&ca_key).expect("ca certificate");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let signed = |name: &str| {
        let key = rcgen::KeyPair::generate().expect("key");
        let certificate = rcgen::CertificateParams::new(vec![name.to_string()])
            .expect("params")
            .signed_by(&key, &issuer)
            .expect("certificate");
        (certificate.pem(), key.serialize_pem())
    };
    let (server, server_key) = signed("localhost");
    let (client, client_key) = signed("client");
    std::fs::write(dir.join("ca.pem"), ca.pem()).expect("write ca");
    std::fs::write(dir.join("server.pem"), server).expect("write certificate");
    std::fs::write(dir.join("server-key.pem"), server_key).expect("write key");
    Certificates {
        ca_pem: ca.pem(),
        client_identity_pem: format!("{client}{client_key}"),
    }
}

fn start_production_server(dir: &Path, port: u16) -> Server {
    let config = dir.join("hearth.yaml");
    let d = dir.display();
    std::fs::write(
        &config,
        format!(
            r#"
server:
  port: {port}
  bind_address: "127.0.0.1"
  tls_cert_path: "{d}/server.pem"
  tls_key_path: "{d}/server-key.pem"
  tls_client_ca_path: "{d}/ca.pem"
  tls_require_client_cert: true
storage:
  data_dir: "{d}/data"
oidc:
  issuer: "https://localhost:{port}"
email:
  transport: log
  allow_log_transport_in_production: true
metrics:
  enabled: true
  bearer_token: "{METRICS_TOKEN}"
security:
  key_encryption_key: "{KEK_HEX}"
  allowed_hosts: ["localhost"]
  rate_limiting:
    token_per_minute: {TOKEN_REQUESTS_PER_MINUTE}
"#
        ),
    )
    .expect("write config");
    let log = File::create(dir.join("serve.log")).expect("create log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["serve", "-c"])
        .arg(&config)
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(log.try_clone().expect("clone log")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn hearth serve");
    poll::blocking::eventually(Duration::from_secs(60), || {
        let ended = child.try_wait().expect("server state");
        let log = std::fs::read_to_string(dir.join("serve.log")).expect("read log");
        assert!(ended.is_none(), "the server stopped: {ended:?}\n{log}");
        std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
    });
    Server(child)
}

fn client(ca_pem: &str, identity_pem: Option<&str>) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca");
    let mut builder = reqwest::Client::builder()
        .add_root_certificate(ca)
        .timeout(Duration::from_secs(10));
    if let Some(pem) = identity_pem {
        builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes()).expect("identity"));
    }
    builder.build().expect("client")
}

async fn status(request: reqwest::RequestBuilder) -> u16 {
    let response = request.send().await.expect("the server must answer");
    response.status().as_u16()
}

#[tokio::test]
async fn hearth_serve_applies_the_configured_access_controls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let certificates = write_certificates(dir.path());
    let port = free_port_pair();
    let _server = start_production_server(dir.path(), port);
    let url = |path: &str| format!("https://localhost:{port}{path}");

    let known = client(
        &certificates.ca_pem,
        Some(&certificates.client_identity_pem),
    );
    assert_eq!(status(known.get(url("/health"))).await, 200);

    let unknown = client(&certificates.ca_pem, None);
    let refused = unknown.get(url("/health")).send().await;
    assert!(
        refused.is_err(),
        "a client without a certificate must be refused, got {refused:?}"
    );

    assert_eq!(status(known.get(url("/metrics"))).await, 401);
    let scrape = known.get(url("/metrics")).bearer_auth(METRICS_TOKEN);
    assert_eq!(status(scrape).await, 200);

    let other_host = known.get(url("/health")).header("Host", "other.example");
    assert_eq!(status(other_host).await, 400);

    let mut answers = Vec::new();
    for _ in 0..=TOKEN_REQUESTS_PER_MINUTE {
        let request = known
            .post(url("/token"))
            .header("X-Realm-ID", SYSTEM_REALM)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", "no-such-client"),
            ]);
        answers.push(status(request).await);
    }
    let (limited, allowed) = answers.split_last().expect("answers");
    assert!(
        *limited == 429 && !allowed.contains(&429),
        "only the request over the limit must get 429, got {answers:?}"
    );

    let log = std::fs::read_to_string(dir.path().join("serve.log")).expect("read log");
    assert!(log.contains("host allowlist active"), "no start-up log");
    assert!(
        !log.contains("MFA is NOT required"),
        "the operator realm of a new installation must require MFA; log: {log}"
    );
}
