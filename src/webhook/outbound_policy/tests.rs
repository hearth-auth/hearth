use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use ureq::tls::RootCerts;

use super::super::outbound;
use super::{roots_with, OutboundPolicy};

fn policy(networks: &[&str], ca: Option<&[u8]>) -> Result<OutboundPolicy, String> {
    let networks: Vec<_> = networks.iter().map(|n| (*n).to_string()).collect();
    OutboundPolicy::new(&networks, ca)
}

#[test]
fn only_private_networks_can_be_named() {
    let private = [
        "10.0.0.0/8",
        "10.20.0.0/16",
        "172.20.0.0/16",
        "192.168.7.9",
        "100.64.0.0/10",
        "fd12:3456::/32",
    ];
    policy(&private, None).expect("private networks");
    for network in [
        "0.0.0.0/0",
        "::/0",
        "8.0.0.0/6",
        "8.8.8.8",
        "127.0.0.0/8",
        "::1",
        "169.254.169.254",
        "fe80::/10",
        "172.0.0.0/8",
        "10.0.0.1/8",
        "corp",
        "",
    ] {
        let refused = policy(&[network], None).expect_err(network);
        assert!(refused.contains(&format!("\"{network}\"")), "{refused}");
    }
}

#[test]
fn a_named_network_opens_itself_and_nothing_else() {
    let named = policy(&["10.1.0.0/16", "100.64.0.0/10", "fc00::/7"], None).expect("policy");
    let reached = [
        ("10.1.2.3", true),
        ("::ffff:10.1.2.3", true),
        ("100.64.0.9", true),
        ("fd00::9", true),
        ("8.8.8.8", true),
        ("10.2.0.1", false),
        ("192.168.0.1", false),
        ("127.0.0.1", false),
        ("::1", false),
        ("169.254.169.254", false),
        ("fd00:ec2::23", false),
        ("::ffff:169.254.169.254", false),
        ("100.100.100.200", false),
        ("fd00:ec2::254", false),
        ("fd20:ce::254", false),
    ];
    for (ip, expected) in reached {
        let ip: IpAddr = ip.parse().expect("address");
        assert_eq!(named.allows(ip), expected, "{ip}");
        let public = "8.8.8.8".parse::<IpAddr>().expect("address");
        assert_eq!(
            OutboundPolicy::public_only().allows(ip),
            ip == public,
            "{ip}"
        );
    }
}

#[test]
fn the_refusal_does_not_say_what_the_name_server_answered() {
    let refusal = |url: &str| {
        let refused = OutboundPolicy::public_only().check_url(url);
        refused.expect_err(url).to_string()
    };
    let private = refusal("https://10.0.0.5/hook");
    assert_eq!(private, refusal("https://nowhere.invalid/hook"));
    assert_eq!(private, refusal("https://localhost/hook"));
    assert!(!private.contains("10.0.0.5"), "{private}");
}

struct Company {
    ca_pem: String,
    url: String,
}

fn company_server(answers: usize) -> Company {
    let ca_key = KeyPair::generate().expect("key");
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let key = KeyPair::generate().expect("key");
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf");
    let leaf = leaf.signed_by(&key, &issuer).expect("leaf");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            key.serialize_der().try_into().expect("key"),
        )
        .expect("server");
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("https://{}/", listener.local_addr().expect("address"));
    std::thread::spawn(move || {
        for _ in 0..answers {
            let (socket, _) = listener.accept().expect("accept");
            let tls = rustls::ServerConnection::new(Arc::clone(&config)).expect("tls");
            let mut stream = rustls::StreamOwned::new(tls, socket);
            if stream.read(&mut [0; 4096]).is_ok() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
            }
        }
    });
    Company {
        ca_pem: ca.pem(),
        url,
    }
}

static KEPT: Mutex<Vec<&'static OutboundPolicy>> = Mutex::new(Vec::new());

fn call(url: &str, networks: &[&str], roots: RootCerts) -> Result<String, String> {
    let networks = networks.iter().map(|n| n.parse().expect("network"));
    let policy: &'static OutboundPolicy = Box::leak(Box::new(OutboundPolicy {
        networks: networks.collect(),
        roots,
    }));
    KEPT.lock().expect("kept").push(policy);
    let limit = Duration::from_secs(5);
    policy.check_url(url).map_err(|e| e.to_string())?;
    let agent = policy.agent(outbound::config(limit, limit).proxy(None));
    let answer = agent.get(url).call().map_err(|e| e.to_string())?;
    outbound::text(answer).map_err(|e| e.to_string())
}

#[test]
fn a_server_with_a_company_certificate_is_reached_only_with_the_network_and_the_ca() {
    let company = company_server(2);
    let roots = || roots_with(company.ca_pem.as_bytes()).expect("roots");
    let here = ["127.0.0.0/8"];

    assert_eq!(call(&company.url, &here, roots()), Ok("hi".to_string()));

    let unknown_ca = call(&company.url, &here, RootCerts::WebPki).expect_err("no CA");
    assert!(unknown_ca.contains("UnknownIssuer"), "{unknown_ca}");

    let elsewhere = call(&company.url, &["10.0.0.0/8"], roots()).expect_err("no network");
    assert!(elsewhere.contains("cannot be used"), "{elsewhere}");

    let plain = company.url.replace("https://", "http://");
    let refused = call(&plain, &here, roots()).expect_err("no TLS");
    assert!(refused.contains("https://"), "{refused}");
}

#[test]
fn the_ca_file_adds_to_the_public_authorities() {
    let company = company_server(0);
    let Ok(RootCerts::Specific(roots)) = roots_with(company.ca_pem.as_bytes()) else {
        panic!("roots");
    };
    assert_eq!(
        roots.len(),
        webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() + 1
    );

    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    for unusable in ["", "not PEM", broken, key] {
        policy(&[], Some(unusable.as_bytes())).expect_err(unusable);
    }
}
