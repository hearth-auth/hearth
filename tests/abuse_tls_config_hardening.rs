#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hearth::protocol::tls::{build_server_config, load_crls, TlsConfigParams};
use tempfile::TempDir;

fn generate_server_cert(dir: &Path) -> (PathBuf, PathBuf) {
    let key_pair = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
    let cert = params.self_signed(&key_pair).expect("self-sign");

    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, cert.pem()).expect("write cert");
    fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
    (cert_path, key_path)
}

fn generate_ca(dir: &Path) -> (PathBuf, rcgen::KeyPair, rcgen::Certificate) {
    let key_pair = rcgen::KeyPair::generate().expect("ca keygen");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key_pair).expect("ca self-sign");

    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, cert.pem()).expect("write ca");
    (ca_path, key_pair, cert)
}

fn generate_crl(dir: &Path, ca_cert: &rcgen::Certificate, ca_key: &rcgen::KeyPair) -> PathBuf {
    use rcgen::{CertificateRevocationListParams, KeyIdMethod, SerialNumber};
    use time::{Duration, OffsetDateTime};

    let now = OffsetDateTime::UNIX_EPOCH + Duration::days(365 * 54);
    let next = now + Duration::days(365 * 10);

    let crl_params = CertificateRevocationListParams {
        this_update: now,
        next_update: next,
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = crl_params.signed_by(ca_cert, ca_key).expect("sign crl");
    let crl_pem = crl.pem().expect("crl pem");

    let crl_path = dir.join("client-ca.crl.pem");
    fs::write(&crl_path, crl_pem).expect("write crl");
    crl_path
}

fn base_params(dir: &Path) -> (TlsConfigParams, PathBuf, PathBuf) {
    let (cert_path, key_path) = generate_server_cert(dir);
    let reloadable =
        hearth::protocol::tls::ReloadableTlsConfig::load(cert_path.clone(), key_path.clone())
            .expect("load tls");
    let params = TlsConfigParams {
        resolver: Arc::new(reloadable.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: false,
    };
    (params, cert_path, key_path)
}

#[test]
fn a44_build_server_config_no_crls_succeeds() {
    let dir = TempDir::new().expect("tempdir");
    let (params, _, _) = base_params(dir.path());
    build_server_config(params).expect("build_server_config must succeed without CRL");
}

#[test]
fn a44_zero_rtt_disabled_by_default() {
    let dir = TempDir::new().expect("tempdir");
    let (params, _, _) = base_params(dir.path());
    build_server_config(params).expect("must succeed — 0-RTT assertion must hold");
}

#[test]
fn a44_load_crls_missing_file_errors() {
    let err = load_crls(Path::new("/nonexistent/client-ca.crl.pem"))
        .expect_err("must error on missing CRL file");
    let msg = err.to_string();
    assert!(
        msg.contains("failed to load CRL"),
        "error message must mention CRL load: {msg}"
    );
}

#[test]
fn a44_load_crls_non_crl_pem_errors() {
    let dir = TempDir::new().expect("tempdir");
    let bad_path = dir.path().join("not-a-crl.pem");
    let key = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(vec!["test".into()]).expect("params");
    let cert = params.self_signed(&key).expect("sign");
    fs::write(&bad_path, cert.pem()).expect("write");

    let result = load_crls(&bad_path);
    assert!(
        result.is_err(),
        "must error when file contains no CRL entries"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("failed to load CRL") || msg.contains("no CRL entries"),
        "error must indicate CRL load failure: {msg}"
    );
}

#[test]
fn a44_load_crls_valid_file_succeeds() {
    let dir = TempDir::new().expect("tempdir");
    let (ca_path, ca_key, ca_cert) = generate_ca(dir.path());
    let _ = ca_path;
    let crl_path = generate_crl(dir.path(), &ca_cert, &ca_key);

    let crls = load_crls(&crl_path).expect("load_crls must succeed on a valid CRL");
    assert!(!crls.is_empty(), "must return at least one CRL entry");
}

#[test]
fn a44_build_server_config_with_crl_path_succeeds() {
    let dir = TempDir::new().expect("tempdir");
    let (ca_path, ca_key, ca_cert) = generate_ca(dir.path());
    let crl_path = generate_crl(dir.path(), &ca_cert, &ca_key);

    let (cert_path, key_path) = generate_server_cert(dir.path());
    let reloadable =
        hearth::protocol::tls::ReloadableTlsConfig::load(cert_path, key_path).expect("load tls");

    let params = TlsConfigParams {
        resolver: Arc::new(reloadable.resolver()),
        client_ca_path: Some(ca_path),
        require_client_cert: true,
        crl_paths: vec![crl_path],
        tls13_only: false,
    };
    build_server_config(params).expect("build_server_config must succeed with valid CRL path");
}

#[test]
fn a44_build_server_config_with_bad_crl_path_errors() {
    let dir = TempDir::new().expect("tempdir");
    let (ca_path, _, _) = generate_ca(dir.path());

    let (cert_path, key_path) = generate_server_cert(dir.path());
    let reloadable =
        hearth::protocol::tls::ReloadableTlsConfig::load(cert_path, key_path).expect("load tls");

    let params = TlsConfigParams {
        resolver: Arc::new(reloadable.resolver()),
        client_ca_path: Some(ca_path),
        require_client_cert: true,
        crl_paths: vec![PathBuf::from("/nonexistent/bad.crl.pem")],
        tls13_only: false,
    };
    let result = build_server_config(params);
    result.expect_err("must error when a CRL path does not exist");
}

#[test]
fn sec33_tls_min_version_config_round_trips() {
    use hearth::config::{SecurityYaml, TlsMinVersionYaml};
    use serde_norway::from_str;

    let yaml13 = "tls:\n  min_version: \"1.3\"\n";
    let sec13: SecurityYaml = from_str(yaml13).expect("deser 1.3");
    assert_eq!(sec13.tls.min_version, TlsMinVersionYaml::Tls13);

    let yaml12 = "tls:\n  min_version: \"1.2\"\n";
    let sec12: SecurityYaml = from_str(yaml12).expect("deser 1.2");
    assert_eq!(sec12.tls.min_version, TlsMinVersionYaml::Tls12);

    let yaml_absent = "";
    let sec_absent: SecurityYaml = from_str(yaml_absent).expect("deser absent");
    assert_eq!(sec_absent.tls.min_version, TlsMinVersionYaml::Tls12);

    assert_eq!(sec13.tls.min_version, TlsMinVersionYaml::Tls13);
    assert_ne!(sec12.tls.min_version, TlsMinVersionYaml::Tls13);
}

#[test]
fn a44_config_tls_crl_paths_deserializes() {
    use hearth::config::SecurityYaml;
    use serde_norway::from_str;

    let yaml = "tls:\n  crl_paths:\n    - /etc/hearth/client-ca.crl.pem\n";
    let sec: SecurityYaml = from_str(yaml).expect("deser");
    assert_eq!(sec.tls.crl_paths.len(), 1);
    assert_eq!(
        sec.tls.crl_paths[0].to_str().unwrap(),
        "/etc/hearth/client-ca.crl.pem"
    );

    let yaml_empty = "";
    let sec_empty: SecurityYaml = from_str(yaml_empty).expect("deser");
    assert_eq!(sec_empty.tls.crl_paths, [] as [std::path::PathBuf; 0]);
}
