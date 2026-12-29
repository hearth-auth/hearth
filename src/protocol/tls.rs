use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime};
use tracing::info;

use crate::core::SwapCell;

#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    FileRead {
        path: PathBuf,
        source: std::io::Error,
    },
    NoCertificates {
        path: PathBuf,
    },
    NoPrivateKey {
        path: PathBuf,
    },
    InvalidPrivateKey {
        reason: String,
    },
    KeyMismatch {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    ConfigBuild {
        reason: String,
    },
    ClientCa {
        reason: String,
    },
    CrlLoad {
        path: PathBuf,
        reason: String,
    },
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FileRead { path, source } => {
                write!(f, "failed to read PEM file '{}': {source}", path.display())
            }
            Self::NoCertificates { path } => {
                write!(f, "no certificates found in '{}'", path.display())
            }
            Self::NoPrivateKey { path } => {
                write!(f, "no private key found in '{}'", path.display())
            }
            Self::InvalidPrivateKey { reason } => {
                write!(f, "invalid private key: {reason}")
            }
            Self::KeyMismatch {
                cert_path,
                key_path,
            } => write!(
                f,
                "the private key in '{}' does not belong to the certificate in '{}'",
                key_path.display(),
                cert_path.display()
            ),
            Self::ConfigBuild { reason } => {
                write!(f, "failed to build TLS config: {reason}")
            }
            Self::ClientCa { reason } => {
                write!(f, "failed to load client CA: {reason}")
            }
            Self::CrlLoad { path, reason } => {
                write!(f, "failed to load CRL '{}': {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FileRead { source, .. } => Some(source),
            Self::NoCertificates { .. }
            | Self::NoPrivateKey { .. }
            | Self::InvalidPrivateKey { .. }
            | Self::KeyMismatch { .. }
            | Self::ConfigBuild { .. }
            | Self::ClientCa { .. }
            | Self::CrlLoad { .. } => None,
        }
    }
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let map_pem_err = |e: rustls_pki_types::pem::Error| TlsError::FileRead {
        path: path.to_path_buf(),
        source: match e {
            rustls_pki_types::pem::Error::Io(io_err) => io_err,
            other => std::io::Error::other(other),
        },
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(map_pem_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_pem_err)?;

    if certs.is_empty() {
        return Err(TlsError::NoCertificates {
            path: path.to_path_buf(),
        });
    }

    Ok(certs)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| match e {
        rustls_pki_types::pem::Error::NoItemsFound => TlsError::NoPrivateKey {
            path: path.to_path_buf(),
        },
        rustls_pki_types::pem::Error::Io(io_err) => TlsError::FileRead {
            path: path.to_path_buf(),
            source: io_err,
        },
        other => TlsError::FileRead {
            path: path.to_path_buf(),
            source: std::io::Error::other(other),
        },
    })
}

pub fn load_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, TlsError> {
    let map_err = |e: rustls_pki_types::pem::Error| TlsError::CrlLoad {
        path: path.to_path_buf(),
        reason: match e {
            rustls_pki_types::pem::Error::Io(io_err) => io_err.to_string(),
            other => other.to_string(),
        },
    };

    let crls: Vec<CertificateRevocationListDer<'static>> =
        CertificateRevocationListDer::pem_file_iter(path)
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TlsError::CrlLoad {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })?;

    if crls.is_empty() {
        return Err(TlsError::CrlLoad {
            path: path.to_path_buf(),
            reason: "no CRL entries found in file".to_string(),
        });
    }

    Ok(crls)
}

fn build_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| {
        TlsError::InvalidPrivateKey {
            reason: e.to_string(),
        }
    })?;

    let certified_key = CertifiedKey::new(certs, signing_key);
    match certified_key.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Ok(Arc::new(certified_key))
        }
        Err(rustls::Error::InconsistentKeys(_)) => Err(TlsError::KeyMismatch {
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        }),
        Err(e) => Err(TlsError::ConfigBuild {
            reason: format!("certificate '{}': {e}", cert_path.display()),
        }),
    }
}

pub struct ReloadableTlsConfig {
    certified_key: Arc<SwapCell<CertifiedKey>>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl ReloadableTlsConfig {
    pub fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self, TlsError> {
        let certified_key = build_certified_key(&cert_path, &key_path)?;

        Ok(Self {
            certified_key: Arc::new(SwapCell::from_arc(certified_key)),
            cert_path,
            key_path,
        })
    }

    pub fn reload(&self) -> Result<(), TlsError> {
        let new_key = build_certified_key(&self.cert_path, &self.key_path)?;
        self.certified_key.store(new_key);
        info!("TLS certificate reloaded successfully");
        Ok(())
    }

    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        let on_disk = build_certified_key(&self.cert_path, &self.key_path)?;
        if on_disk.cert == self.certified_key.load().cert {
            return Ok(false);
        }
        self.certified_key.store(on_disk);
        info!("TLS certificate files changed, new certificate in use");
        Ok(true)
    }

    pub fn resolver(&self) -> ReloadableResolver {
        ReloadableResolver {
            certified_key: Arc::clone(&self.certified_key),
        }
    }
}

#[derive(Debug)]
pub struct ReloadableResolver {
    certified_key: Arc<SwapCell<CertifiedKey>>,
}

impl ResolvesServerCert for ReloadableResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified_key.load())
    }
}

struct VerifierSlot(Arc<dyn ClientCertVerifier>);

pub struct ReloadableClientVerifier {
    current: SwapCell<VerifierSlot>,
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    crl_paths: Vec<PathBuf>,
    require_client_cert: bool,
    root_hints: Vec<DistinguishedName>,
}

impl std::fmt::Debug for ReloadableClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableClientVerifier")
            .field("crl_paths", &self.crl_paths)
            .field("require_client_cert", &self.require_client_cert)
            .finish_non_exhaustive()
    }
}

impl ReloadableClientVerifier {
    pub fn load(
        client_ca_path: &Path,
        crl_paths: Vec<PathBuf>,
        require_client_cert: bool,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, TlsError> {
        let ca_certs = load_certs(client_ca_path).map_err(|e| TlsError::ClientCa {
            reason: e.to_string(),
        })?;
        let mut root_store = rustls::RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| TlsError::ClientCa {
                reason: e.to_string(),
            })?;
        }
        let roots = Arc::new(root_store);
        let initial = build_client_verifier(&roots, &provider, &crl_paths, require_client_cert)?;
        let root_hints = initial.root_hint_subjects().to_vec();
        Ok(Self {
            current: SwapCell::from_pointee(VerifierSlot(initial)),
            roots,
            provider,
            crl_paths,
            require_client_cert,
            root_hints,
        })
    }

    pub fn reload(&self) -> Result<(), TlsError> {
        let next = build_client_verifier(
            &self.roots,
            &self.provider,
            &self.crl_paths,
            self.require_client_cert,
        )?;
        self.current.store(Arc::new(VerifierSlot(next)));
        info!(
            crl_files = self.crl_paths.len(),
            "mTLS client CRLs reloaded successfully"
        );
        Ok(())
    }

    fn verifier(&self) -> Arc<VerifierSlot> {
        self.current.load()
    }
}

impl ClientCertVerifier for ReloadableClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.verifier().0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.verifier().0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verifier()
            .0
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier().0.supported_verify_schemes()
    }
}

fn build_client_verifier(
    roots: &Arc<rustls::RootCertStore>,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    crl_paths: &[PathBuf],
    require_client_cert: bool,
) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    let crls: Vec<CertificateRevocationListDer<'static>> = crl_paths
        .iter()
        .map(|p| load_crls(p))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect();
    let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::clone(roots),
        Arc::clone(provider),
    )
    .with_crls(crls);
    let builder = if require_client_cert {
        builder
    } else {
        builder.allow_unauthenticated()
    };
    builder.build().map_err(|e| TlsError::ClientCa {
        reason: e.to_string(),
    })
}

pub struct TlsConfigParams {
    pub resolver: Arc<dyn ResolvesServerCert>,
    pub client_ca_path: Option<PathBuf>,
    pub require_client_cert: bool,
    pub crl_paths: Vec<PathBuf>,
    pub tls13_only: bool,
}

pub fn build_server_config(params: TlsConfigParams) -> Result<ServerConfig, TlsError> {
    build_reloadable_server_config(params).map(|(config, _)| config)
}

pub fn build_reloadable_server_config(
    params: TlsConfigParams,
) -> Result<(ServerConfig, Option<Arc<ReloadableClientVerifier>>), TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let versions: &[&rustls::SupportedProtocolVersion] = if params.tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    };

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| TlsError::ConfigBuild {
            reason: e.to_string(),
        })?;

    let (builder, client_verifier) = if let Some(ca_path) = params.client_ca_path {
        let verifier = Arc::new(ReloadableClientVerifier::load(
            &ca_path,
            params.crl_paths,
            params.require_client_cert,
            provider,
        )?);
        let as_dyn: Arc<dyn ClientCertVerifier> = verifier.clone();
        (builder.with_client_cert_verifier(as_dyn), Some(verifier))
    } else {
        (builder.with_no_client_auth(), None)
    };

    let mut config = builder.with_cert_resolver(params.resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    assert_eq!(
        config.max_early_data_size, 0,
        "rustls changed the 0-RTT default — early data must remain disabled"
    );

    Ok((config, client_verifier))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use tempfile::TempDir;

    fn generate_test_certs(dir: &Path) -> (PathBuf, PathBuf) {
        let key_pair = rcgen::KeyPair::generate().expect("keygen");
        let cert_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let cert = cert_params.self_signed(&key_pair).expect("self-sign");

        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        fs::write(&cert_path, cert.pem()).expect("write cert");
        fs::write(&key_path, key_pair.serialize_pem()).expect("write key");

        (cert_path, key_path)
    }

    fn generate_ca_cert(dir: &Path) -> (PathBuf, rcgen::KeyPair, rcgen::Certificate) {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key = rcgen::KeyPair::generate().expect("ca keygen");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");

        let ca_cert_path = dir.join("ca.pem");
        fs::write(&ca_cert_path, ca_cert.pem()).expect("write ca cert");

        (ca_cert_path, ca_key, ca_cert)
    }

    #[test]
    fn load_certs_success() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, _key_path) = generate_test_certs(dir.path());

        let certs = load_certs(&cert_path).expect("load certs");
        assert!(!certs.is_empty(), "should load at least one certificate");
    }

    #[test]
    fn load_private_key_success() {
        let dir = TempDir::new().expect("tempdir");
        let (_cert_path, key_path) = generate_test_certs(dir.path());

        let key = load_private_key(&key_path);
        assert!(key.is_ok(), "should load private key");
    }

    #[test]
    fn load_certs_missing_file() {
        let result = load_certs(Path::new("/nonexistent/cert.pem"));
        assert!(result.is_err());
        let err = result.expect_err("should fail");
        let display = format!("{err}");
        assert!(display.contains("failed to read"), "got: {display}");
    }

    #[test]
    fn load_private_key_missing_file() {
        let result = load_private_key(Path::new("/nonexistent/key.pem"));
        assert!(result.is_err());
        let display = format!("{}", result.expect_err("should fail"));
        assert!(display.contains("failed to read"), "got: {display}");
    }

    #[test]
    fn load_certs_empty_pem() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("empty.pem");
        fs::write(&path, "not a real pem file\n").expect("write");

        let result = load_certs(&path);
        assert!(result.is_err());
        let display = format!("{}", result.expect_err("should fail"));
        assert!(display.contains("no certificates"), "got: {display}");
    }

    #[test]
    fn load_private_key_no_key_in_pem() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, _) = generate_test_certs(dir.path());
        let cert_pem = fs::read_to_string(&cert_path).expect("read cert");
        let no_key_path = dir.path().join("no_key.pem");
        fs::write(&no_key_path, cert_pem).expect("write");

        let result = load_private_key(&no_key_path);
        assert!(result.is_err());
        let display = format!("{}", result.expect_err("should fail"));
        assert!(display.contains("no private key"), "got: {display}");
    }

    #[test]
    fn reloadable_tls_config_load_success() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());

        let config = ReloadableTlsConfig::load(cert_path, key_path);
        assert!(config.is_ok(), "should load config successfully");
    }

    #[test]
    fn certificate_hot_reload() {
        let dir = TempDir::new().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        let kp_a = rcgen::KeyPair::generate().expect("keygen A");
        let params_a =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params A");
        let cert_a = params_a.self_signed(&kp_a).expect("sign A");
        fs::write(&cert_path, cert_a.pem()).expect("write cert A");
        fs::write(&key_path, kp_a.serialize_pem()).expect("write key A");

        let config =
            ReloadableTlsConfig::load(cert_path.clone(), key_path.clone()).expect("load A");

        let der_a = {
            let guard = config.certified_key.load();
            guard.cert[0].as_ref().to_vec()
        };

        let kp_b = rcgen::KeyPair::generate().expect("keygen B");
        let params_b =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params B");
        let cert_b = params_b.self_signed(&kp_b).expect("sign B");
        fs::write(&cert_path, cert_b.pem()).expect("write cert B");
        fs::write(&key_path, kp_b.serialize_pem()).expect("write key B");

        config.reload().expect("reload");

        let der_b = {
            let guard = config.certified_key.load();
            guard.cert[0].as_ref().to_vec()
        };

        assert_ne!(der_a, der_b, "cert should have changed after reload");
    }

    #[test]
    fn reload_failure_preserves_old_cert() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());

        let config =
            ReloadableTlsConfig::load(cert_path.clone(), key_path.clone()).expect("initial load");

        let original_der = {
            let guard = config.certified_key.load();
            guard.cert[0].as_ref().to_vec()
        };

        fs::write(&cert_path, "garbage data\n").expect("corrupt cert");

        let result = config.reload();
        assert!(result.is_err(), "reload with corrupt cert should fail");

        let still_original_der = {
            let guard = config.certified_key.load();
            guard.cert[0].as_ref().to_vec()
        };

        assert_eq!(
            original_der, still_original_der,
            "failed reload should preserve old cert"
        );
    }

    #[test]
    fn a_certificate_and_key_that_do_not_match_are_refused() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let config =
            ReloadableTlsConfig::load(cert_path.clone(), key_path.clone()).expect("initial load");
        let served = config.certified_key.load().cert.clone();
        let matching_key = fs::read_to_string(&key_path).expect("read key");

        let ((other_cert, other_key), _) = self_signed_pem();
        fs::write(&key_path, &other_key).expect("write another key");
        for refused in [
            config.reload(),
            config.reload_if_changed().map(|_| ()),
            ReloadableTlsConfig::load(cert_path.clone(), key_path.clone()).map(|_| ()),
        ] {
            assert!(
                matches!(refused, Err(TlsError::KeyMismatch { .. })),
                "{refused:?}"
            );
        }
        assert_eq!(config.certified_key.load().cert, served);

        fs::write(&key_path, matching_key).expect("restore key");
        assert!(!config.reload_if_changed().expect("same pair"));
        fs::write(&cert_path, other_cert).expect("write the other certificate");
        fs::write(&key_path, other_key).expect("write the other key");
        assert!(config.reload_if_changed().expect("new pair"));
        assert_ne!(config.certified_key.load().cert, served);
    }

    #[test]
    fn build_server_config_success() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load config");

        let params = TlsConfigParams {
            resolver: Arc::new(tls_config.resolver()),
            client_ca_path: None,
            require_client_cert: false,
            crl_paths: vec![],
            tls13_only: false,
        };

        let server_config = build_server_config(params).expect("build config");

        assert!(
            server_config.alpn_protocols.contains(&b"h2".to_vec()),
            "should support h2 ALPN"
        );
        assert!(
            server_config.alpn_protocols.contains(&b"http/1.1".to_vec()),
            "should support http/1.1 ALPN"
        );
    }

    #[test]
    fn no_weak_cipher_suites() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load config");

        let params = TlsConfigParams {
            resolver: Arc::new(tls_config.resolver()),
            client_ca_path: None,
            require_client_cert: false,
            crl_paths: vec![],
            tls13_only: false,
        };

        let server_config = build_server_config(params).expect("build config");

        let weak_cipher_names = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5"];

        for suite in &server_config.crypto_provider().cipher_suites {
            let name = format!("{:?}", suite.suite());
            for weak in &weak_cipher_names {
                assert!(
                    !name.contains(weak),
                    "cipher suite {name} contains weak algorithm {weak}"
                );
            }
        }
    }

    #[test]
    fn supports_tls12_and_tls13_cipher_suites() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load config");

        let params = TlsConfigParams {
            resolver: Arc::new(tls_config.resolver()),
            client_ca_path: None,
            require_client_cert: false,
            crl_paths: vec![],
            tls13_only: false,
        };

        let server_config = build_server_config(params).expect("build config");

        let suite_names: Vec<String> = server_config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| format!("{:?}", s.suite()))
            .collect();

        let has_tls13 = suite_names.iter().any(|n| n.contains("TLS13"));
        assert!(
            has_tls13,
            "should have TLS 1.3 cipher suites: {suite_names:?}"
        );

        let has_tls12 = suite_names.iter().any(|n| n.contains("TLS_ECDHE"));
        assert!(
            has_tls12,
            "should have TLS 1.2 cipher suites: {suite_names:?}"
        );
    }

    #[test]
    fn tls13_only_config_builds_successfully() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load config");

        let params = TlsConfigParams {
            resolver: Arc::new(tls_config.resolver()),
            client_ca_path: None,
            require_client_cert: false,
            crl_paths: vec![],
            tls13_only: true,
        };

        let server_config = build_server_config(params).expect("build tls13-only config");
        assert!(
            server_config.alpn_protocols.contains(&b"h2".to_vec()),
            "tls13-only must still advertise h2 ALPN"
        );
    }

    #[test]
    fn build_server_config_with_mtls() {
        let dir = TempDir::new().expect("tempdir");
        let (cert_path, key_path) = generate_test_certs(dir.path());
        let (ca_cert_path, _ca_key, _ca_cert) = generate_ca_cert(dir.path());
        let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load config");

        let params = TlsConfigParams {
            resolver: Arc::new(tls_config.resolver()),
            client_ca_path: Some(ca_cert_path),
            require_client_cert: true,
            crl_paths: vec![],
            tls13_only: false,
        };

        let result = build_server_config(params);
        assert!(result.is_ok(), "should build mTLS config: {result:?}");
    }

    #[test]
    fn tls_error_display() {
        let err = TlsError::NoCertificates {
            path: PathBuf::from("/tmp/test.pem"),
        };
        let display = format!("{err}");
        assert!(display.contains("no certificates"), "got: {display}");
        assert!(display.contains("/tmp/test.pem"), "got: {display}");

        let err2 = TlsError::InvalidPrivateKey {
            reason: "bad key".to_string(),
        };
        let display2 = format!("{err2}");
        assert!(display2.contains("invalid private key"), "got: {display2}");
    }

    #[test]
    fn concurrent_handshakes_never_miss_a_reload() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TempDir::new().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        let (pem_a, der_a) = self_signed_pem();
        let (pem_b, der_b) = self_signed_pem();
        fs::write(&cert_path, &pem_a.0).expect("write cert A");
        fs::write(&key_path, &pem_a.1).expect("write key A");

        let config = Arc::new(
            ReloadableTlsConfig::load(cert_path.clone(), key_path.clone()).expect("load A"),
        );
        let resolver = Arc::new(config.resolver());
        let stop = Arc::new(AtomicBool::new(false));
        let known = Arc::new([der_a.clone(), der_b.clone()]);

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let resolver = Arc::clone(&resolver);
                let stop = Arc::clone(&stop);
                let known = Arc::clone(&known);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let key = resolver.certified_key.load();
                        let der = key.cert[0].as_ref();
                        assert!(
                            known.iter().any(|k| k.as_slice() == der),
                            "handshake observed a certificate that was never written"
                        );
                    }
                })
            })
            .collect();

        for i in 0..40 {
            let pem = if i % 2 == 0 { &pem_a } else { &pem_b };
            fs::write(&cert_path, &pem.0).expect("write cert");
            fs::write(&key_path, &pem.1).expect("write key");
            config.reload().expect("reload");
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        let final_key = resolver.certified_key.load();
        assert_eq!(
            final_key.cert[0].as_ref(),
            der_b.as_slice(),
            "the last reload was lost"
        );
    }

    fn self_signed_pem() -> ((String, String), Vec<u8>) {
        let kp = rcgen::KeyPair::generate().expect("keygen");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let cert = params.self_signed(&kp).expect("sign");
        let der = cert.der().as_ref().to_vec();
        ((cert.pem(), kp.serialize_pem()), der)
    }
}
