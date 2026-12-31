use std::sync::OnceLock;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use ureq::config::ConfigBuilder;
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::typestate::AgentScope;

use crate::core::IpRange;

use super::error::WebhookError;
use super::ssrf;

const NAMEABLE_NETWORKS: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

#[derive(Debug)]
pub struct OutboundPolicy {
    networks: Vec<IpRange>,
    roots: RootCerts,
}

static PUBLIC_ONLY: OutboundPolicy = OutboundPolicy {
    networks: Vec::new(),
    roots: RootCerts::WebPki,
};
static INSTALLED: OnceLock<OutboundPolicy> = OnceLock::new();

impl OutboundPolicy {
    pub fn new(networks: &[String], company_ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let networks = networks
            .iter()
            .map(|network| private_network(network))
            .collect::<Result<_, _>>()?;
        let roots = company_ca_pem.map_or(Ok(RootCerts::WebPki), roots_with)?;
        Ok(Self { networks, roots })
    }

    #[must_use]
    pub fn public_only() -> &'static Self {
        &PUBLIC_ONLY
    }

    #[must_use]
    pub fn of_login_providers() -> &'static Self {
        INSTALLED.get().unwrap_or(&PUBLIC_ONLY)
    }

    pub fn install(self) {
        if INSTALLED.set(self).is_err() {
            tracing::warn!("the outbound policy is already set; the first one stays");
        }
    }

    #[must_use]
    pub fn allows(&self, ip: std::net::IpAddr) -> bool {
        !ssrf::is_ssrf_blocked(ip) || ssrf::is_named(ip, &self.networks)
    }

    pub fn check_url(&self, url: &str) -> Result<(), WebhookError> {
        ssrf::check_url(url, self)
    }

    #[must_use]
    pub fn agent(&'static self, config: ConfigBuilder<AgentScope>) -> ureq::Agent {
        let tls = TlsConfig::builder().root_certs(self.roots.clone()).build();
        let config = config.https_only(true).tls_config(tls).build();
        ssrf::agent(config, self)
    }
}

fn private_network(text: &str) -> Result<IpRange, String> {
    let network: IpRange = text.parse().map_err(|e| format!("\"{text}\" {e}"))?;
    let inside = NAMEABLE_NETWORKS
        .iter()
        .filter_map(|outer| outer.parse::<IpRange>().ok())
        .any(|outer| {
            outer.contains(network.network()) && outer.prefix_len() <= network.prefix_len()
        });
    if inside {
        Ok(network)
    } else {
        Err(format!(
            "\"{text}\" is not inside a private network ({}); public addresses need no entry, and \
             loopback and link-local addresses cannot be allowed",
            NAMEABLE_NETWORKS.join(", ")
        ))
    }
}

fn roots_with(company_ca_pem: &[u8]) -> Result<RootCerts, String> {
    let company = CertificateDer::pem_slice_iter(company_ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("the file is not readable as PEM: {e}"))?;
    if company.is_empty() {
        return Err("the file holds no certificate in PEM form".to_string());
    }
    let mut store = rustls::RootCertStore::empty();
    for certificate in &company {
        store
            .add(certificate.clone())
            .map_err(|e| format!("a certificate of the file cannot be used as a CA: {e}"))?;
    }
    let certificates: Vec<_> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .chain(&company)
        .map(|certificate| Certificate::from_der(certificate).to_owned())
        .collect();
    Ok(RootCerts::new_with_certs(&certificates))
}

#[cfg(test)]
mod tests;
