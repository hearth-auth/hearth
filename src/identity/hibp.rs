use std::sync::Arc;
use std::time::Duration;

use ring::digest;
use thiserror::Error;

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum HibpError {
    #[error("HIBP API unreachable: {reason}")]
    Unreachable { reason: String },
}

pub trait HibpTransport: Send + Sync {
    fn get_range(
        &self,
        prefix: &str,
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<String, HibpError>;
}

fn hibp_agent_config(timeout: Duration) -> ureq::config::Config {
    ureq::config::Config::builder()
        .timeout_global(Some(timeout))
        .https_only(true)
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build()
}

#[cfg(not(test))]
pub(crate) struct UreqHibpTransport;

#[cfg(not(test))]
impl HibpTransport for UreqHibpTransport {
    fn get_range(
        &self,
        prefix: &str,
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<String, HibpError> {
        let url = format!(
            "https://api.pwnedpasswords.com/range/{}",
            prefix.to_uppercase()
        );

        let do_request = || -> Result<String, HibpError> {
            let agent = ureq::Agent::new_with_config(hibp_agent_config(timeout));
            let mut req = agent.get(&url).header("Add-Padding", "true");
            if let Some(key) = api_key {
                if !key.is_empty() {
                    req = req.header("hibp-api-key", key);
                }
            }
            let resp = req.call().map_err(|e| HibpError::Unreachable {
                reason: e.to_string(),
            })?;

            let status: u16 = resp.status().into();
            if status != 200 {
                return Err(HibpError::Unreachable {
                    reason: format!("HTTP {status}"),
                });
            }

            resp.into_body()
                .read_to_string()
                .map_err(|e| HibpError::Unreachable {
                    reason: e.to_string(),
                })
        };

        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(do_request)
            }
            _ => do_request(),
        }
    }
}

#[cfg(test)]
pub(crate) struct NoOpHibpTransport;

#[cfg(test)]
impl HibpTransport for NoOpHibpTransport {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: Duration,
    ) -> Result<String, HibpError> {
        Ok(String::new())
    }
}

pub struct HibpClient {
    transport: Arc<dyn HibpTransport>,
}

impl Default for HibpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HibpClient {
    pub fn new() -> Self {
        #[cfg(not(test))]
        {
            Self {
                transport: Arc::new(UreqHibpTransport),
            }
        }
        #[cfg(test)]
        {
            Self {
                transport: Arc::new(NoOpHibpTransport),
            }
        }
    }

    pub fn with_transport(transport: Arc<dyn HibpTransport>) -> Self {
        Self { transport }
    }

    pub fn is_pwned(
        &self,
        password: &[u8],
        api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<bool, HibpError> {
        let (prefix, suffix) = sha1_prefix_suffix(password);
        let body = self.transport.get_range(&prefix, api_key, timeout)?;
        Ok(response_contains_suffix(&body, &suffix))
    }
}

pub(crate) fn sha1_prefix_suffix(data: &[u8]) -> (String, String) {
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let hex = hex::encode(hash.as_ref()).to_uppercase();
    let prefix = hex[..5].to_string();
    let suffix = hex[5..].to_string();
    (prefix, suffix)
}

fn response_contains_suffix(body: &str, suffix: &str) -> bool {
    for line in body.lines() {
        if let Some((candidate, _count)) = line.split_once(':') {
            if candidate.trim().eq_ignore_ascii_case(suffix) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod egress_bound_tests {
    use super::*;

    #[test]
    fn a_lookup_ends_within_the_configured_timeout() {
        let timeout = Duration::from_millis(1234);
        let config = hibp_agent_config(timeout);
        assert_eq!(config.timeouts().global, Some(timeout));
        assert!(
            config.https_only(),
            "the HIBP URL is a compile-time https constant; plaintext must be refused"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(3);

    #[test]
    fn sha1_prefix_suffix_known_vector() {
        let (prefix, suffix) = sha1_prefix_suffix(b"password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn sha1_prefix_length_is_five() {
        let (prefix, _) = sha1_prefix_suffix(b"hunter2");
        assert_eq!(prefix.len(), 5);
    }

    #[test]
    fn sha1_suffix_length_is_35() {
        let (_, suffix) = sha1_prefix_suffix(b"some-unique-passphrase");
        assert_eq!(suffix.len(), 35);
    }

    #[test]
    fn sha1_output_is_uppercase_hex() {
        let (prefix, suffix) = sha1_prefix_suffix(b"abc");
        let full = format!("{prefix}{suffix}");
        assert!(full
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[test]
    fn response_contains_suffix_found() {
        let body =
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:12345\nABCDE00000000000000000000000000000:1";
        assert!(response_contains_suffix(
            body,
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        ));
    }

    #[test]
    fn response_contains_suffix_not_found() {
        let body = "ABCDE00000000000000000000000000000:1\nFFFFF00000000000000000000000000000:2";
        assert!(!response_contains_suffix(
            body,
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        ));
    }

    #[test]
    fn response_contains_suffix_case_insensitive() {
        let body = "1e4c9b93f3f0682250b6cf8331b7ee68fd8:1";
        assert!(response_contains_suffix(
            body,
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        ));
    }

    struct StubTransport {
        body: &'static str,
    }

    impl HibpTransport for StubTransport {
        fn get_range(
            &self,
            _prefix: &str,
            _api_key: Option<&str>,
            _timeout: Duration,
        ) -> Result<String, HibpError> {
            Ok(self.body.to_string())
        }
    }

    struct FailingTransport;

    impl HibpTransport for FailingTransport {
        fn get_range(
            &self,
            _prefix: &str,
            _api_key: Option<&str>,
            _timeout: Duration,
        ) -> Result<String, HibpError> {
            Err(HibpError::Unreachable {
                reason: "simulated timeout".to_string(),
            })
        }
    }

    #[test]
    fn is_pwned_returns_true_when_suffix_in_body() {
        let client = HibpClient::with_transport(Arc::new(StubTransport {
            body: "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824",
        }));
        assert!(client
            .is_pwned(b"password", None, LIMIT)
            .expect("is_pwned should succeed"));
    }

    #[test]
    fn is_pwned_returns_false_when_suffix_absent() {
        let client = HibpClient::with_transport(Arc::new(StubTransport {
            body: "ABCDE00000000000000000000000000000:1",
        }));
        assert!(!client
            .is_pwned(b"password", None, LIMIT)
            .expect("is_pwned should succeed"));
    }

    #[test]
    fn is_pwned_propagates_unreachable_error() {
        let client = HibpClient::with_transport(Arc::new(FailingTransport));
        assert!(matches!(
            client.is_pwned(b"any-password", None, LIMIT),
            Err(HibpError::Unreachable { .. })
        ));
    }

    #[test]
    fn is_pwned_only_sends_5_char_prefix() {
        struct PrefixCapture(std::sync::Mutex<String>);
        impl HibpTransport for PrefixCapture {
            fn get_range(
                &self,
                prefix: &str,
                _api_key: Option<&str>,
                _timeout: Duration,
            ) -> Result<String, HibpError> {
                *self.0.lock().expect("mutex should not be poisoned") = prefix.to_string();
                Ok(String::new())
            }
        }
        let captured = Arc::new(PrefixCapture(std::sync::Mutex::new(String::new())));
        let client = HibpClient::with_transport(Arc::clone(&captured) as Arc<dyn HibpTransport>);
        let test_input = b"k_anon_prefix_length_fixture";
        let _ = client.is_pwned(test_input, None, LIMIT);
        assert_eq!(
            captured
                .0
                .lock()
                .expect("mutex should not be poisoned")
                .len(),
            5
        );
    }
}
