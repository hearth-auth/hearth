use std::io::Read;
use std::sync::Mutex;

use crate::core::LockUnpoisoned;
use crate::identity::federation::types::IdpKind;
use crate::identity::IdentityError;
use crate::webhook::OutboundPolicy;

#[derive(Debug, Clone)]
pub struct FedHttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FedHttpResponse {
    pub status: u16,
    pub body: String,
}

pub trait FederationHttpTransport: Send + Sync {
    fn send(&self, request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError>;
}

pub struct UreqFederationTransport {
    policy: &'static OutboundPolicy,
}

impl UreqFederationTransport {
    #[must_use]
    pub fn to_providers() -> Self {
        Self {
            policy: OutboundPolicy::of_login_providers(),
        }
    }

    #[must_use]
    pub fn to_public_hosts() -> Self {
        Self {
            policy: OutboundPolicy::public_only(),
        }
    }
}

const MAX_SHOWN_CHARS: usize = 300;

pub(super) fn shown(text: &str) -> String {
    let readable = |c: &char| c.is_ascii_graphic() || *c == ' ' || c.is_alphanumeric();
    let kept: String = text
        .chars()
        .filter(readable)
        .take(MAX_SHOWN_CHARS)
        .collect();
    crate::telemetry::log_text::sanitize_log_text(&kept)
}

pub(crate) fn provider_text(error: &str, description: Option<&str>) -> String {
    let mut text = shown(error);
    if let Some(description) = description.filter(|d| !d.is_empty()) {
        text = format!("{text}: {}", shown(description));
    }
    crate::telemetry::log_text::sanitize_log_text(&text)
}

#[derive(serde::Deserialize)]
struct ProviderError {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

pub(super) fn request_json<T: serde::de::DeserializeOwned>(
    http: &dyn FederationHttpTransport,
    kind: IdpKind,
    endpoint: &str,
    request: &FedHttpRequest,
) -> Result<T, IdentityError> {
    let answer = http.send(request)?;
    let status = answer.status;
    let reason = match serde_json::from_str::<ProviderError>(&answer.body) {
        Ok(said) => {
            let said = provider_text(&said.error, said.error_description.as_deref());
            format!("{endpoint} answered {status}: {said}")
        }
        Err(_) if !(200..300).contains(&status) => format!("{endpoint} answered {status}"),
        Err(_) => match serde_json::from_str(&answer.body) {
            Ok(parsed) => return Ok(parsed),
            Err(e) if e.to_string().starts_with("missing field") => {
                format!("{endpoint} answered {status}: {e}")
            }
            Err(_) => format!("{endpoint} answered {status} with a body that is not as expected"),
        },
    };
    Err(IdentityError::FederationUpstreamError {
        provider: kind.label().to_string(),
        reason,
    })
}

pub(super) fn get(url: &str) -> FedHttpRequest {
    FedHttpRequest {
        method: "GET",
        url: url.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
        content_type: None,
    }
}

pub(super) fn post_form(url: &str, form: String) -> FedHttpRequest {
    FedHttpRequest {
        method: "POST",
        body: form.into_bytes(),
        content_type: Some("application/x-www-form-urlencoded".to_string()),
        ..get(url)
    }
}

pub(super) fn bearer(access_token: &str) -> (String, String) {
    (
        "Authorization".to_string(),
        format!("Bearer {access_token}"),
    )
}

const FED_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_FED_RESPONSE_BYTES: u64 = 1024 * 1024;
const FED_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn federation_agent_config() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    crate::webhook::outbound::config(FED_CONNECT_TIMEOUT, FED_REQUEST_TIMEOUT)
        .https_only(true)
        .http_status_as_error(false)
}

impl FederationHttpTransport for UreqFederationTransport {
    fn send(&self, request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError> {
        self.policy.check_url(&request.url).map_err(|e| {
            IdentityError::FederationUpstreamError {
                provider: "transport".to_string(),
                reason: format!("SSRF guard blocked federation upstream fetch: {e}"),
            }
        })?;

        send_with(&self.policy.agent(federation_agent_config()), request)
    }
}

fn send_with(
    agent: &ureq::Agent,
    request: &FedHttpRequest,
) -> Result<FedHttpResponse, IdentityError> {
    let response = match request.method {
        "GET" => {
            let mut req = agent.get(&request.url);
            for (name, value) in &request.headers {
                req = req.header(name.as_str(), value.as_str());
            }
            req.call()
                .map_err(|e| IdentityError::FederationUpstreamError {
                    provider: "transport".to_string(),
                    reason: format!("HTTP request failed: {e}"),
                })?
        }
        "POST" => {
            let mut req = agent.post(&request.url);
            for (name, value) in &request.headers {
                req = req.header(name.as_str(), value.as_str());
            }
            if let Some(ct) = &request.content_type {
                req = req.header("Content-Type", ct.as_str());
            }
            req.send(&request.body)
                .map_err(|e| IdentityError::FederationUpstreamError {
                    provider: "transport".to_string(),
                    reason: format!("HTTP request failed: {e}"),
                })?
        }
        other => {
            return Err(IdentityError::FederationUpstreamError {
                provider: "transport".to_string(),
                reason: format!("unsupported HTTP method: {other}"),
            });
        }
    };

    let status: u16 = response.status().into();
    let refused = |reason: String| IdentityError::FederationUpstreamError {
        provider: "transport".to_string(),
        reason,
    };
    let mut body = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_FED_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| refused(format!("failed to read response body: {e}")))?;
    if body.len() as u64 > MAX_FED_RESPONSE_BYTES {
        return Err(refused("the response is larger than 1 MiB".to_string()));
    }
    let body = String::from_utf8_lossy(&body).into_owned();

    Ok(FedHttpResponse { status, body })
}

#[derive(Debug, Clone)]
pub struct StubResponse {
    pub method: &'static str,
    pub url: String,
    pub status: u16,
    pub body: String,
}

pub struct StubFederationTransport {
    stubs: Mutex<Vec<StubResponse>>,
    recorded: Mutex<Vec<FedHttpRequest>>,
}

impl StubFederationTransport {
    pub fn new() -> Self {
        Self {
            stubs: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn stub(
        &self,
        method: &'static str,
        url: impl Into<String>,
        status: u16,
        body: impl Into<String>,
    ) {
        self.stubs.lock_unpoisoned().push(StubResponse {
            method,
            url: url.into(),
            status,
            body: body.into(),
        });
    }

    pub fn recorded(&self) -> Vec<FedHttpRequest> {
        self.recorded.lock_unpoisoned().clone()
    }
}

impl Default for StubFederationTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl FederationHttpTransport for StubFederationTransport {
    fn send(&self, request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError> {
        self.recorded.lock_unpoisoned().push(request.clone());
        let stubs = self.stubs.lock_unpoisoned();
        for s in stubs.iter().rev() {
            if s.method == request.method && s.url == request.url {
                return Ok(FedHttpResponse {
                    status: s.status,
                    body: s.body.clone(),
                });
            }
        }
        Ok(FedHttpResponse {
            status: 501,
            body: format!(
                "StubFederationTransport: no stub registered for {} {}",
                request.method, request.url
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer_from_a_local_server(body: Vec<u8>) -> Result<usize, String> {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).expect("request");
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            socket.write_all(head.as_bytes()).expect("head");
            let _ = socket.write_all(&body);
        });
        let agent = crate::webhook::outbound::agent_for_one_call(
            crate::webhook::outbound::config(FED_REQUEST_TIMEOUT, FED_REQUEST_TIMEOUT)
                .proxy(None)
                .build(),
        );
        let request = FedHttpRequest {
            method: "GET",
            url,
            headers: vec![],
            body: vec![],
            content_type: None,
        };
        let answer = send_with(&agent, &request);
        server.join().expect("server");
        answer.map(|r| r.body.len()).map_err(|e| e.to_string())
    }

    #[test]
    fn an_answer_over_the_limit_is_refused() {
        let limit = usize::try_from(MAX_FED_RESPONSE_BYTES).expect("limit");
        assert_eq!(answer_from_a_local_server(vec![b'x'; limit]), Ok(limit));
        let refusal = answer_from_a_local_server(vec![b'x'; limit + 1]).expect_err("too large");
        assert!(refusal.contains("larger than 1 MiB"), "{refusal}");
    }

    #[test]
    fn stub_records_requests_and_returns_matching_response() {
        let stub = StubFederationTransport::new();
        stub.stub("GET", "https://idp.example/jwks", 200, r#"{"keys":[]}"#);

        let req = FedHttpRequest {
            method: "GET",
            url: "https://idp.example/jwks".to_string(),
            headers: vec![],
            body: vec![],
            content_type: None,
        };
        let resp = stub.send(&req).expect("stub should succeed");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, r#"{"keys":[]}"#);

        let recorded = stub.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url, "https://idp.example/jwks");
        assert_eq!(recorded[0].method, "GET");
    }

    #[test]
    fn stub_returns_501_for_unmatched_requests() {
        let stub = StubFederationTransport::new();
        let req = FedHttpRequest {
            method: "GET",
            url: "https://missing.example/".to_string(),
            headers: vec![],
            body: vec![],
            content_type: None,
        };
        let resp = stub
            .send(&req)
            .expect("stub should still return a response");
        assert_eq!(resp.status, 501);
        assert!(resp.body.contains("no stub registered"));
    }

    #[test]
    fn stub_matches_on_method_and_url_tuple() {
        let stub = StubFederationTransport::new();
        stub.stub("POST", "https://idp.example/token", 200, "post-body");
        stub.stub("GET", "https://idp.example/token", 200, "get-body");

        let post = FedHttpRequest {
            method: "POST",
            url: "https://idp.example/token".to_string(),
            headers: vec![],
            body: vec![],
            content_type: Some("application/x-www-form-urlencoded".to_string()),
        };
        let get = FedHttpRequest {
            method: "GET",
            url: "https://idp.example/token".to_string(),
            headers: vec![],
            body: vec![],
            content_type: None,
        };
        assert_eq!(stub.send(&post).expect("ok").body, "post-body");
        assert_eq!(stub.send(&get).expect("ok").body, "get-body");
    }

    #[test]
    fn transport_trait_is_object_safe() {
        fn assert_object_safe(_: &dyn FederationHttpTransport) {}
        let stub = StubFederationTransport::new();
        assert_object_safe(&stub);
    }

    #[tokio::test]
    async fn ureq_transport_send_is_sync_callable_from_spawn_blocking() {
        let result = tokio::task::spawn_blocking(|| {
            UreqFederationTransport::to_public_hosts().send(&FedHttpRequest {
                method: "GET",
                url: "http://127.0.0.1:1".to_string(),
                headers: vec![],
                body: vec![],
                content_type: None,
            })
        })
        .await
        .expect("spawn_blocking completed — transport is sync and panic-free");
        assert!(result.is_err(), "port 1 should refuse the connection");
    }

    #[test]
    fn federation_agent_config_caps_redirects_and_sets_timeouts() {
        let config = federation_agent_config().build();
        assert_eq!(
            config.max_redirects(),
            crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS,
            "federation egress must use the shared redirect cap"
        );
        let timeouts = config.timeouts();
        assert_eq!(
            timeouts.connect,
            Some(FED_CONNECT_TIMEOUT),
            "federation egress must bound connect time"
        );
        assert_eq!(
            timeouts.global,
            Some(FED_REQUEST_TIMEOUT),
            "federation egress must bound total request time"
        );
        assert!(
            config.https_only(),
            "federation egress must refuse plaintext"
        );
    }
}
