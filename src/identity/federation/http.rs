use std::io::Read;
use std::sync::Mutex;

use crate::identity::IdentityError;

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

pub struct UreqFederationTransport;

const FED_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_FED_RESPONSE_BYTES: u64 = 1024 * 1024;
const FED_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn federation_agent_config() -> ureq::config::Config {
    ureq::config::Config::builder()
        .timeout_connect(Some(FED_CONNECT_TIMEOUT))
        .timeout_global(Some(FED_REQUEST_TIMEOUT))
        .https_only(true)
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build()
}

impl FederationHttpTransport for UreqFederationTransport {
    fn send(&self, request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError> {
        crate::webhook::ssrf::check_webhook_url(&request.url).map_err(|e| {
            IdentityError::FederationUpstreamError {
                provider: "transport".to_string(),
                reason: format!("SSRF guard blocked federation upstream fetch: {e}"),
            }
        })?;

        send_with(
            &crate::webhook::ssrf::ssrf_agent(federation_agent_config()),
            request,
        )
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
        self.stubs.lock().expect("lock").push(StubResponse {
            method,
            url: url.into(),
            status,
            body: body.into(),
        });
    }

    pub fn recorded(&self) -> Vec<FedHttpRequest> {
        self.recorded.lock().expect("lock").clone()
    }
}

impl Default for StubFederationTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl FederationHttpTransport for StubFederationTransport {
    fn send(&self, request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError> {
        self.recorded.lock().expect("lock").push(request.clone());
        let stubs = self.stubs.lock().expect("lock");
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

    fn answer_from_a_local_server(head: &'static str, body: Vec<u8>) -> Result<usize, String> {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).expect("request");
            let head = format!(
                "HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).expect("head");
            let _ = socket.write_all(&body);
        });
        let agent = ureq::Agent::new_with_config(
            ureq::config::Config::builder()
                .proxy(None)
                .timeout_global(Some(FED_REQUEST_TIMEOUT))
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
    fn an_answer_is_limited_by_its_unpacked_size() {
        use std::io::Write;
        let limit = usize::try_from(MAX_FED_RESPONSE_BYTES).expect("limit");
        assert_eq!(answer_from_a_local_server("", vec![b'x'; limit]), Ok(limit));
        let refusal = answer_from_a_local_server("", vec![b'x'; limit + 1]).expect_err("too large");
        assert!(refusal.contains("larger than 1 MiB"), "{refusal}");

        let packed = |size: usize| {
            let mut gzip =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gzip.write_all(&vec![b'x'; size]).expect("pack");
            gzip.finish().expect("pack")
        };
        let gzip = "Content-Encoding: gzip\r\n";
        assert_eq!(answer_from_a_local_server(gzip, packed(limit)), Ok(limit));
        let refusal =
            answer_from_a_local_server(gzip, packed(20 * limit)).expect_err("too large unpacked");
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
            UreqFederationTransport.send(&FedHttpRequest {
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
        let config = federation_agent_config();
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
