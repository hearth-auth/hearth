use crate::core::LockUnpoisoned;
use std::sync::Mutex;

use super::EmailError;

pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub content_type: String,
}

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

pub trait HttpTransport: Send + Sync {
    fn post(&self, request: &HttpRequest) -> Result<HttpResponse, EmailError>;
}

pub struct UreqTransport;

const EMAIL_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const EMAIL_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn email_agent_config() -> ureq::config::Config {
    ureq::config::Config::builder()
        .timeout_connect(Some(EMAIL_CONNECT_TIMEOUT))
        .timeout_global(Some(EMAIL_REQUEST_TIMEOUT))
        .https_only(true)
        .max_redirects(crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS)
        .build()
}

impl HttpTransport for UreqTransport {
    fn post(&self, request: &HttpRequest) -> Result<HttpResponse, EmailError> {
        let do_request = || {
            let agent = ureq::Agent::new_with_config(email_agent_config());
            let mut req = agent
                .post(&request.url)
                .header("Content-Type", &request.content_type);

            for (name, value) in &request.headers {
                req = req.header(name.as_str(), value.as_str());
            }

            let response = req.send(&request.body).map_err(|e| EmailError::Transport {
                reason: format!("HTTP request failed: {e}"),
            })?;

            let status: u16 = response.status().into();
            let body =
                response
                    .into_body()
                    .read_to_string()
                    .map_err(|e| EmailError::Transport {
                        reason: format!("failed to read response body: {e}"),
                    })?;

            Ok(HttpResponse { status, body })
        };

        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(do_request)
            }
            _ => do_request(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub content_type: String,
}

pub struct StubHttpTransport {
    requests: Mutex<Vec<RecordedRequest>>,
    response_status: u16,
    response_body: String,
}

impl StubHttpTransport {
    pub fn success() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            response_status: 200,
            response_body: String::new(),
        }
    }

    pub fn error(status: u16, body: &str) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            response_status: status,
            response_body: body.to_string(),
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock_unpoisoned().clone()
    }
}

impl HttpTransport for StubHttpTransport {
    fn post(&self, request: &HttpRequest) -> Result<HttpResponse, EmailError> {
        let recorded = RecordedRequest {
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
            content_type: request.content_type.clone(),
        };
        self.requests.lock_unpoisoned().push(recorded);

        Ok(HttpResponse {
            status: self.response_status,
            body: self.response_body.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_records_requests() {
        let stub = StubHttpTransport::success();
        let req = HttpRequest {
            url: "https://api.example.com/send".to_string(),
            headers: vec![("Authorization".to_string(), "Bearer key".to_string())],
            body: b"hello".to_vec(),
            content_type: "application/json".to_string(),
        };

        let resp = stub.post(&req).expect("stub should succeed");
        assert_eq!(resp.status, 200);

        let recorded = stub.requests();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url, "https://api.example.com/send");
        assert_eq!(recorded[0].headers[0].0, "Authorization");
        assert_eq!(recorded[0].body, b"hello");
    }

    #[test]
    fn email_agent_config_bounds_timeouts_and_caps_redirects() {
        let config = email_agent_config();
        let timeouts = config.timeouts();
        assert_eq!(
            timeouts.connect,
            Some(EMAIL_CONNECT_TIMEOUT),
            "email provider egress must bound connect time"
        );
        assert_eq!(
            timeouts.global,
            Some(EMAIL_REQUEST_TIMEOUT),
            "email provider egress must bound total request time"
        );
        assert!(
            config.https_only(),
            "every email provider endpoint is https; plaintext must be refused"
        );
        assert_eq!(
            config.max_redirects(),
            crate::webhook::ssrf::MAX_WEBHOOK_REDIRECTS,
            "email provider egress must use the shared redirect cap"
        );
    }

    #[test]
    fn ureq_transport_applies_its_config_to_every_send() {
        let req = HttpRequest {
            url: "http://127.0.0.1:1/v3/mail/send".to_string(),
            headers: vec![],
            body: b"{}".to_vec(),
            content_type: "application/json".to_string(),
        };
        let msg = match UreqTransport.post(&req) {
            Ok(_) => panic!("a plaintext provider URL must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(
            msg.contains("configured for https only"),
            "post() must use the hardened agent config; got: {msg}"
        );
    }

    #[test]
    fn stub_returns_error_response() {
        let stub = StubHttpTransport::error(403, "forbidden");
        let req = HttpRequest {
            url: "https://api.example.com/send".to_string(),
            headers: vec![],
            body: vec![],
            content_type: "application/json".to_string(),
        };

        let resp = stub.post(&req).expect("stub should return response");
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, "forbidden");
    }
}
