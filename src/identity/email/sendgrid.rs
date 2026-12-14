use serde::Serialize;

use super::http::{HttpRequest, HttpTransport};
use super::{reject_crlf, ApiKey, EmailError, EmailMessage, EmailSender};

const SENDGRID_API_URL: &str = "https://api.sendgrid.com/v3/mail/send";

pub struct SendgridEmailSender<H: HttpTransport> {
    transport: H,
    api_key: ApiKey,
    from: String,
}

impl<H: HttpTransport> SendgridEmailSender<H> {
    pub fn new(transport: H, api_key: ApiKey, from: String) -> Self {
        Self {
            transport,
            api_key,
            from,
        }
    }
}

impl<H: HttpTransport> std::fmt::Debug for SendgridEmailSender<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendgridEmailSender")
            .field("from", &self.from)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct SendgridPayload<'a> {
    content: [Content<'a>; 2],
    from: Address<'a>,
    personalizations: [Personalization<'a>; 1],
    subject: &'a str,
}

#[derive(Serialize)]
struct Content<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    value: &'a str,
}

#[derive(Serialize)]
struct Personalization<'a> {
    to: [Address<'a>; 1],
}

#[derive(Serialize)]
struct Address<'a> {
    email: &'a str,
}

impl<H: HttpTransport> EmailSender for SendgridEmailSender<H> {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        reject_crlf("recipient", &message.to)?;

        let payload = SendgridPayload {
            content: [
                Content {
                    kind: "text/plain",
                    value: &message.text_body,
                },
                Content {
                    kind: "text/html",
                    value: &message.html_body,
                },
            ],
            from: Address { email: &self.from },
            personalizations: [Personalization {
                to: [Address { email: &message.to }],
            }],
            subject: &message.subject,
        };

        let body = serde_json::to_vec(&payload).map_err(|e| EmailError::InvalidInput {
            reason: format!("failed to serialize SendGrid payload: {e}"),
        })?;

        let request = HttpRequest {
            url: SENDGRID_API_URL.to_string(),
            headers: vec![(
                "Authorization".to_string(),
                format!("Bearer {}", self.api_key.expose_secret()),
            )],
            body,
            content_type: "application/json".to_string(),
        };

        let response = self.transport.post(&request)?;

        if response.status >= 400 {
            return Err(EmailError::Transport {
                reason: format!(
                    "SendGrid API returned HTTP {}: {}",
                    response.status,
                    truncate_body(&response.body)
                ),
            });
        }

        tracing::info!(
            recipient = %super::mask_email_address(&message.to),
            subject = %message.subject,
            "email.send: delivered via SendGrid"
        );
        Ok(())
    }
}

fn truncate_body(body: &str) -> &str {
    if body.len() <= 200 {
        return body;
    }
    let mut end = 200;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::identity::email::http::StubHttpTransport;

    #[test]
    fn truncate_body_does_not_panic_on_a_multibyte_boundary() {
        let body = format!("{}\u{20ac}tail", "a".repeat(199));
        assert!(
            !body.is_char_boundary(200),
            "fixture must straddle byte 200"
        );
        assert_eq!(truncate_body(&body), "a".repeat(199));
    }

    fn test_sender(stub: StubHttpTransport) -> SendgridEmailSender<StubHttpTransport> {
        SendgridEmailSender::new(
            stub,
            ApiKey::new("SG.test-api-key".to_string()),
            "auth@example.com".to_string(),
        )
    }

    fn test_message() -> EmailMessage {
        EmailMessage {
            to: "alice@example.com".to_string(),
            subject: "Verify your account".to_string(),
            text_body: "Click here".to_string(),
            html_body: "<p>Click here</p>".to_string(),
        }
    }

    #[test]
    fn the_payload_bytes_match_the_provider_json_written_by_hand() {
        let stub = StubHttpTransport::success();
        let sender = test_sender(stub);
        let message = test_message();
        sender.send(&message).expect("send should succeed");

        let expected = serde_json::json!({
            "personalizations": [{ "to": [{ "email": message.to }] }],
            "from": { "email": "auth@example.com" },
            "subject": message.subject,
            "content": [
                { "type": "text/plain", "value": message.text_body },
                { "type": "text/html", "value": message.html_body }
            ]
        });
        let requests = sender.transport.requests();
        assert_eq!(
            String::from_utf8(requests[0].body.clone()).expect("utf8"),
            expected.to_string()
        );
    }

    #[test]
    fn sends_correct_json_payload() {
        let stub = StubHttpTransport::success();
        let sender = test_sender(stub);
        sender.send(&test_message()).expect("send should succeed");

        let requests = sender.transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, SENDGRID_API_URL);
        assert_eq!(requests[0].content_type, "application/json");

        let payload: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("valid JSON");
        assert_eq!(
            payload["personalizations"][0]["to"][0]["email"],
            "alice@example.com"
        );
        assert_eq!(payload["from"]["email"], "auth@example.com");
        assert_eq!(payload["subject"], "Verify your account");
        assert_eq!(payload["content"][0]["type"], "text/plain");
        assert_eq!(payload["content"][1]["type"], "text/html");
    }

    #[test]
    fn sends_bearer_auth_header() {
        let stub = StubHttpTransport::success();
        let sender = test_sender(stub);
        sender.send(&test_message()).expect("send");

        let requests = sender.transport.requests();
        let auth = requests[0]
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .expect("auth header present");
        assert_eq!(auth.1, "Bearer SG.test-api-key");
    }

    #[test]
    fn maps_non_2xx_to_error() {
        let stub = StubHttpTransport::error(403, "forbidden");
        let sender = test_sender(stub);
        let err = sender.send(&test_message()).expect_err("should fail");

        match err {
            EmailError::Transport { reason } => {
                assert!(reason.contains("403"), "got: {reason}");
                assert!(reason.contains("forbidden"), "got: {reason}");
            }
            other => panic!("expected Transport, got {other:?}"),
        }
    }

    #[test]
    fn debug_does_not_leak_api_key() {
        let stub = StubHttpTransport::success();
        let sender = test_sender(stub);
        let debug = format!("{sender:?}");
        assert!(!debug.contains("SG.test-api-key"), "debug: {debug}");
        assert!(debug.contains("ApiKey(***)"), "debug: {debug}");
    }

    #[test]
    fn rejects_crlf_in_recipient() {
        let stub = StubHttpTransport::success();
        let sender = test_sender(stub);
        let mut msg = test_message();
        msg.to = "bad@x.com\r\nBcc: evil@x.com".to_string();
        let result = sender.send(&msg);
        assert!(matches!(result, Err(EmailError::InvalidInput { .. })));
    }
}
