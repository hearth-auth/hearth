use super::identity_error_to_response;
use crate::identity::IdentityError;
use crate::storage::StorageError;
use axum::http::StatusCode;
use axum::Json;

#[derive(Clone, Default)]
struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture mutex").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

fn map_capturing(err: &IdentityError) -> (StatusCode, serde_json::Value, String) {
    let writer = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_max_level(tracing::Level::ERROR)
        .with_ansi(false)
        .finish();
    let (status, Json(body)) =
        tracing::subscriber::with_default(subscriber, || identity_error_to_response(err));
    let bytes = writer.0.lock().expect("capture mutex").clone();
    (status, body, String::from_utf8_lossy(&bytes).into_owned())
}

#[test]
fn a_storage_error_500_logs_its_cause_but_not_in_the_body() {
    let err = IdentityError::Storage(Box::new(StorageError::Crypto {
        reason: "SST 000007.sst DEK unwrapping failed".to_string(),
    }));
    let (status, body, logs) = map_capturing(&err);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        logs.contains("ERROR") && logs.contains("DEK unwrapping failed"),
        "the cause of a 500 must be logged at ERROR: {logs:?}"
    );
    assert_eq!(
        body["error"].as_str(),
        Some("internal error"),
        "the body stays vague"
    );
    assert!(
        !body.to_string().contains("DEK"),
        "the cause must not reach the client: {body}"
    );
}

#[test]
fn an_audit_failure_500_logs_its_cause() {
    let err = IdentityError::AuditFailure {
        action: "user_deleted".to_string(),
        reason: "audit chain append refused".to_string(),
        change_is_done: true,
    };
    let (status, _, logs) = map_capturing(&err);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        logs.contains("audit chain append refused"),
        "the cause of a 500 must be logged: {logs:?}"
    );
}

#[test]
fn an_email_transport_500_is_logged_without_the_address() {
    let err = IdentityError::Internal {
        reason: format!(
            "email OTP delivery failed: {}",
            crate::identity::EmailError::Transport {
                reason: "550 5.1.1 <alice.smith+otp@example.com>: Recipient address \
                         rejected; auth token=tok_0123456789abcdefABCDEF0123456789"
                    .to_string(),
            }
        ),
    };
    let (status, _, logs) = map_capturing(&err);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        logs.contains("ERROR") && logs.contains("Recipient address rejected"),
        "the cause is still logged: {logs:?}"
    );
    assert!(
        logs.contains("Internal"),
        "the error kind is logged: {logs:?}"
    );
    for leaked in ["alice", "example.com", "tok_", "0123456789abcdef"] {
        assert!(
            !logs.contains(leaked),
            "the log must not carry {leaked:?}: {logs:?}"
        );
    }
}

#[test]
fn a_client_error_is_not_logged_as_an_error() {
    let (status, _, logs) = map_capturing(&IdentityError::InvalidClient);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        logs.is_empty(),
        "a 4xx is the client's problem, not an ERROR: {logs:?}"
    );
}
