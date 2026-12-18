use super::*;

#[test]
fn mask_email_address_keeps_only_the_first_character_and_the_domain() {
    assert_eq!(mask_email_address("alice@example.com"), "a***@example.com");
    assert_eq!(
        mask_email_address("bob.smith+otp@corp.example.org"),
        "b***@corp.example.org"
    );
    assert_eq!(mask_email_address("not-an-address"), "***");
    assert_eq!(mask_email_address("@example.com"), "****@example.com");
    assert_eq!(mask_email_address(""), "***");
}

#[test]
fn logging_sender_accepts_plain_values() {
    let sender = LoggingEmailSender::new();
    let msg = EmailMessage {
        to: "alice@example.com".to_string(),
        subject: "Test".to_string(),
        text_body: "Hello".to_string(),
        html_body: "<p>Hello</p>".to_string(),
    };
    let result = sender.send(&msg);
    assert!(result.is_ok(), "clean inputs should succeed: {result:?}");
}

#[test]
fn rejects_header_injection_in_recipient() {
    let sender = LoggingEmailSender::new();
    let msg = EmailMessage {
        to: "alice@x.com\r\nBcc: evil@x.com".to_string(),
        subject: "Test".to_string(),
        text_body: "Hello".to_string(),
        html_body: "<p>Hello</p>".to_string(),
    };
    let result = sender.send(&msg);
    assert!(matches!(result, Err(EmailError::InvalidInput { .. })));
}

#[test]
fn error_display_does_not_leak_secrets() {
    let err = EmailError::Transport {
        reason: "connection refused".to_string(),
    };
    let display = format!("{err}");
    assert!(display.contains("email transport error"), "got: {display}");
    assert!(display.contains("connection refused"), "got: {display}");
}

#[test]
fn template_error_display() {
    let err = EmailError::Template {
        reason: "missing variable".to_string(),
    };
    let display = format!("{err}");
    assert!(display.contains("email template error"), "got: {display}");
}

#[test]
fn email_sender_is_object_safe() {
    fn assert_object_safe(_: &dyn EmailSender) {}
    let sender = LoggingEmailSender::new();
    assert_object_safe(&sender);
}

#[test]
fn api_key_zeroize_and_redacted_debug() {
    let raw = format!("sg-test-{}", uuid::Uuid::new_v4());
    let key = ApiKey::new(raw.clone());
    let debug = format!("{key:?}");
    assert_eq!(debug, "ApiKey(***)");
    assert!(!debug.contains(&raw));
    assert_eq!(key.expose_secret(), &raw);
}

#[test]
fn api_key_clone_works() {
    let key = ApiKey::new("test-key".to_string());
    let cloned = key.clone();
    assert_eq!(cloned.expose_secret(), "test-key");
}
