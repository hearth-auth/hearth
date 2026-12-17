use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::core::{Clock, Timestamp};

use super::{reject_crlf, EmailError, EmailMessage, EmailSender};

pub const INBOX_CAP: usize = 50;

#[derive(Debug, Clone)]
pub struct CapturedEmail {
    pub id: uuid::Uuid,
    pub received_at: Timestamp,
    pub to: String,
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
}

impl CapturedEmail {
    pub fn received_at_display(&self) -> String {
        use time::format_description::well_known::Rfc3339;
        let nanos = i128::from(self.received_at.as_micros()) * 1000;
        time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .ok()
            .and_then(|dt| dt.format(&Rfc3339).ok())
            .unwrap_or_else(|| self.received_at.as_micros().to_string())
    }
}

pub struct MailcatcherState {
    pub inbox: Mutex<VecDeque<CapturedEmail>>,
    pub password: String,
    pub hmac_key: [u8; 32],
}

impl MailcatcherState {
    pub fn new(password: String) -> Self {
        let hmac_key = derive_hmac_key(&password);
        Self {
            inbox: Mutex::new(VecDeque::with_capacity(INBOX_CAP)),
            password,
            hmac_key,
        }
    }

    pub fn session_cookie_value(&self) -> String {
        make_session_token(&self.hmac_key)
    }

    pub fn verify_cookie(&self, candidate: &str) -> bool {
        let expected = self.session_cookie_value();
        ct_eq(expected.as_bytes(), candidate.as_bytes())
    }

    pub fn verify_password(&self, candidate: &str) -> bool {
        ct_eq(self.password.as_bytes(), candidate.as_bytes())
    }
}

impl std::fmt::Debug for MailcatcherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailcatcherState")
            .field("inbox_len", &self.inbox.lock().map_or(0, |g| g.len()))
            .field("hmac_key", &"[redacted]")
            .field("password", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct MailcatcherSender {
    state: Arc<MailcatcherState>,
    clock: Arc<dyn Clock>,
}

impl MailcatcherSender {
    pub fn new(state: Arc<MailcatcherState>, clock: Arc<dyn Clock>) -> Self {
        Self { state, clock }
    }

    pub fn state(&self) -> &Arc<MailcatcherState> {
        &self.state
    }
}

impl EmailSender for MailcatcherSender {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        reject_crlf("recipient", &message.to)?;

        let email = CapturedEmail {
            id: uuid::Uuid::new_v4(),
            received_at: self.clock.now(),
            to: message.to.clone(),
            subject: message.subject.clone(),
            html_body: message.html_body.clone(),
            text_body: message.text_body.clone(),
        };

        let mut inbox = self
            .state
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inbox.len() >= INBOX_CAP {
            inbox.pop_front();
        }
        inbox.push_back(email);
        Ok(())
    }
}

pub fn derive_hmac_key(password: &str) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"hearth-mcauth-v1");
    h.update(password.as_bytes());
    h.finalize().into()
}

fn make_session_token(hmac_key: &[u8; 32]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(hmac_key).expect("HMAC accepts any key length");
    mac.update(b"hearth-mcauth-session-v1");
    hex_encode(&mac.finalize().into_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub fn generate_password() -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut bytes).expect("ring CSPRNG unavailable");
    bytes
        .iter()
        .map(|&b| CHARSET[usize::from(b) % CHARSET.len()] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_stores_email_in_inbox() {
        let state = Arc::new(MailcatcherState::new("test-password".to_string()));
        let sender = MailcatcherSender::new(Arc::clone(&state), Arc::new(crate::core::SystemClock));

        sender
            .send(&EmailMessage {
                to: "alice@example.com".to_string(),
                subject: "Hello".to_string(),
                html_body: "<p>Hi</p>".to_string(),
                text_body: "Hi".to_string(),
            })
            .expect("send should succeed");

        let inbox = state
            .inbox
            .lock()
            .expect("inbox lock should not be poisoned");
        assert_eq!(inbox.len(), 1, "inbox should contain one email");
        let email = &inbox[0];
        assert_eq!(email.to, "alice@example.com");
        assert_eq!(email.subject, "Hello");
        assert_eq!(email.html_body, "<p>Hi</p>");
        assert_eq!(email.text_body, "Hi");
    }

    #[test]
    fn ring_buffer_evicts_oldest_at_cap() {
        let state = Arc::new(MailcatcherState::new("test-password".to_string()));
        let sender = MailcatcherSender::new(Arc::clone(&state), Arc::new(crate::core::SystemClock));

        for i in 0..=50u32 {
            sender
                .send(&EmailMessage {
                    to: format!("user{i}@example.com"),
                    subject: format!("Email {i}"),
                    html_body: String::new(),
                    text_body: String::new(),
                })
                .expect("send should succeed");
        }

        let inbox = state
            .inbox
            .lock()
            .expect("inbox lock should not be poisoned");
        assert_eq!(inbox.len(), INBOX_CAP, "inbox must stay at cap");
        assert_eq!(inbox[0].to, "user1@example.com", "oldest should be evicted");
        assert_eq!(
            inbox[INBOX_CAP - 1].to,
            "user50@example.com",
            "newest should be present"
        );
    }

    #[test]
    fn hmac_key_derivation_is_deterministic() {
        let k1 = derive_hmac_key("supersecret");
        let k2 = derive_hmac_key("supersecret");
        assert_eq!(k1, k2, "same password must produce same key");
    }

    #[test]
    fn different_passwords_produce_different_keys() {
        let k1 = derive_hmac_key("password-a");
        let k2 = derive_hmac_key("password-b");
        assert_ne!(k1, k2, "different passwords must produce different keys");
    }

    #[test]
    fn session_cookie_is_deterministic_for_same_password() {
        let s1 = MailcatcherState::new("same-pw".to_string());
        let s2 = MailcatcherState::new("same-pw".to_string());
        assert_eq!(
            s1.session_cookie_value(),
            s2.session_cookie_value(),
            "same password → same cookie"
        );
    }

    #[test]
    fn verify_cookie_accepts_correct_value() {
        let state = MailcatcherState::new("test-pw".to_string());
        let cookie = state.session_cookie_value();
        assert!(
            state.verify_cookie(&cookie),
            "correct cookie should be accepted"
        );
    }

    #[test]
    fn verify_cookie_rejects_wrong_value() {
        let state = MailcatcherState::new("test-pw".to_string());
        assert!(
            !state.verify_cookie("wrong"),
            "wrong cookie must be rejected"
        );
        assert!(!state.verify_cookie(""), "empty cookie must be rejected");
    }

    #[test]
    fn verify_password_accepts_correct_password() {
        let state = MailcatcherState::new("s3cr3t-pw".to_string());
        assert!(
            state.verify_password("s3cr3t-pw"),
            "correct password must be accepted"
        );
    }

    #[test]
    fn verify_password_rejects_wrong_password() {
        let state = MailcatcherState::new("s3cr3t-pw".to_string());
        assert!(
            !state.verify_password("wrong"),
            "wrong password must be rejected"
        );
        assert!(
            !state.verify_password(""),
            "empty password must be rejected"
        );
        assert!(
            !state.verify_password("s3cr3t-pw-extra"),
            "password with extra suffix must be rejected"
        );
    }

    #[test]
    fn send_rejects_crlf_in_recipient() {
        let state = Arc::new(MailcatcherState::new("pw".to_string()));
        let sender = MailcatcherSender::new(state, Arc::new(crate::core::SystemClock));
        let result = sender.send(&EmailMessage {
            to: "alice@x.com\r\nBcc: evil@x.com".to_string(),
            subject: "Test".to_string(),
            html_body: String::new(),
            text_body: String::new(),
        });
        assert!(
            matches!(result, Err(EmailError::InvalidInput { .. })),
            "CRLF in recipient must be rejected"
        );
    }
}
