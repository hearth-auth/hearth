use super::{reject_crlf, EmailError, EmailMessage, EmailSender};

#[derive(Debug, Default)]
pub struct LoggingEmailSender {
    log_body: bool,
}

impl LoggingEmailSender {
    #[must_use]
    pub fn new() -> Self {
        Self { log_body: false }
    }

    #[must_use]
    pub fn new_dev() -> Self {
        Self { log_body: true }
    }

    fn loggable_body<'a>(&self, message: &'a EmailMessage) -> Option<&'a str> {
        if self.log_body {
            Some(message.text_body.as_str())
        } else {
            None
        }
    }
}

impl EmailSender for LoggingEmailSender {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        reject_crlf("recipient", &message.to)?;
        if let Some(body) = self.loggable_body(message) {
            tracing::warn!(
                recipient = %message.to,
                subject = %message.subject,
                body = %body,
                "email.send (log transport, dev): message logged instead of delivered"
            );
        } else {
            tracing::warn!(
                recipient = %super::mask_email_address(&message.to),
                "email.send (log transport): message not delivered and its body \
                 (which carries recovery links) is suppressed from the log — configure a \
                 real email.transport to deliver recovery mail"
            );
        }
        Ok(())
    }

    fn delivers(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg() -> EmailMessage {
        EmailMessage {
            to: "alice@example.com".to_string(),
            subject: "Reset your password".to_string(),
            text_body: "Open https://auth.example.com/reset?token=SECRET-abc123".to_string(),
            html_body: String::new(),
        }
    }

    #[test]
    fn production_sender_suppresses_the_body() {
        let sender = LoggingEmailSender::new();
        assert!(
            sender.loggable_body(&msg()).is_none(),
            "production log transport must not log the message body"
        );
    }

    fn capture_warn_logs(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("capture mutex").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        let writer = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = writer.0.lock().expect("capture mutex").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn production_sender_does_not_log_the_recipient_address() {
        let logs = capture_warn_logs(|| {
            LoggingEmailSender::new()
                .send(&msg())
                .expect("a clean message is accepted");
        });
        assert!(
            logs.contains("a***@example.com"),
            "the masked recipient is logged: {logs:?}"
        );
        assert!(
            !logs.contains("alice@example.com"),
            "the full recipient address must not be logged: {logs:?}"
        );
    }

    #[test]
    fn dev_sender_logs_the_body() {
        let sender = LoggingEmailSender::new_dev();
        assert_eq!(
            sender.loggable_body(&msg()),
            Some("Open https://auth.example.com/reset?token=SECRET-abc123"),
            "dev log transport must log the full body so the link is clickable"
        );
    }
}
