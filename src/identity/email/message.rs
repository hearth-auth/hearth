use super::EmailError;

#[derive(Clone, Debug)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
}

pub(crate) fn reject_crlf(field: &str, value: &str) -> Result<(), EmailError> {
    if value.contains('\r') || value.contains('\n') {
        return Err(EmailError::InvalidInput {
            reason: format!("{field} must not contain CR/LF"),
        });
    }
    Ok(())
}
