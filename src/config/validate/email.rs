use crate::config::types::ValidationIssue;
use crate::identity::email::transport::{
    EmailConfig, EmailTransport, MailgunConfig, MailtrapConfig, PostmarkConfig, SendgridConfig,
    SmtpConfig,
};

pub(super) fn validate_email_all(email: &EmailConfig, issues: &mut Vec<ValidationIssue>) {
    if matches!(
        email.transport,
        EmailTransport::Log | EmailTransport::Mailcatcher
    ) {
        return;
    }

    validate_email_from(email, issues);

    match email.transport {
        EmailTransport::Smtp => validate_smtp_transport(email.smtp.as_ref(), issues),
        EmailTransport::Sendgrid => validate_sendgrid_transport(email.sendgrid.as_ref(), issues),
        EmailTransport::Postmark => validate_postmark_transport(email.postmark.as_ref(), issues),
        EmailTransport::Mailgun => validate_mailgun_transport(email.mailgun.as_ref(), issues),
        EmailTransport::Mailtrap => validate_mailtrap_transport(email.mailtrap.as_ref(), issues),
        EmailTransport::Log | EmailTransport::Mailcatcher => {}
    }
}

fn validate_email_from(email: &EmailConfig, issues: &mut Vec<ValidationIssue>) {
    match &email.from {
        None => issues.push(ValidationIssue {
            field: "email.from".to_string(),
            reason: format!(
                "from address is required when email.transport is {:?}",
                email.transport
            ),
        }),
        Some(addr) => {
            if addr.parse::<lettre::message::Mailbox>().is_err() {
                issues.push(ValidationIssue {
                    field: "email.from".to_string(),
                    reason: "could not parse as an RFC 5322 mailbox".to_string(),
                });
            }
        }
    }
}

fn validate_smtp_transport(smtp: Option<&SmtpConfig>, issues: &mut Vec<ValidationIssue>) {
    if let Some(smtp) = smtp {
        if smtp.host.is_empty() {
            issues.push(ValidationIssue {
                field: "email.smtp.host".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
        if smtp.port == 0 {
            issues.push(ValidationIssue {
                field: "email.smtp.port".to_string(),
                reason: "must be between 1 and 65535".to_string(),
            });
        }
        match (&smtp.username, &smtp.password) {
            (Some(u), _) if u.is_empty() => {
                issues.push(ValidationIssue {
                    field: "email.smtp.username".to_string(),
                    reason: "must not be empty".to_string(),
                });
            }
            (Some(_), None) => {
                issues.push(ValidationIssue {
                    field: "email.smtp.password".to_string(),
                    reason: "password is required when username is set".to_string(),
                });
            }
            (None, Some(_)) => {
                issues.push(ValidationIssue {
                    field: "email.smtp.username".to_string(),
                    reason: "username is required when password is set".to_string(),
                });
            }
            _ => {}
        }
    } else {
        issues.push(ValidationIssue {
            field: "email.smtp".to_string(),
            reason: "smtp block is required when email.transport is smtp".to_string(),
        });
    }
}

fn validate_sendgrid_transport(
    sendgrid: Option<&SendgridConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(sg) = sendgrid {
        if sg.api_key.is_empty() {
            issues.push(ValidationIssue {
                field: "email.sendgrid.api_key".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
    } else {
        issues.push(ValidationIssue {
            field: "email.sendgrid".to_string(),
            reason: "sendgrid block is required when email.transport is sendgrid".to_string(),
        });
    }
}

fn validate_postmark_transport(
    postmark: Option<&PostmarkConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(pm) = postmark {
        if pm.server_token.is_empty() {
            issues.push(ValidationIssue {
                field: "email.postmark.server_token".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
    } else {
        issues.push(ValidationIssue {
            field: "email.postmark".to_string(),
            reason: "postmark block is required when email.transport is postmark".to_string(),
        });
    }
}

fn validate_mailgun_transport(mailgun: Option<&MailgunConfig>, issues: &mut Vec<ValidationIssue>) {
    if let Some(mg) = mailgun {
        if mg.api_key.is_empty() {
            issues.push(ValidationIssue {
                field: "email.mailgun.api_key".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
        if mg.domain.is_empty() {
            issues.push(ValidationIssue {
                field: "email.mailgun.domain".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
    } else {
        issues.push(ValidationIssue {
            field: "email.mailgun".to_string(),
            reason: "mailgun block is required when email.transport is mailgun".to_string(),
        });
    }
}

fn validate_mailtrap_transport(
    mailtrap: Option<&MailtrapConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(mt) = mailtrap {
        if mt.api_key.is_empty() {
            issues.push(ValidationIssue {
                field: "email.mailtrap.api_key".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
    } else {
        issues.push(ValidationIssue {
            field: "email.mailtrap".to_string(),
            reason: "mailtrap block is required when email.transport is mailtrap".to_string(),
        });
    }
}
