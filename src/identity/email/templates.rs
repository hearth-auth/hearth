use std::path::Path;

use askama::Template;

use super::branding::ResolvedBranding;
use super::{EmailError, EmailMessage};

#[derive(Template)]
#[template(path = "email/verification.html")]
struct VerificationHtml<'a> {
    verification_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/verification.txt")]
struct VerificationText<'a> {
    verification_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/magic_link.html")]
struct MagicLinkHtml<'a> {
    magic_link_url: &'a str,
    expires_in: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/magic_link.txt")]
struct MagicLinkText<'a> {
    magic_link_url: &'a str,
    expires_in: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/account_exists.html")]
struct AccountExistsHtml<'a> {
    login_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/account_exists.txt")]
struct AccountExistsText<'a> {
    login_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/provider_link.html")]
struct ProviderLinkHtml<'a> {
    link_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/provider_link.txt")]
struct ProviderLinkText<'a> {
    link_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/email_change.html")]
struct EmailChangeHtml<'a> {
    link_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/email_change.txt")]
struct EmailChangeText<'a> {
    link_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/setup.html")]
struct SetupHtml<'a> {
    setup_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/setup.txt")]
struct SetupText<'a> {
    setup_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/password_reset.html")]
struct PasswordResetHtml<'a> {
    reset_url: &'a str,
    expires_in: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/password_reset.txt")]
struct PasswordResetText<'a> {
    reset_url: &'a str,
    expires_in: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/welcome.html")]
struct WelcomeHtml<'a> {
    signs_in: bool,
    set_password_url: &'a str,
    user_email: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/welcome.txt")]
struct WelcomeText<'a> {
    signs_in: bool,
    set_password_url: &'a str,
    user_email: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/test.html")]
struct TestHtml<'a> {
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/test.txt")]
struct TestText<'a> {
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/sign_in_changed.html")]
struct SignInChangedHtml<'a> {
    what: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/sign_in_changed.txt")]
struct SignInChangedText<'a> {
    what: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/approval_waiting.html")]
struct ApprovalWaitingHtml<'a> {
    approvals_url: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/approval_waiting.txt")]
struct ApprovalWaitingText<'a> {
    approvals_url: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/address_not_accepted.html")]
struct AddressNotAcceptedHtml<'a> {
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/address_not_accepted.txt")]
struct AddressNotAcceptedText<'a> {
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

type RenderSample = fn(&ResolvedBranding, &tera::Tera) -> Result<EmailMessage, EmailError>;

const OWN_TEMPLATES: [(&str, RenderSample); 7] = [
    ("verification", |b, t| {
        render_verification(SAMPLE, b, Some(t))
    }),
    ("setup", |b, t| render_setup(SAMPLE, b, Some(t))),
    ("magic_link", |b, t| {
        render_magic_link(SAMPLE, SAMPLE, b, Some(t))
    }),
    ("password_reset", |b, t| {
        render_password_reset(SAMPLE, SAMPLE, b, Some(t))
    }),
    ("welcome", |b, t| {
        render_welcome(SAMPLE, SAMPLE, false, b, Some(t))
    }),
    ("invitation", |b, t| {
        render_invitation(SAMPLE, SAMPLE, SAMPLE, b, Some(t))
    }),
    ("test", |b, t| render_test(b, Some(t))),
];

const SAMPLE: &str = "sample";

fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(e) = cause {
        text = format!("{text}: {e}");
        cause = e.source();
    }
    text
}

pub fn load_custom_templates(dir: &Path) -> Result<tera::Tera, EmailError> {
    let refused = |reason: String| EmailError::Template {
        reason: format!("custom email templates in {}: {reason}", dir.display()),
    };
    if !dir.is_dir() {
        return Err(refused("this is not a directory".to_string()));
    }
    let glob = format!("{}/**/*.{{html,txt}}", dir.display());
    let tera = tera::Tera::new(&glob).map_err(|e| refused(with_causes(&e)))?;

    let optional = Some(SAMPLE.to_string());
    let bare = ResolvedBranding {
        product_name: SAMPLE.to_string(),
        accent_color: SAMPLE.to_string(),
        logo_url: None,
        logo_svg_inline: None,
        support_email: None,
        custom_footer_text: None,
    };
    let full = ResolvedBranding {
        logo_url: optional.clone(),
        logo_svg_inline: optional.clone(),
        support_email: optional.clone(),
        custom_footer_text: optional,
        ..bare.clone()
    };
    for (name, render) in OWN_TEMPLATES {
        let files = [format!("{name}.html"), format!("{name}.txt")];
        let there = |file: &String| tera.get_template_names().any(|known| known == file);
        if !files.iter().any(there) {
            continue;
        }
        if let Some(missing) = files.iter().find(|file| !there(file)) {
            return Err(refused(format!(
                "{missing} is missing: a mail needs {} and {}",
                files[0], files[1]
            )));
        }
        for branding in [&bare, &full] {
            render(branding, &tera).map_err(|e| match e {
                EmailError::Template { reason } => refused(reason),
                e => e,
            })?;
        }
    }
    Ok(tera)
}

pub(crate) fn render_verification(
    url: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Verify your {} account", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "verification", &[("verification_url", url)], branding)?
    } else {
        let html = VerificationHtml {
            verification_url: url,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = VerificationText {
            verification_url: url,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render verification.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render verification.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_setup(
    url: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("{} setup required", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "setup", &[("setup_url", url)], branding)?
    } else {
        let html = SetupHtml {
            setup_url: url,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = SetupText {
            setup_url: url,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render setup.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render setup.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_magic_link(
    url: &str,
    expires_in: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Sign in to {}", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(
            tera,
            "magic_link",
            &[("magic_link_url", url), ("expires_in", expires_in)],
            branding,
        )?
    } else {
        let html = MagicLinkHtml {
            magic_link_url: url,
            expires_in,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = MagicLinkText {
            magic_link_url: url,
            expires_in,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render magic_link.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render magic_link.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_account_exists(
    url: &str,
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let html = AccountExistsHtml {
        login_url: url,
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = AccountExistsText {
        login_url: url,
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!("You already have a {} account", branding.product_name),
        text_body: text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render account_exists.txt failed: {e}"),
        })?,
        html_body: html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render account_exists.html failed: {e}"),
        })?,
    })
}

pub(crate) fn render_provider_link(
    url: &str,
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let html = ProviderLinkHtml {
        link_url: url,
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = ProviderLinkText {
        link_url: url,
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!("Connect a sign-in to {}", branding.product_name),
        text_body: text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render provider_link.txt failed: {e}"),
        })?,
        html_body: html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render provider_link.html failed: {e}"),
        })?,
    })
}

pub(crate) fn render_email_change(
    url: &str,
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let html = EmailChangeHtml {
        link_url: url,
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = EmailChangeText {
        link_url: url,
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!("Confirm your new address for {}", branding.product_name),
        text_body: text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render email_change.txt failed: {e}"),
        })?,
        html_body: html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render email_change.html failed: {e}"),
        })?,
    })
}

pub(crate) fn render_password_reset(
    url: &str,
    expires_in: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Reset your {} password", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(
            tera,
            "password_reset",
            &[("reset_url", url), ("expires_in", expires_in)],
            branding,
        )?
    } else {
        let html = PasswordResetHtml {
            reset_url: url,
            expires_in,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = PasswordResetText {
            reset_url: url,
            expires_in,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render password_reset.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render password_reset.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_welcome(
    url: &str,
    user_email: &str,
    signs_in: bool,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Welcome to {}", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(
            tera,
            "welcome",
            &[
                ("set_password_url", url),
                ("user_email", user_email),
                ("signs_in", if signs_in { "yes" } else { "" }),
            ],
            branding,
        )?
    } else {
        let html = WelcomeHtml {
            signs_in,
            set_password_url: url,
            user_email,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = WelcomeText {
            signs_in,
            set_password_url: url,
            user_email,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render welcome.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render welcome.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_test(
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("{} — Test Email", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "test", &[], branding)?
    } else {
        let html = TestHtml {
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = TestText {
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render test.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render test.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

pub(crate) fn render_sign_in_changed(
    what: &str,
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let failed = |e: askama::Error| EmailError::Template {
        reason: format!("askama render sign_in_changed failed: {e}"),
    };
    let html = SignInChangedHtml {
        what,
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = SignInChangedText {
        what,
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!(
            "The sign-in methods of your {} account changed",
            branding.product_name
        ),
        text_body: text.render().map_err(failed)?,
        html_body: html.render().map_err(failed)?,
    })
}

pub(crate) fn render_approval_waiting(
    approvals_url: &str,
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let failed = |e: askama::Error| EmailError::Template {
        reason: format!("askama render approval_waiting failed: {e}"),
    };
    let html = ApprovalWaitingHtml {
        approvals_url,
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = ApprovalWaitingText {
        approvals_url,
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!(
            "An agent waits for your approval at {}",
            branding.product_name
        ),
        text_body: text.render().map_err(failed)?,
        html_body: html.render().map_err(failed)?,
    })
}

pub(crate) fn render_address_not_accepted(
    branding: &ResolvedBranding,
) -> Result<EmailMessage, EmailError> {
    let failed = |e: askama::Error| EmailError::Template {
        reason: format!("askama render address_not_accepted failed: {e}"),
    };
    let html = AddressNotAcceptedHtml {
        product_name: &branding.product_name,
        logo_url: &branding.logo_url,
        logo_svg_inline: &branding.logo_svg_inline,
        accent_color: &branding.accent_color,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    let text = AddressNotAcceptedText {
        product_name: &branding.product_name,
        support_email: &branding.support_email,
        custom_footer_text: &branding.custom_footer_text,
    };
    Ok(EmailMessage {
        to: String::new(),
        subject: format!("A sign-in to {} was not accepted", branding.product_name),
        text_body: text.render().map_err(failed)?,
        html_body: html.render().map_err(failed)?,
    })
}

fn render_tera_pair(
    tera: &tera::Tera,
    name: &str,
    own: &[(&str, &str)],
    branding: &ResolvedBranding,
) -> Result<(String, String), EmailError> {
    let mut ctx = tera::Context::new();
    for (key, value) in own {
        ctx.insert(*key, value);
    }
    ctx.insert("product_name", &branding.product_name);
    ctx.insert("accent_color", &branding.accent_color);
    ctx.insert("logo_url", &branding.logo_url);
    ctx.insert("logo_svg_inline", &branding.logo_svg_inline);
    ctx.insert("support_email", &branding.support_email);
    ctx.insert("custom_footer_text", &branding.custom_footer_text);

    let render = |file: String| {
        if !tera.get_template_names().any(|known| known == file) {
            return Err(EmailError::Template {
                reason: format!("custom template {file} not found, falling back to compiled"),
            });
        }
        tera.render(&file, &ctx).map_err(|e| EmailError::Template {
            reason: format!("{file}: {}", with_causes(&e)),
        })
    };
    Ok((
        render(format!("{name}.html"))?,
        render(format!("{name}.txt"))?,
    ))
}

#[derive(Template)]
#[template(path = "email/invitation.html")]
struct InvitationHtml<'a> {
    accept_url: &'a str,
    org_name: &'a str,
    inviter_email: &'a str,
    product_name: &'a str,
    logo_url: &'a Option<String>,
    logo_svg_inline: &'a Option<String>,
    accent_color: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/invitation.txt")]
struct InvitationText<'a> {
    accept_url: &'a str,
    org_name: &'a str,
    inviter_email: &'a str,
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

pub(crate) fn render_invitation(
    accept_url: &str,
    org_name: &str,
    inviter_email: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!(
        "You're invited to join {org_name} on {}",
        branding.product_name
    );

    let (html_body, text_body) = if let Some(tera) = custom {
        let own = [
            ("accept_url", accept_url),
            ("org_name", org_name),
            ("inviter_email", inviter_email),
        ];
        render_tera_pair(tera, "invitation", &own, branding)?
    } else {
        let html = InvitationHtml {
            accept_url,
            org_name,
            inviter_email,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = InvitationText {
            accept_url,
            org_name,
            inviter_email,
            product_name: &branding.product_name,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let html_str = html.render().map_err(|e| EmailError::Template {
            reason: format!("askama render invitation.html failed: {e}"),
        })?;
        let text_str = text.render().map_err(|e| EmailError::Template {
            reason: format!("askama render invitation.txt failed: {e}"),
        })?;
        (html_str, text_str)
    };

    Ok(EmailMessage {
        to: String::new(),
        subject,
        text_body,
        html_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_branding() -> ResolvedBranding {
        ResolvedBranding {
            product_name: "TestCorp".to_string(),
            logo_url: Some("https://example.com/logo.png".to_string()),
            logo_svg_inline: None,
            accent_color: "#FF5500".to_string(),
            support_email: Some("help@example.com".to_string()),
            custom_footer_text: Some("Custom footer".to_string()),
        }
    }

    fn default_branding() -> ResolvedBranding {
        ResolvedBranding {
            product_name: "Hearth".to_string(),
            logo_url: None,
            logo_svg_inline: Some(
                r#"<svg xmlns="http://www.w3.org/2000/svg"><text>Hearth</text></svg>"#.to_string(),
            ),
            accent_color: "#E85D04".to_string(),
            support_email: None,
            custom_footer_text: None,
        }
    }

    #[test]
    fn renders_verification_html_with_branding() {
        let branding = test_branding();
        let msg = render_verification("https://auth.example.com/verify?t=abc", &branding, None)
            .expect("render");

        assert!(msg.html_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.html_body
                .contains("https://auth.example.com/verify?t=abc"),
            "missing URL"
        );
        assert!(msg.html_body.contains("#FF5500"), "missing accent color");
        assert!(
            msg.html_body.contains("https://example.com/logo.png"),
            "missing logo"
        );
        assert!(
            msg.html_body.contains("help@example.com"),
            "missing support email"
        );
        assert!(
            msg.html_body.contains("Custom footer"),
            "missing footer text"
        );
        assert_eq!(msg.subject, "Verify your TestCorp account");
    }

    #[test]
    fn renders_verification_text_with_branding() {
        let branding = test_branding();
        let msg = render_verification("https://auth.example.com/verify?t=abc", &branding, None)
            .expect("render");

        assert!(msg.text_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.text_body
                .contains("https://auth.example.com/verify?t=abc"),
            "missing URL"
        );
    }

    #[test]
    fn renders_verification_with_default_branding() {
        let branding = default_branding();
        let msg = render_verification("https://auth.example.com/verify?t=abc", &branding, None)
            .expect("render");

        assert!(msg.html_body.contains("Hearth"), "missing default name");
        assert!(msg.html_body.contains("#E85D04"), "missing default color");
        assert_eq!(msg.subject, "Verify your Hearth account");
    }

    #[test]
    fn renders_setup_html_with_branding() {
        let branding = test_branding();
        let msg = render_setup(
            "https://auth.example.com/ui/setup?token=xyz",
            &branding,
            None,
        )
        .expect("render");

        assert!(msg.html_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.html_body
                .contains("https://auth.example.com/ui/setup?token=xyz"),
            "missing URL"
        );
        assert_eq!(msg.subject, "TestCorp setup required");
    }

    #[test]
    fn renders_setup_text_with_branding() {
        let branding = test_branding();
        let msg = render_setup(
            "https://auth.example.com/ui/setup?token=xyz",
            &branding,
            None,
        )
        .expect("render");

        assert!(msg.text_body.contains("TestCorp"));
        assert!(msg
            .text_body
            .contains("https://auth.example.com/ui/setup?token=xyz"));
    }

    #[test]
    fn renders_password_reset_html_with_branding() {
        let branding = test_branding();
        let msg = render_password_reset(
            "https://auth.example.com/reset?t=abc",
            "30 minutes",
            &branding,
            None,
        )
        .expect("render");

        assert!(msg.html_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.html_body
                .contains("https://auth.example.com/reset?t=abc"),
            "missing URL"
        );
        assert!(msg.html_body.contains("#FF5500"), "missing accent color");
        assert!(msg.html_body.contains("30 minutes"), "missing expiry note");
        assert_eq!(msg.subject, "Reset your TestCorp password");
    }

    #[test]
    fn renders_password_reset_text_with_branding() {
        let branding = test_branding();
        let msg = render_password_reset(
            "https://auth.example.com/reset?t=abc",
            "30 minutes",
            &branding,
            None,
        )
        .expect("render");

        assert!(msg.text_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.text_body
                .contains("https://auth.example.com/reset?t=abc"),
            "missing URL"
        );
    }

    #[test]
    fn renders_test_html_with_branding() {
        let branding = test_branding();
        let msg = render_test(&branding, None).expect("render");

        assert!(msg.html_body.contains("TestCorp"), "missing product name");
        assert!(
            msg.html_body.contains("configured correctly"),
            "missing confirmation text"
        );
        assert_eq!(msg.subject, "TestCorp \u{2014} Test Email");
    }

    #[test]
    fn renders_test_text_with_default_branding() {
        let branding = default_branding();
        let msg = render_test(&branding, None).expect("render");

        assert!(msg.text_body.contains("Hearth"), "missing default name");
        assert!(
            msg.text_body.contains("configured correctly"),
            "missing confirmation text"
        );
    }

    #[test]
    fn renders_inline_svg_when_set() {
        let branding = default_branding();
        let msg = render_verification("https://auth.example.com/verify?t=abc", &branding, None)
            .expect("render");

        assert!(
            msg.html_body.contains("<svg"),
            "inline SVG not found in HTML body"
        );
        assert!(
            !msg.html_body.contains("<img"),
            "unexpected <img> tag when inline SVG is set"
        );
    }

    #[test]
    fn renders_img_tag_for_remote_logo() {
        let branding = test_branding();
        let msg = render_verification("https://auth.example.com/verify?t=abc", &branding, None)
            .expect("render");

        assert!(
            msg.html_body.contains("<img"),
            "<img> tag not found for remote logo URL"
        );
        assert!(
            msg.html_body.contains("https://example.com/logo.png"),
            "logo URL not found"
        );
        assert!(
            !msg.html_body.contains("<svg"),
            "unexpected inline SVG when remote URL is set"
        );
    }

    #[test]
    fn a_custom_template_that_cannot_work_is_named_with_its_reason() {
        let good_html = "<p>{{ product_name }} {{ reset_url }} {{ expires_in }}</p>\
             {% if support_email %}{{ support_email }}{% endif %}";
        for (files, expected) in [
            (
                &[
                    ("password_reset.html", good_html),
                    ("password_reset.txt", "{{ rest_url }}"),
                ][..],
                &["password_reset.txt", "rest_url"][..],
            ),
            (
                &[
                    ("password_reset.html", "{% if %}"),
                    ("password_reset.txt", "x"),
                ],
                &["password_reset.html"],
            ),
            (
                &[("password_reset.html", good_html)],
                &["password_reset.txt is missing"],
            ),
            (
                &[
                    ("invitation.html", "{{ support_email | upper }}"),
                    ("invitation.txt", "x"),
                ],
                &["invitation.html", "upper"],
            ),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            for (name, text) in files {
                std::fs::write(dir.path().join(name), text).expect("write");
            }
            let refused = load_custom_templates(dir.path()).expect_err("refused");
            let refused = refused.to_string();
            for part in expected {
                assert!(refused.contains(part), "{refused}");
            }
        }
        let missing = load_custom_templates(Path::new("/nonexistent/dir"));
        let missing = missing.expect_err("refused").to_string();
        assert!(missing.contains("/nonexistent/dir"), "{missing}");
    }

    #[test]
    fn a_custom_template_gets_every_variable_of_its_mail() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, own) in [
            ("verification", "verification_url"),
            ("setup", "setup_url"),
            ("magic_link", "magic_link_url }}{{ expires_in"),
            ("password_reset", "reset_url }}{{ expires_in"),
            (
                "welcome",
                "signs_in }}{% if signs_in %}in{% else %}set{% endif %}{{ set_password_url }}{{ user_email",
            ),
            ("invitation", "accept_url }}{{ org_name }}{{ inviter_email"),
            ("test", "product_name"),
        ] {
            let text = format!("{{% include \"part.txt\" %}}{{{{ {own} }}}}");
            for ending in ["html", "txt"] {
                std::fs::write(dir.path().join(format!("{name}.{ending}")), &text).expect("write");
            }
        }
        std::fs::write(dir.path().join("part.txt"), "{{ accent_color }}").expect("write");
        std::fs::write(dir.path().join("logo.png"), [0x89, 0xff]).expect("write");
        std::fs::write(dir.path().join("README.md"), "Write {{ here").expect("write");
        let tera = load_custom_templates(dir.path()).expect("templates that work");
        for (signs_in, end) in [
            (false, "setUada@example.com"),
            (true, "yesinUada@example.com"),
        ] {
            let mail = render_welcome(
                "U",
                "ada@example.com",
                signs_in,
                &default_branding(),
                Some(&tera),
            );
            let mail = mail.expect("render");
            assert!(mail.text_body.ends_with(end), "{}", mail.text_body);
        }
    }
}
