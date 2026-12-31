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
    product_name: &'a str,
    support_email: &'a Option<String>,
    custom_footer_text: &'a Option<String>,
}

#[derive(Template)]
#[template(path = "email/welcome.html")]
struct WelcomeHtml<'a> {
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

pub(crate) fn load_custom_templates(dir: &Path) -> Result<tera::Tera, EmailError> {
    let glob = format!("{}/**/*", dir.display());
    tera::Tera::new(&glob).map_err(|e| EmailError::Template {
        reason: format!(
            "failed to load custom email templates from {}: {e}",
            dir.display()
        ),
    })
}

pub(crate) fn render_verification(
    url: &str,
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Verify your {} account", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "verification", url, "verification_url", branding)?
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
        render_tera_pair(tera, "setup", url, "setup_url", branding)?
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
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Sign in to {}", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "magic_link", url, "magic_link_url", branding)?
    } else {
        let html = MagicLinkHtml {
            magic_link_url: url,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = MagicLinkText {
            magic_link_url: url,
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
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Reset your {} password", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "password_reset", url, "reset_url", branding)?
    } else {
        let html = PasswordResetHtml {
            reset_url: url,
            product_name: &branding.product_name,
            logo_url: &branding.logo_url,
            logo_svg_inline: &branding.logo_svg_inline,
            accent_color: &branding.accent_color,
            support_email: &branding.support_email,
            custom_footer_text: &branding.custom_footer_text,
        };
        let text = PasswordResetText {
            reset_url: url,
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
    branding: &ResolvedBranding,
    custom: Option<&tera::Tera>,
) -> Result<EmailMessage, EmailError> {
    let subject = format!("Welcome to {}", branding.product_name);

    let (html_body, text_body) = if let Some(tera) = custom {
        render_tera_pair(tera, "welcome", url, "set_password_url", branding)?
    } else {
        let html = WelcomeHtml {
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
        render_tera_pair(tera, "test", "", "test_placeholder", branding)?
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
    url: &str,
    url_key: &str,
    branding: &ResolvedBranding,
) -> Result<(String, String), EmailError> {
    let mut ctx = tera::Context::new();
    ctx.insert(url_key, url);
    ctx.insert("product_name", &branding.product_name);
    ctx.insert("accent_color", &branding.accent_color);
    ctx.insert("logo_url", &branding.logo_url);
    ctx.insert("logo_svg_inline", &branding.logo_svg_inline);
    ctx.insert("support_email", &branding.support_email);
    ctx.insert("custom_footer_text", &branding.custom_footer_text);

    let html_name = format!("{name}.html");
    let text_name = format!("{name}.txt");

    let html = if tera.get_template_names().any(|n| n == html_name) {
        tera.render(&html_name, &ctx)
            .map_err(|e| EmailError::Template {
                reason: format!("tera render {html_name} failed: {e}"),
            })?
    } else {
        return Err(EmailError::Template {
            reason: format!("custom template {html_name} not found, falling back to compiled"),
        });
    };

    let text = if tera.get_template_names().any(|n| n == text_name) {
        tera.render(&text_name, &ctx)
            .map_err(|e| EmailError::Template {
                reason: format!("tera render {text_name} failed: {e}"),
            })?
    } else {
        return Err(EmailError::Template {
            reason: format!("custom template {text_name} not found, falling back to compiled"),
        });
    };

    Ok((html, text))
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
        let mut ctx = tera::Context::new();
        ctx.insert("accept_url", accept_url);
        ctx.insert("org_name", org_name);
        ctx.insert("inviter_email", inviter_email);
        ctx.insert("product_name", &branding.product_name);
        ctx.insert("accent_color", &branding.accent_color);
        ctx.insert("logo_url", &branding.logo_url);
        ctx.insert("logo_svg_inline", &branding.logo_svg_inline);
        ctx.insert("support_email", &branding.support_email);
        ctx.insert("custom_footer_text", &branding.custom_footer_text);

        let html = if tera.get_template_names().any(|n| n == "invitation.html") {
            tera.render("invitation.html", &ctx)
                .map_err(|e| EmailError::Template {
                    reason: format!("tera render invitation.html failed: {e}"),
                })?
        } else {
            return Err(EmailError::Template {
                reason: "custom template invitation.html not found, falling back to compiled"
                    .to_string(),
            });
        };
        let text = if tera.get_template_names().any(|n| n == "invitation.txt") {
            tera.render("invitation.txt", &ctx)
                .map_err(|e| EmailError::Template {
                    reason: format!("tera render invitation.txt failed: {e}"),
                })?
        } else {
            return Err(EmailError::Template {
                reason: "custom template invitation.txt not found, falling back to compiled"
                    .to_string(),
            });
        };
        (html, text)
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
        let msg = render_password_reset("https://auth.example.com/reset?t=abc", &branding, None)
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
        let msg = render_password_reset("https://auth.example.com/reset?t=abc", &branding, None)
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
    fn custom_templates_fallback_when_directory_missing() {
        let result = load_custom_templates(Path::new("/nonexistent/dir/that/does/not/exist"));
        if let Err(e) = &result {
            assert!(format!("{e}").contains("template"), "unexpected error: {e}");
        }
    }
}
