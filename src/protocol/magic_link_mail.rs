use std::sync::Arc;

use crate::abuse::runtime::AbuseGuards;
use crate::audit::AuditEngine;
use crate::identity::email::{EmailService, LinkEmail, OutboundCheck};
use crate::identity::{IdentityFacade, Realm, RegistrationPolicy};

const MAX_RETURN_TO: usize = 8 * 1024;

pub(crate) struct MagicLinkMail<'a> {
    pub identity: &'a IdentityFacade,
    pub email: Option<&'a Arc<EmailService>>,
    pub guards: &'a Arc<AbuseGuards>,
    pub audit: &'a Arc<dyn AuditEngine>,
    pub base_url: &'a str,
}

impl MagicLinkMail<'_> {
    pub(crate) fn send(&self, realm: Realm, email: String, return_to: Option<String>) {
        let Some(service) = self.email.cloned() else {
            tracing::warn!(
                "magic_link: no email transport configured; the link cannot be delivered"
            );
            return;
        };
        let identity = self.identity.clone();
        let base_url = self.base_url.to_string();
        let lifetime = realm.config().magic_link_lifetime();
        service.send_magic_link_off_request_path(
            OutboundCheck {
                guards: Arc::clone(self.guards),
                audit: Arc::clone(self.audit),
                realm_id: realm.id().clone(),
            },
            move || link_for(&identity, &base_url, &realm, email, return_to.as_deref()),
            lifetime,
        );
    }
}

fn link_for(
    identity: &IdentityFacade,
    base_url: &str,
    realm: &Realm,
    email: String,
    return_to: Option<&str>,
) -> Option<LinkEmail> {
    if !can_sign_in(identity, realm, &email) {
        return None;
    }
    let asked = identity.request_magic_link_to(realm.id(), &email, return_to);
    let link = tokio::runtime::Handle::current()
        .block_on(asked)
        .inspect_err(|e| tracing::debug!(error = %e, "magic_link: no link issued"))
        .ok()?;
    let config = realm.config();
    Some(LinkEmail {
        url: format!(
            "{base_url}/ui/realms/{}/magic-link?token={}",
            encoded(realm.name()),
            encoded(link.token()),
        ),
        recipient: email,
        branding: config.email_branding.clone(),
        stored: config.email_templates.get("magic_link").cloned(),
    })
}

fn can_sign_in(identity: &IdentityFacade, realm: &Realm, email: &str) -> bool {
    match identity.get_user_by_email(realm.id(), email) {
        Ok(Some(_)) => return true,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: account lookup failed; nothing sent");
            return false;
        }
    }
    match realm.config().registration_policy.as_ref() {
        None => matches!(RegistrationPolicy::default(), RegistrationPolicy::Open),
        Some(RegistrationPolicy::Open) => true,
        Some(RegistrationPolicy::DomainRestricted(allowed)) => email
            .rsplit_once('@')
            .is_some_and(|(_, domain)| allowed.iter().any(|d| d.eq_ignore_ascii_case(domain))),
        Some(_) => false,
    }
}

fn encoded(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

pub(crate) fn authorization_page(value: &str, base_url: &str, realm_name: &str) -> Option<String> {
    if value.len() > MAX_RETURN_TO || value.contains(|c: char| c.is_control() || c == '#') {
        return None;
    }
    let (path, query) = value
        .strip_prefix(base_url)
        .unwrap_or(value)
        .split_once('?')?;
    let realm = encoded(realm_name);
    let known = path == "/authorize"
        || path == "/ui/oauth/authorize"
        || path == format!("/realms/{realm}/authorize")
        || path == format!("/ui/realms/{realm}/oauth/authorize");
    known.then(|| format!("/ui/realms/{realm}/oauth/authorize?{query}"))
}

pub(crate) fn page_after_mail(sanitized: &str, realm_name: &str) -> Option<String> {
    authorization_page(sanitized, "", realm_name).or_else(|| {
        let path = sanitized.split(['?', '#']).next().unwrap_or_default();
        (path.len() <= MAX_RETURN_TO).then(|| path.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://auth.example.com";
    const PAGE: &str = "/ui/realms/acme/oauth/authorize?client_id=a&state=b";

    #[test]
    fn every_spelling_of_the_authorization_address_leads_to_the_realms_page() {
        for value in [
            "https://auth.example.com/authorize?client_id=a&state=b",
            "https://auth.example.com/realms/acme/authorize?client_id=a&state=b",
            "https://auth.example.com/ui/oauth/authorize?client_id=a&state=b",
            "/realms/acme/authorize?client_id=a&state=b",
            PAGE,
        ] {
            let page = authorization_page(value, BASE, "acme");
            assert_eq!(page.as_deref(), Some(PAGE), "{value}");
        }
    }

    #[test]
    fn no_other_address_is_an_authorization_page() {
        for value in [
            "https://evil.example/authorize?client_id=a",
            "https://auth.example.com.evil.example/authorize?client_id=a",
            "https://auth.example.com@evil.example/authorize?client_id=a",
            "//evil.example/authorize?client_id=a",
            "/realms/other/authorize?client_id=a",
            "/ui/device?user_code=ABCD",
            "/ui/../authorize?client_id=a",
            "/authorize",
            "/authorize?a=b\r\nSet-Cookie: x",
            "/authorize?a=b#c",
            "javascript:alert(1)?",
        ] {
            assert_eq!(authorization_page(value, BASE, "acme"), None, "{value}");
        }
        let long = format!("/authorize?state={}", "a".repeat(MAX_RETURN_TO));
        assert_eq!(authorization_page(&long, BASE, "acme"), None);
    }

    #[test]
    fn a_page_other_than_the_authorization_page_loses_its_query() {
        let page = |value| page_after_mail(value, "acme");
        assert_eq!(page(PAGE).as_deref(), Some(PAGE));
        assert_eq!(
            page("/ui/device?user_code=ABCD-EFGH").as_deref(),
            Some("/ui/device")
        );
        assert_eq!(page("/ui/account").as_deref(), Some("/ui/account"));
    }
}
