use crate::identity::federation::types::IdpKind;

#[derive(Debug, Clone)]
pub struct Preset {
    pub name: &'static str,
    pub kind: IdpKind,
    pub display_name: &'static str,
    pub issuer: &'static str,
    pub authorization_endpoint: &'static str,
    pub token_endpoint: &'static str,
    pub userinfo_endpoint: Option<&'static str>,
    pub jwks_uri: Option<&'static str>,
    pub default_scopes: &'static [&'static str],
}

pub fn lookup(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

const PRESETS: &[Preset] = &[
    Preset {
        name: "google",
        kind: IdpKind::Oidc,
        display_name: "Google",
        issuer: "https://accounts.google.com",
        authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
        token_endpoint: "https://oauth2.googleapis.com/token",
        userinfo_endpoint: Some("https://openidconnect.googleapis.com/v1/userinfo"),
        jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs"),
        default_scopes: &["openid", "email", "profile"],
    },
    Preset {
        name: "microsoft",
        kind: IdpKind::Oidc,
        display_name: "Microsoft",
        issuer: "https://login.microsoftonline.com/common/v2.0",
        authorization_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        userinfo_endpoint: Some("https://graph.microsoft.com/oidc/userinfo"),
        jwks_uri: Some("https://login.microsoftonline.com/common/discovery/v2.0/keys"),
        default_scopes: &["openid", "email", "profile"],
    },
    Preset {
        name: "apple",
        kind: IdpKind::Apple,
        display_name: "Apple",
        issuer: "https://appleid.apple.com",
        authorization_endpoint: "https://appleid.apple.com/auth/authorize",
        token_endpoint: "https://appleid.apple.com/auth/token",
        userinfo_endpoint: None,
        jwks_uri: Some("https://appleid.apple.com/auth/keys"),
        default_scopes: &["name", "email"],
    },
    Preset {
        name: "github",
        kind: IdpKind::GitHub,
        display_name: "GitHub",
        issuer: "https://github.com",
        authorization_endpoint: "https://github.com/login/oauth/authorize",
        token_endpoint: "https://github.com/login/oauth/access_token",
        userinfo_endpoint: Some("https://api.github.com/user"),
        jwks_uri: None,
        default_scopes: &["read:user", "user:email"],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_presets_lookup() {
        assert_eq!(lookup("google").expect("google preset").kind, IdpKind::Oidc);
        assert_eq!(
            lookup("microsoft").expect("microsoft preset").kind,
            IdpKind::Oidc
        );
        assert_eq!(lookup("apple").expect("apple preset").kind, IdpKind::Apple);
        assert_eq!(
            lookup("github").expect("github preset").kind,
            IdpKind::GitHub
        );
    }

    #[test]
    fn unknown_preset_is_none() {
        assert!(lookup("facebook").is_none());
        assert!(lookup("").is_none());
    }

    #[test]
    fn google_defaults_include_openid_scope() {
        let p = lookup("google").expect("preset");
        assert!(p.default_scopes.contains(&"openid"));
        assert_eq!(p.issuer, "https://accounts.google.com");
        assert!(p.jwks_uri.is_some());
    }

    #[test]
    fn github_has_no_jwks() {
        let p = lookup("github").expect("preset");
        assert!(p.jwks_uri.is_none());
        assert!(p.default_scopes.contains(&"read:user"));
    }

    #[test]
    fn apple_has_no_userinfo_endpoint() {
        let p = lookup("apple").expect("preset");
        assert!(p.userinfo_endpoint.is_none());
        assert_eq!(
            p.kind,
            IdpKind::Apple,
            "apple preset must use Apple kind, not generic OIDC"
        );
        assert!(
            p.default_scopes.contains(&"name"),
            "apple preset must include name scope"
        );
        assert!(
            p.default_scopes.contains(&"email"),
            "apple preset must include email scope"
        );
    }

    #[test]
    fn microsoft_points_at_v2_endpoints() {
        let p = lookup("microsoft").expect("preset");
        assert!(p.authorization_endpoint.contains("/v2.0/authorize"));
        assert!(p.token_endpoint.contains("/v2.0/token"));
    }
}
