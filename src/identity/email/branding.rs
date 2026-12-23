use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailBranding {
    pub accent_color: Option<String>,
    pub support_email: Option<String>,
    pub custom_footer_text: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailBrandingYaml {
    accent_color: Option<String>,
    support_email: Option<String>,
    custom_footer_text: Option<String>,
}

pub(crate) fn branding_from_yaml<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<EmailBranding>, D::Error> {
    let yaml = Option::<EmailBrandingYaml>::deserialize(deserializer)?;
    Ok(yaml.map(|yaml| EmailBranding {
        accent_color: yaml.accent_color,
        support_email: yaml.support_email,
        custom_footer_text: yaml.custom_footer_text,
    }))
}

impl EmailBranding {
    pub fn merge(global: &Self, realm: &Self) -> Self {
        Self {
            accent_color: realm
                .accent_color
                .clone()
                .or_else(|| global.accent_color.clone()),
            support_email: realm
                .support_email
                .clone()
                .or_else(|| global.support_email.clone()),
            custom_footer_text: realm
                .custom_footer_text
                .clone()
                .or_else(|| global.custom_footer_text.clone()),
        }
    }

    pub fn accent_color_or_default(&self) -> &str {
        self.accent_color.as_deref().unwrap_or(DEFAULT_ACCENT_COLOR)
    }
}

const DEFAULT_ACCENT_COLOR: &str = "#E85D04";

#[derive(Clone, Debug)]
pub(crate) struct ResolvedBranding {
    pub product_name: String,
    pub logo_url: Option<String>,
    pub logo_svg_inline: Option<String>,
    pub accent_color: String,
    pub support_email: Option<String>,
    pub custom_footer_text: Option<String>,
}

impl ResolvedBranding {
    pub(super) fn from_branding(
        branding: &EmailBranding,
        product_name: &str,
        logo_url: Option<&str>,
    ) -> Self {
        Self {
            product_name: product_name.to_string(),
            logo_url: logo_url.map(str::to_string),
            logo_svg_inline: None,
            accent_color: branding.accent_color_or_default().to_string(),
            support_email: branding.support_email.clone(),
            custom_footer_text: branding.custom_footer_text.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_global_only() {
        let global = EmailBranding {
            accent_color: Some("#FF0000".to_string()),
            ..Default::default()
        };
        let realm = EmailBranding::default();

        let merged = EmailBranding::merge(&global, &realm);
        assert_eq!(merged.accent_color.as_deref(), Some("#FF0000"));
    }

    #[test]
    fn merge_realm_overrides_global() {
        let global = EmailBranding {
            accent_color: Some("#111111".to_string()),
            support_email: Some("global@example.com".to_string()),
            ..Default::default()
        };
        let realm = EmailBranding {
            accent_color: Some("#222222".to_string()),
            ..Default::default()
        };

        let merged = EmailBranding::merge(&global, &realm);
        assert_eq!(merged.accent_color.as_deref(), Some("#222222"));
        assert_eq!(merged.support_email.as_deref(), Some("global@example.com"));
    }

    #[test]
    fn merge_both_none_uses_defaults() {
        let merged = EmailBranding::merge(&EmailBranding::default(), &EmailBranding::default());
        assert_eq!(merged.accent_color_or_default(), "#E85D04");
    }

    #[test]
    fn accent_color_or_default_returns_brand_color() {
        let b = EmailBranding::default();
        assert_eq!(b.accent_color_or_default(), "#E85D04");
    }

    #[test]
    fn resolved_branding_from_defaults() {
        let b = EmailBranding::default();
        let resolved = ResolvedBranding::from_branding(&b, "Hearth", None);
        assert_eq!(resolved.product_name, "Hearth");
        assert_eq!(resolved.accent_color, "#E85D04");
        assert!(resolved.logo_url.is_none());
        assert!(resolved.logo_svg_inline.is_none());
        assert!(resolved.support_email.is_none());
    }

    #[test]
    fn resolved_branding_with_custom_values() {
        let b = EmailBranding {
            accent_color: Some("#ABC123".to_string()),
            support_email: Some("help@example.com".to_string()),
            custom_footer_text: Some("Custom footer".to_string()),
        };
        let resolved =
            ResolvedBranding::from_branding(&b, "Acme", Some("https://acme.com/logo.png"));
        assert_eq!(resolved.product_name, "Acme");
        assert_eq!(
            resolved.logo_url.as_deref(),
            Some("https://acme.com/logo.png")
        );
        assert_eq!(resolved.accent_color, "#ABC123");
        assert_eq!(resolved.support_email.as_deref(), Some("help@example.com"));
    }

    #[test]
    fn branding_serde_round_trip() {
        let b = EmailBranding {
            accent_color: Some("#ABC123".to_string()),
            support_email: Some("help@example.com".to_string()),
            custom_footer_text: Some("Custom footer".to_string()),
        };
        let json = serde_json::to_string(&b).expect("serialize");
        let deserialized: EmailBranding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(b, deserialized);
    }
}
