use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailTemplateBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_body: Option<String>,
}

impl EmailTemplateBody {
    pub fn is_empty(&self) -> bool {
        self.subject.is_none() && self.html_body.is_none() && self.text_body.is_none()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalizedEmailTemplate {
    #[serde(default)]
    pub default: EmailTemplateBody,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub locales: HashMap<String, EmailTemplateBody>,
}

impl LocalizedEmailTemplate {
    pub fn resolve(&self, locale: Option<&str>) -> &EmailTemplateBody {
        if let Some(tag) = locale {
            if let Some(body) = self.locales.get(tag) {
                return body;
            }
            if let Some(lang) = tag.split('-').next() {
                if let Some(body) = self.locales.get(lang) {
                    return body;
                }
            }
        }
        &self.default
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_body(subject: &str) -> EmailTemplateBody {
        EmailTemplateBody {
            subject: Some(subject.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn resolve_exact_locale() {
        let mut t = LocalizedEmailTemplate::default();
        t.locales.insert("fr".to_string(), make_body("Bonjour"));
        assert_eq!(t.resolve(Some("fr")).subject.as_deref(), Some("Bonjour"));
    }

    #[test]
    fn resolve_language_prefix_fallback() {
        let mut t = LocalizedEmailTemplate::default();
        t.locales.insert("pt".to_string(), make_body("Olá"));
        assert_eq!(t.resolve(Some("pt-BR")).subject.as_deref(), Some("Olá"));
    }

    #[test]
    fn resolve_falls_back_to_default() {
        let t = LocalizedEmailTemplate {
            default: make_body("Hello"),
            ..Default::default()
        };
        assert_eq!(t.resolve(None).subject.as_deref(), Some("Hello"));
        assert_eq!(t.resolve(Some("de")).subject.as_deref(), Some("Hello"));
    }

    #[test]
    fn resolve_exact_beats_prefix() {
        let mut t = LocalizedEmailTemplate::default();
        t.locales.insert("pt".to_string(), make_body("Generic PT"));
        t.locales
            .insert("pt-BR".to_string(), make_body("BR Portuguese"));
        assert_eq!(
            t.resolve(Some("pt-BR")).subject.as_deref(),
            Some("BR Portuguese")
        );
    }

    #[test]
    fn is_empty_true_for_default() {
        assert!(EmailTemplateBody::default().is_empty());
    }

    #[test]
    fn is_empty_false_when_subject_set() {
        assert!(!make_body("hi").is_empty());
    }

    #[test]
    fn serde_round_trip() {
        let mut t = LocalizedEmailTemplate::default();
        t.default.subject = Some("Default".to_string());
        t.locales
            .insert("fr".to_string(), make_body("Bonjour en français"));

        let json = serde_json::to_string(&t).expect("serialize");
        let back: LocalizedEmailTemplate = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(t, back);
    }
}
