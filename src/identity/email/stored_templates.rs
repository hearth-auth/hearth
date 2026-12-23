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
pub struct LocalizedEmailTemplate {
    #[serde(default)]
    pub default: EmailTemplateBody,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_empty_only_without_any_part() {
        assert!(EmailTemplateBody::default().is_empty());
        let body = EmailTemplateBody {
            subject: Some("hi".to_string()),
            ..Default::default()
        };
        assert!(!body.is_empty());
    }

    #[test]
    fn a_template_stored_by_an_earlier_version_is_still_readable() {
        let stored = r#"{"default":{"subject":"Hello"},"locales":{"fr":{"subject":"Bonjour"}}}"#;
        let template: LocalizedEmailTemplate = serde_json::from_str(stored).expect("readable");
        assert_eq!(template.default.subject.as_deref(), Some("Hello"));
    }
}
