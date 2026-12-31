use serde::{Deserialize, Serialize};

use crate::core::{ClientId, RealmId, UserId};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Actor {
    User(UserId),
    Client(ClientId),
    ProvisioningToken(RealmId),
    System,
    Anonymous,
}

impl Actor {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Actor::User(id) => id.as_uuid().to_string(),
            Actor::Client(id) => id.as_uuid().to_string(),
            Actor::ProvisioningToken(realm) => format!("scim_token:{}", realm.as_uuid()),
            Actor::System => "system".to_string(),
            Actor::Anonymous => "anonymous".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditContext {
    pub actor: Actor,
    pub metadata: Option<AuditMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditMetadata(serde_json::Value);

impl AuditMetadata {
    #[must_use]
    pub fn of(fields: &impl Serialize) -> Self {
        Self(serde_json::to_value(fields).unwrap_or_default())
    }

    #[must_use]
    pub fn with(mut self, fields: &impl Serialize) -> Self {
        if let (Some(map), Ok(serde_json::Value::Object(extra))) =
            (self.0.as_object_mut(), serde_json::to_value(fields))
        {
            map.extend(extra);
        }
        self
    }

    pub(crate) fn into_json(self) -> serde_json::Value {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::AuditMetadata;

    #[derive(Serialize)]
    struct Change<'a> {
        old: &'a str,
        new: &'a str,
    }

    #[derive(Serialize)]
    struct Via {
        via: &'static str,
    }

    #[test]
    fn metadata_is_written_as_an_object_in_field_name_order() {
        let metadata = AuditMetadata::of(&Change { old: "a", new: "b" });
        assert_eq!(metadata.into_json().to_string(), r#"{"new":"b","old":"a"}"#);
    }

    #[test]
    fn with_adds_fields_and_replaces_a_field_of_the_same_name() {
        let metadata = AuditMetadata::of(&Change { old: "a", new: "b" })
            .with(&Via { via: "admin" })
            .with(&Change { old: "a", new: "c" });
        assert_eq!(
            metadata.into_json().to_string(),
            r#"{"new":"c","old":"a","via":"admin"}"#
        );
    }

    #[test]
    fn with_leaves_metadata_that_is_not_an_object_unchanged() {
        let metadata = AuditMetadata::of(&"note").with(&Via { via: "admin" });
        assert_eq!(metadata.into_json().to_string(), r#""note""#);
    }
}
