use axum::extract::{FromRequestParts, Query};
use axum::http::request::Parts;
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::protocol::scim::error::ScimError;

pub const MEDIA_TYPE: HeaderValue = HeaderValue::from_static("application/scim+json");

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";

pub const ENTERPRISE_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";

pub const LIST_RESPONSE_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

pub const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    #[serde(rename = "resourceType")]
    pub resource_type: String,
    pub created: String,
    #[serde(rename = "lastModified")]
    pub last_modified: String,
    pub location: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScimName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(
        rename = "familyName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub family_name: Option<String>,
    #[serde(rename = "givenName", default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimEmail {
    pub value: String,
    #[serde(
        default,
        deserialize_with = "optional_boolean_or_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub primary: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUser {
    #[serde(default = "default_user_schemas")]
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename = "externalId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub external_id: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(
        rename = "displayName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    #[serde(
        default,
        deserialize_with = "optional_boolean_or_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub active: Option<bool>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
}

fn default_user_schemas() -> Vec<String> {
    vec![USER_SCHEMA.to_string()]
}

pub fn boolean_or_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BooleanOrText {
        Boolean(bool),
        Text(String),
    }

    match BooleanOrText::deserialize(deserializer) {
        Ok(BooleanOrText::Boolean(value)) => Ok(value),
        Ok(BooleanOrText::Text(text)) if text.eq_ignore_ascii_case("true") => Ok(true),
        Ok(BooleanOrText::Text(text)) if text.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(D::Error::custom("active and primary must be boolean")),
    }
}

fn optional_boolean_or_text<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    #[derive(Deserialize)]
    struct Flag(#[serde(deserialize_with = "boolean_or_text")] bool);

    Ok(Option::<Flag>::deserialize(deserializer)?.map(|flag| flag.0))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimMember {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimGroup {
    #[serde(default = "default_group_schemas")]
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename = "externalId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub external_id: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<ScimMember>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
}

fn default_group_schemas() -> Vec<String> {
    vec![GROUP_SCHEMA.to_string()]
}

#[derive(Debug, Clone, Serialize)]
pub struct ListResponse<T: Serialize> {
    pub schemas: [&'static str; 1],
    #[serde(rename = "totalResults")]
    pub total_results: usize,
    #[serde(rename = "itemsPerPage")]
    pub items_per_page: usize,
    #[serde(rename = "startIndex")]
    pub start_index: usize,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}

impl<T: Serialize> ListResponse<T> {
    pub fn new(total: usize, start_index: usize, resources: Vec<T>) -> Self {
        Self {
            schemas: [LIST_RESPONSE_SCHEMA],
            total_results: total,
            items_per_page: resources.len(),
            start_index,
            resources,
        }
    }
}

impl<T: Serialize> IntoResponse for ListResponse<T> {
    fn into_response(self) -> Response {
        scim_json(&self)
    }
}

pub fn scim_json(body: &impl Serialize) -> Response {
    ([(header::CONTENT_TYPE, MEDIA_TYPE)], Json(body)).into_response()
}

#[derive(Deserialize)]
struct ListParameters {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<i64>,
    count: Option<i64>,
}

#[derive(Debug)]
pub struct ListQuery {
    pub filter: Option<String>,
    pub start: usize,
    pub count: usize,
}

impl<S: Send + Sync> FromRequestParts<S> for ListQuery {
    type Rejection = ScimError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ScimError> {
        let Query(asked) = Query::<ListParameters>::from_request_parts(parts, state)
            .await
            .map_err(|e| ScimError::invalid_value(e.body_text()))?;
        Ok(Self {
            filter: asked.filter,
            start: usize::try_from(asked.start_index.unwrap_or(1).max(1)).unwrap_or(usize::MAX),
            count: usize::try_from(asked.count.unwrap_or(100).clamp(0, MAX_COUNT))
                .unwrap_or_default(),
        })
    }
}

const MAX_COUNT: i64 = 200;

#[derive(Debug, Clone, Deserialize)]
pub struct PatchOp {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatchRequest {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(rename = "Operations", default)]
    pub operations: Vec<PatchOp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_deserializes_okta_style_payload() {
        let payload = r#"{
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "alice@example.com",
            "externalId": "okta-abc",
            "name": {"givenName": "Alice", "familyName": "Example"},
            "emails": [{"value": "alice@example.com", "primary": true, "type": "work"}],
            "active": true
        }"#;
        let u: ScimUser = serde_json::from_str(payload).expect("parse");
        assert_eq!(u.user_name, "alice@example.com");
        assert_eq!(u.external_id.as_deref(), Some("okta-abc"));
        assert_eq!(
            u.name.as_ref().expect("name present").given_name.as_deref(),
            Some("Alice")
        );
        assert_eq!(u.emails.len(), 1);
        assert_eq!(u.active, Some(true));
    }

    #[test]
    fn user_active_tells_absent_from_stated() {
        for (payload, active) in [
            (r#"{"userName": "a@b.c"}"#, None),
            (r#"{"userName": "a@b.c", "active": null}"#, None),
            (r#"{"userName": "a@b.c", "active": true}"#, Some(true)),
            (r#"{"userName": "a@b.c", "active": "False"}"#, Some(false)),
        ] {
            let u: ScimUser = serde_json::from_str(payload).expect("parse");
            assert_eq!(u.active, active, "{payload}");
        }
    }

    #[test]
    fn group_deserializes_with_members() {
        let payload = r#"{
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "Engineering",
            "members": [{"value": "user-uuid-1", "display": "Alice"}]
        }"#;
        let g: ScimGroup = serde_json::from_str(payload).expect("parse");
        assert_eq!(g.display_name, "Engineering");
        assert_eq!(g.members.len(), 1);
    }

    #[test]
    fn list_response_emits_envelope() {
        let resources: Vec<ScimUser> = vec![];
        let list = ListResponse::new(0, 1, resources);
        let json = serde_json::to_value(&list).expect("serialize");
        assert_eq!(json["totalResults"], 0);
        assert_eq!(json["startIndex"], 1);
        assert_eq!(json["schemas"][0], LIST_RESPONSE_SCHEMA);
    }

    #[test]
    fn patch_op_parses_simple_replace() {
        let payload = r#"{"op": "replace", "path": "active", "value": false}"#;
        let op: PatchOp = serde_json::from_str(payload).expect("parse");
        assert_eq!(op.op, "replace");
        assert_eq!(op.path.as_deref(), Some("active"));
        assert_eq!(op.value, Some(serde_json::json!(false)));
    }
}
