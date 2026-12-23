use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::Json;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::protocol::scim::error::ScimError;
use crate::protocol::scim::types::{GROUP_SCHEMA, USER_SCHEMA};

pub struct ScimBody<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ScimBody<T> {
    type Rejection = ScimError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(body) = Json::<Value>::from_request(request, state).await.map_err(
            |rejection| match rejection.status() {
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                    ScimError::invalid_syntax(rejection.body_text())
                }
                status => ScimError::new(status, rejection.body_text()),
            },
        )?;
        serde_json::from_value(with_known_names(body)?)
            .map(Self)
            .map_err(|e| ScimError::invalid_syntax(e.to_string()))
    }
}

const NAMES: [&str; 20] = [
    "schemas",
    "id",
    "externalId",
    "meta",
    "userName",
    "displayName",
    "name",
    "formatted",
    "familyName",
    "givenName",
    "emails",
    "value",
    "primary",
    "type",
    "active",
    "members",
    "display",
    "Operations",
    "op",
    "path",
];

pub fn without_schema(name: &str) -> &str {
    [USER_SCHEMA, GROUP_SCHEMA]
        .iter()
        .find_map(|schema| {
            let (prefix, rest) = name.split_at_checked(schema.len())?;
            rest.strip_prefix(':')
                .filter(|_| prefix.eq_ignore_ascii_case(schema))
        })
        .unwrap_or(name)
}

fn known_name(name: &str) -> &str {
    let name = without_schema(name);
    NAMES
        .into_iter()
        .find(|known| known.eq_ignore_ascii_case(name))
        .unwrap_or(name)
}

fn with_known_names(value: Value) -> Result<Value, ScimError> {
    match value {
        Value::Array(items) => items.into_iter().map(with_known_names).collect(),
        Value::Object(attributes) => {
            let mut out = Map::new();
            collect_attributes(attributes, &mut out)?;
            Ok(Value::Object(out))
        }
        other => Ok(other),
    }
}

fn collect_attributes(
    attributes: Map<String, Value>,
    out: &mut Map<String, Value>,
) -> Result<(), ScimError> {
    for (name, value) in attributes {
        let is_schema = [USER_SCHEMA, GROUP_SCHEMA]
            .iter()
            .any(|schema| schema.eq_ignore_ascii_case(&name));
        match value {
            Value::Object(nested) if is_schema => collect_attributes(nested, out)?,
            value => {
                let known = known_name(&name);
                if out
                    .insert(known.to_string(), with_known_names(value)?)
                    .is_some()
                {
                    return Err(ScimError::invalid_syntax(format!(
                        "the request names '{known}' more than once"
                    )));
                }
            }
        }
    }
    Ok(())
}
