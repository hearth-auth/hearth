use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::protocol::http::AppState;
use crate::protocol::scim::auth::authenticate_discovery as authenticate;
use crate::protocol::scim::error::ScimError;
use crate::protocol::scim::mount::{ResourceIdPath, ScimBase};
use crate::protocol::scim::types::{scim_json, ListResponse, GROUP_SCHEMA, USER_SCHEMA};

pub async fn service_provider_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = authenticate(&headers, &state).await {
        return err.into_response();
    }
    scim_json(&json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://hearth.dev/docs/scim",
        "patch":         { "supported": true  },
        "bulk":          { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter":        { "supported": true,  "maxResults": 200 },
        "changePassword":{ "supported": false },
        "sort":          { "supported": false },
        "etag":          { "supported": true  },
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "Bearer Token",
                "description": "Realm-scoped SCIM bearer token configured in Hearth.",
                "specUri": "https://www.rfc-editor.org/rfc/rfc6750"
            }
        ]
    }))
}

pub async fn resource_types(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
) -> Response {
    listed(&headers, &state, all_resource_types(&base)).await
}

pub async fn resource_type(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    one_of(&headers, &state, all_resource_types(&base), &id).await
}

pub async fn schemas(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
) -> Response {
    listed(&headers, &state, all_schemas(&base)).await
}

pub async fn schema(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    one_of(&headers, &state, all_schemas(&base), &id).await
}

async fn listed(headers: &HeaderMap, state: &AppState, all: Vec<serde_json::Value>) -> Response {
    if let Err(err) = authenticate(headers, state).await {
        return err.into_response();
    }
    ListResponse::new(all.len(), 1, all).into_response()
}

async fn one_of(
    headers: &HeaderMap,
    state: &AppState,
    all: Vec<serde_json::Value>,
    id: &str,
) -> Response {
    if let Err(err) = authenticate(headers, state).await {
        return err.into_response();
    }
    let found = all.into_iter().find(|one| {
        one["id"]
            .as_str()
            .is_some_and(|i| i.eq_ignore_ascii_case(id))
    });
    found.map_or_else(
        || ScimError::not_found("there is no definition with this id").into_response(),
        |one| scim_json(&one),
    )
}

fn meta(base: &ScimBase, kind: &str, collection: &str, id: &str) -> serde_json::Value {
    json!({
        "resourceType": kind,
        "location": format!("{}/{id}", base.collection(collection)),
    })
}

fn all_resource_types(base: &ScimBase) -> Vec<serde_json::Value> {
    [
        ("User", "/Users", "A Hearth user.", USER_SCHEMA),
        (
            "Group",
            "/Groups",
            "A Hearth organization (SCIM Group).",
            GROUP_SCHEMA,
        ),
    ]
    .into_iter()
    .map(|(name, endpoint, description, schema)| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name,
            "name": name,
            "endpoint": endpoint,
            "description": description,
            "schema": schema,
            "meta": meta(base, "ResourceType", "ResourceTypes", name),
        })
    })
    .collect()
}

fn all_schemas(base: &ScimBase) -> Vec<serde_json::Value> {
    let mut all = vec![user_schema(), group_schema()];
    for schema in &mut all {
        let id = schema["id"].as_str().unwrap_or_default().to_string();
        schema["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:Schema"]);
        schema["meta"] = meta(base, "Schema", "Schemas", &id);
    }
    all
}

fn user_schema() -> serde_json::Value {
    json!({
        "id": USER_SCHEMA,
        "name": "User",
        "description": "Hearth User resource.",
        "attributes": [
            {"name": "userName", "type": "string", "required": true,  "uniqueness": "server", "mutability": "readWrite"},
            {"name": "externalId","type": "string", "required": false, "uniqueness": "server", "mutability": "readWrite"},
            {"name": "displayName","type": "string", "required": false, "mutability": "readWrite"},
            {"name": "active",    "type": "boolean", "required": false, "mutability": "readWrite"},
            {"name": "name",      "type": "complex", "required": false,
             "subAttributes": [
                 {"name": "givenName",  "type": "string", "mutability": "readWrite"},
                 {"name": "familyName", "type": "string", "mutability": "readWrite"}
             ]},
            {"name": "emails", "type": "complex", "multiValued": true,
             "subAttributes": [
                 {"name": "value",   "type": "string"},
                 {"name": "primary", "type": "boolean"},
                 {"name": "type",    "type": "string"}
             ]}
        ]
    })
}

fn group_schema() -> serde_json::Value {
    json!({
        "id": GROUP_SCHEMA,
        "name": "Group",
        "description": "Hearth organization exposed as a SCIM Group.",
        "attributes": [
            {"name": "displayName","type": "string", "required": true, "uniqueness": "none", "mutability": "readWrite"},
            {"name": "externalId", "type": "string", "required": false, "uniqueness": "server", "mutability": "readWrite"},
            {"name": "members", "type": "complex", "multiValued": true, "mutability": "readWrite",
             "subAttributes": [
                 {"name": "value",   "type": "string"},
                 {"name": "display", "type": "string"},
                 {"name": "type",    "type": "string"}
             ]}
        ]
    })
}
