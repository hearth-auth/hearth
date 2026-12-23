use hearth::protocol::web::openapi::{MERGED_SPEC_JSON, SUPPLEMENT_SPEC};
use serde_json::Value;

fn merged() -> Value {
    serde_json::from_str(MERGED_SPEC_JSON).expect("MERGED_SPEC_JSON must be valid JSON")
}

#[test]
fn merged_spec_is_openapi3() {
    let v = merged();
    assert_eq!(
        v["openapi"].as_str().unwrap_or(""),
        "3.0.3",
        "merged spec must declare openapi: 3.0.3"
    );
}

#[test]
fn merged_spec_has_info_title() {
    let v = merged();
    let title = v["info"]["title"].as_str().unwrap_or("");
    assert!(
        !title.is_empty(),
        "merged spec must have a non-empty info.title"
    );
    assert!(
        !title.contains("supplement"),
        "merged spec title must not say 'supplement': got {title}"
    );
}

#[test]
fn merged_spec_has_paths_object() {
    let v = merged();
    let paths = v["paths"]
        .as_object()
        .expect("merged spec must have 'paths' object");
    assert!(
        paths.len() > 30,
        "merged spec should have >30 paths, got {}",
        paths.len()
    );
}

#[test]
fn supplement_spec_parses_as_valid_yaml() {
    let v: serde_norway::Value =
        serde_norway::from_str(SUPPLEMENT_SPEC).expect("SUPPLEMENT_SPEC must be valid YAML");
    assert!(v.is_mapping(), "supplement must be a YAML mapping at root");
}

#[test]
fn supplement_routes_present_in_merged_spec() {
    let v = merged();
    let paths = v["paths"].as_object().expect("paths");

    let supplement_paths = [
        "/health",
        "/healthz",
        "/readyz",
        "/metrics",
        "/.well-known/openid-configuration",
        "/.well-known/jwks.json",
        "/jwks",
        "/token",
        "/authorize",
        "/revoke",
        "/introspect",
        "/userinfo",
        "/v1/me/permissions",
        "/webauthn/register/begin",
        "/webauthn/register/complete",
        "/webauthn/auth/begin",
        "/webauthn/auth/complete",
        "/webauthn/credentials",
        "/scim/v2/Users",
        "/scim/v2/Groups",
        "/realms/{realm_name}/scim/v2/Users",
        "/realms/{realm_name}/scim/v2/Users/{id}",
        "/realms/{realm_name}/scim/v2/Groups",
        "/realms/{realm_name}/scim/v2/Groups/{id}",
        "/realms/{realm_name}/scim/v2/ServiceProviderConfig",
        "/realms/{realm_name}/scim/v2/ResourceTypes",
        "/realms/{realm_name}/scim/v2/Schemas",
        "/admin/bootstrap",
        "/openapi.json",
        "/openapi.yaml",
        "/docs",
    ];

    let mut missing = Vec::new();
    for path in supplement_paths {
        if !paths.contains_key(path) {
            missing.push(path);
        }
    }
    assert!(
        missing.is_empty(),
        "supplement routes missing from merged spec: {missing:?}"
    );
}

#[test]
fn proto_derived_routes_present_in_merged_spec() {
    let v = merged();
    let paths = v["paths"].as_object().expect("paths");

    let proto_paths = [
        "/admin/users",
        "/admin/users/{id}",
        "/admin/users/{id}/password-email",
        "/admin/realms",
        "/admin/realms/{id}",
        "/admin/applications",
        "/admin/applications/{client_id}",
        "/admin/realms/{id}/suspend",
        "/admin/users/{user_id}/consents",
        "/admin/users/{user_id}/effective-permissions",
    ];

    let mut missing = Vec::new();
    for path in proto_paths {
        if !paths.contains_key(path) {
            missing.push(path);
        }
    }
    assert!(
        missing.is_empty(),
        "proto-derived routes missing from merged spec: {missing:?}"
    );
}

#[test]
fn former_grpc_only_admin_routes_are_documented() {
    let v = merged();
    let paths = v["paths"].as_object().expect("paths");
    let expected: &[(&str, &[&str])] = &[
        ("/admin/organizations", &["get", "post"]),
        ("/admin/organizations/{id}", &["get", "patch", "delete"]),
        (
            "/admin/organizations/{id}/members/{user_id}/roles",
            &["get", "post"],
        ),
        (
            "/admin/organizations/{id}/members/{user_id}/roles/{role_name}",
            &["delete"],
        ),
        ("/admin/groups/{id}/roles", &["post"]),
        ("/admin/roles/{id}/members", &["get"]),
        ("/admin/users/{id}/permissions", &["get", "post"]),
        ("/admin/users/{id}/permissions/{permission}", &["delete"]),
        ("/admin/permissions", &["get"]),
        ("/admin/audit/verify", &["post"]),
    ];
    for (path, methods) in expected {
        let item = paths
            .get(*path)
            .unwrap_or_else(|| panic!("{path} is missing from the merged spec"));
        for m in *methods {
            assert!(item.get(*m).is_some(), "{path} must document {m}");
        }
    }
}

#[test]
fn docs_path_has_get_operation() {
    let v = merged();
    assert!(
        v["paths"]["/docs"]["get"].is_object(),
        "/docs must have a GET operation for Swagger UI"
    );
}

#[test]
fn yaml_managed_realm_writes_are_not_documented() {
    let v = merged();
    let paths = v["paths"].as_object().expect("paths");

    let mut advertised = Vec::new();
    for (path, item) in paths {
        for (method, op) in item.as_object().into_iter().flatten() {
            let id = op["operationId"].as_str().unwrap_or_default();
            if matches!(
                id,
                "IdentityAdminService_CreateRealm" | "IdentityAdminService_UpdateRealm"
            ) {
                advertised.push(format!("{method} {path} ({id})"));
            }
        }
    }
    assert!(
        advertised.is_empty(),
        "realm writes must not be documented: {advertised:?}"
    );

    assert!(v["paths"]["/admin/realms"]["get"].is_object(), "ListRealms");
    assert!(
        v["paths"]["/admin/realms/{id}"]["get"].is_object(),
        "GetRealm"
    );
    assert!(
        v["paths"]["/admin/realms/{id}"]["delete"].is_object(),
        "DeleteRealm"
    );
}

#[test]
fn client_create_routes_document_201_and_regeneration_200() {
    let v = merged();
    for path in ["/admin/applications", "/clients", "/register"] {
        let responses = v["paths"][path]["post"]["responses"]
            .as_object()
            .unwrap_or_else(|| panic!("POST {path} has responses"));
        assert!(responses.contains_key("201"), "POST {path}: {responses:?}");
        assert!(!responses.contains_key("200"), "POST {path}: {responses:?}");
    }
    let regen = &v["paths"]["/admin/applications/{client_id}/regenerate-secret"]["post"];
    assert_eq!(
        regen["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/v1OAuthClient",
        "{regen}"
    );
}

#[test]
fn passkey_completion_names_the_user_and_promises_no_token() {
    let v = merged();
    let ok = &v["paths"]["/webauthn/auth/complete"]["post"]["responses"]["200"];
    let mut fields: Vec<&str> = ok["content"]["application/json"]["schema"]["properties"]
        .as_object()
        .expect("the 200 answer has a schema")
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["credential_id", "sign_count", "user_id"]);
}
