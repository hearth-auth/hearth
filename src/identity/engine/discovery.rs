use crate::identity::oidc::OidcDiscoveryDocument;

use super::{client_jwks, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn build_discovery_document(issuer: &str) -> OidcDiscoveryDocument {
        let client_assertion_algs = || {
            client_jwks::CLIENT_ASSERTION_ALGS
                .iter()
                .map(|alg| (*alg).to_string())
                .collect::<Vec<_>>()
        };
        OidcDiscoveryDocument {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            response_types_supported: vec!["code".to_string()],
            response_modes_supported: vec!["query".to_string(), "fragment".to_string()],
            subject_types_supported: vec!["public".to_string()],
            id_token_signing_alg_values_supported:
                crate::identity::oidc::IdTokenSigningAlg::SUPPORTED
                    .iter()
                    .map(|alg| alg.as_str().to_string())
                    .collect(),
            scopes_supported: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            claims_supported: vec![
                "sub".to_string(),
                "iss".to_string(),
                "aud".to_string(),
                "exp".to_string(),
                "iat".to_string(),
                "nonce".to_string(),
                "email".to_string(),
                "email_verified".to_string(),
                "name".to_string(),
            ],
            token_endpoint_auth_methods_supported: vec![
                "none".to_string(),
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            prompt_values_supported: ["none", "login", "consent", "select_account"]
                .map(str::to_string)
                .to_vec(),
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
                "client_credentials".to_string(),
                "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ],
            registration_endpoint: Some(format!("{issuer}/register")),
            device_authorization_endpoint: Some(format!("{issuer}/device_authorization")),
            revocation_endpoint: Some(format!("{issuer}/revoke")),
            introspection_endpoint: Some(format!("{issuer}/introspect")),
            revocation_endpoint_auth_methods_supported: vec![
                "none".to_string(),
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            introspection_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            token_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            revocation_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            introspection_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            authorization_response_iss_parameter_supported: true,
            end_session_endpoint: Some(format!("{issuer}/end_session")),
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
            frontchannel_logout_supported: true,
            frontchannel_logout_session_supported: true,
            pushed_authorization_request_endpoint: Some(format!("{issuer}/as/par")),
            dpop_signing_alg_values_supported: vec!["ES256".to_string(), "EdDSA".to_string()],
            request_object_signing_alg_values_supported: vec![
                "RS256".to_string(),
                "PS256".to_string(),
                "ES256".to_string(),
                "EdDSA".to_string(),
            ],
            request_parameter_supported: true,
            request_uri_parameter_supported: false,
            client_id_metadata_document_supported: false,
        }
    }
}
