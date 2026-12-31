use crate::core::{ClientId, UserId};
use crate::identity::{self as domain, CodeChallengeMethod};
use crate::protocol::proto::identity::v1 as pb;

impl From<&domain::OAuthClient> for pb::OAuthClient {
    fn from(c: &domain::OAuthClient) -> Self {
        use domain::AccessTokenAuthorization;
        let mode = match c.access_token_authorization() {
            AccessTokenAuthorization::Embedded => pb::AccessTokenAuthorization::Embedded as i32,
            AccessTokenAuthorization::Introspection => {
                pb::AccessTokenAuthorization::Introspection as i32
            }
            AccessTokenAuthorization::Decision => pb::AccessTokenAuthorization::Decision as i32,
        };
        Self {
            client_id: c.client_id().as_uuid().to_string(),
            client_name: c.client_name().to_string(),
            redirect_uris: c.redirect_uris().to_vec(),
            created_at: c.created_at().as_micros(),
            is_confidential: c.is_confidential(),
            grant_types: c.grant_types().to_vec(),
            access_token_authorization: mode,
            id_token_signed_response_alg: c.id_token_signed_response_alg().as_str().to_string(),
            dpop_bound_access_tokens: c.dpop_bound_access_tokens(),
            require_pkce: Some(c.require_pkce()),
            client_secret: None,
            trust_level: match c.trust_level() {
                domain::ClientTrustLevel::FirstParty => pb::ClientTrustLevel::FirstParty,
                domain::ClientTrustLevel::ThirdParty => pb::ClientTrustLevel::ThirdParty,
            } as i32,
            require_consent: c.require_consent(),
            backchannel_logout_uri: c.backchannel_logout_uri().map(str::to_string),
            frontchannel_logout_uri: c.frontchannel_logout_uri().map(str::to_string),
            post_logout_redirect_uris: c.post_logout_redirect_uris().to_vec(),
            slug: c.slug().to_string(),
            declared_scopes: c.declared_scopes().to_vec(),
        }
    }
}

pub(crate) fn client_page_to_proto(
    page: &crate::core::PagedResult<domain::OAuthClient>,
) -> pb::OAuthClientPage {
    let next = page.offset + page.items.len() as u64;
    let next_cursor = if next < page.total {
        Some(next.to_string())
    } else {
        None
    };
    pb::OAuthClientPage {
        items: page.items.iter().map(pb::OAuthClient::from).collect(),
        next_cursor,
    }
}

impl From<pb::RegisterClientRequest> for domain::RegisterClientRequest {
    fn from(r: pb::RegisterClientRequest) -> Self {
        use domain::AccessTokenAuthorization;
        let access_token_authorization =
            match pb::AccessTokenAuthorization::try_from(r.access_token_authorization) {
                Ok(pb::AccessTokenAuthorization::Introspection) => {
                    AccessTokenAuthorization::Introspection
                }
                Ok(pb::AccessTokenAuthorization::Decision) => AccessTokenAuthorization::Decision,
                _ => AccessTokenAuthorization::Embedded,
            };
        Self {
            client_name: r.client_name,
            redirect_uris: r.redirect_uris,
            cors_origins: Vec::new(),
            client_secret: r.client_secret,
            generated_client_secret: None,
            grant_types: if r.grant_types.is_empty() {
                crate::identity::oidc::default_grant_types()
            } else {
                r.grant_types
            },
            require_consent: true,
            client_logo_url: None,
            slug: None,
            trust_level: match pb::ClientTrustLevel::try_from(r.trust_level.unwrap_or(0)) {
                Ok(pb::ClientTrustLevel::FirstParty) => domain::ClientTrustLevel::FirstParty,
                _ => domain::ClientTrustLevel::ThirdParty,
            },
            declared_scopes: Vec::new(),
            consent_spans_orgs: false,
            access_token_authorization,
            jwks: None,
            jwks_uri: None,
            id_token_signed_response_alg: r.id_token_signed_response_alg,
            dpop_bound_access_tokens: false,
            mfa_required: None,
            require_pkce: true,
            ..domain::RegisterClientRequest::default()
        }
    }
}

pub(crate) fn proto_authorize_to_domain(
    r: pb::AuthorizationRequest,
) -> Result<domain::AuthorizationRequest, String> {
    let code_challenge_method = match r.code_challenge_method.as_deref() {
        Some("S256") => Some(CodeChallengeMethod::S256),
        Some(other) => return Err(format!("unsupported code_challenge_method: {other}")),
        None => None,
    };

    Ok(domain::AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: crate::identity::client_metadata::parse_client_id(&r.client_id)
            .ok_or_else(|| "invalid client_id".to_string())?,
        redirect_uri: r.redirect_uri,
        scope: r.scope,
        state: r.state,
        resource: None,
        response_type: r.response_type,
        user_id: UserId::new(if r.user_id.is_empty() {
            uuid::Uuid::nil()
        } else {
            uuid::Uuid::parse_str(&r.user_id).map_err(|_| "invalid user_id UUID".to_string())?
        }),
        code_challenge: r.code_challenge,
        code_challenge_method,
        nonce: r.nonce,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    })
}

impl From<&domain::AuthorizationResponse> for pb::AuthorizationResponse {
    fn from(r: &domain::AuthorizationResponse) -> Self {
        Self {
            code: r.code().to_string(),
            state: r.state().to_string(),
        }
    }
}

pub(crate) fn proto_token_exchange_to_domain(
    r: &pb::TokenExchangeRequest,
) -> Result<domain::TokenExchangeRequest, String> {
    Ok(domain::TokenExchangeRequest {
        client_id: crate::identity::client_metadata::parse_client_id(&r.client_id)
            .ok_or_else(|| "invalid client_id".to_string())?,
        code: r.code.clone(),
        redirect_uri: r.redirect_uri.clone(),
        code_verifier: r.code_verifier.clone(),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    })
}

pub(crate) fn proto_client_creds_to_domain(
    r: &pb::ClientCredentialsRequest,
) -> Result<domain::ClientCredentialsRequest, String> {
    Ok(domain::ClientCredentialsRequest {
        client_id: ClientId::new(
            uuid::Uuid::parse_str(&r.client_id)
                .map_err(|_| "invalid client_id UUID".to_string())?,
        ),
        client_secret: if r.client_secret.is_empty() {
            None
        } else {
            Some(r.client_secret.clone())
        },
        scope: r.scope.clone(),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    })
}

impl From<&domain::DeviceAuthorizationResponse> for pb::DeviceAuthorizationResponse {
    fn from(r: &domain::DeviceAuthorizationResponse) -> Self {
        Self {
            device_code: r.device_code.clone(),
            user_code: r.user_code.clone(),
            verification_uri: r.verification_uri.clone(),
            verification_uri_complete: r.verification_uri_complete.clone(),
            expires_in: r.expires_in,
            interval: r.interval,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Timestamp;

    #[test]
    fn oauth_client_to_proto() {
        let client = domain::OAuthClient::new(
            ClientId::generate(),
            "Test App".to_string(),
            vec!["https://app.example.com/callback".to_string()],
            Timestamp::from_micros(1_000_000),
        );
        let proto = pb::OAuthClient::from(&client);
        assert_eq!(proto.client_id, client.client_id().as_uuid().to_string());
        assert_eq!(proto.client_name, "Test App");
        assert_eq!(
            proto.redirect_uris,
            vec!["https://app.example.com/callback"]
        );
        assert!(!proto.is_confidential);
    }

    #[test]
    fn register_client_request_conversion() {
        let proto = pb::RegisterClientRequest {
            client_name: "My App".to_string(),
            redirect_uris: vec!["https://app.example.com/cb".to_string()],
            client_secret: Some("secret123".to_string()),
            grant_types: vec![],
            access_token_authorization: 0,
            trust_level: None,
            id_token_signed_response_alg: Some("RS256".to_string()),
            token_endpoint_auth_method: None,
        };
        let domain = domain::RegisterClientRequest::from(proto);
        assert_eq!(domain.client_name, "My App");
        assert_eq!(domain.client_secret.as_deref(), Some("secret123"));
        assert_eq!(
            domain.grant_types,
            vec!["authorization_code", "refresh_token"]
        );
        assert_eq!(
            domain.id_token_signed_response_alg.as_deref(),
            Some("RS256"),
            "the requested ID-token algorithm must reach the engine verbatim"
        );
    }

    #[test]
    fn oauth_client_conversion_reports_the_id_token_signing_alg() {
        let client = domain::OAuthClient::new(
            ClientId::generate(),
            "Alg App".to_string(),
            vec!["https://app.example.com/cb".to_string()],
            crate::core::Timestamp::from_micros(1),
        );
        let proto = pb::OAuthClient::from(&client);
        assert_eq!(proto.id_token_signed_response_alg, "EdDSA");
    }

    #[test]
    fn register_client_request_defaults_to_thirdparty_consent() {
        let proto = pb::RegisterClientRequest {
            client_name: "Proto App".to_string(),
            redirect_uris: vec!["https://app.example.com/cb".to_string()],
            client_secret: None,
            grant_types: vec![],
            access_token_authorization: 0,
            trust_level: None,
            id_token_signed_response_alg: None,
            token_endpoint_auth_method: None,
        };
        let domain = domain::RegisterClientRequest::from(proto);
        assert_eq!(
            domain.trust_level,
            domain::ClientTrustLevel::ThirdParty,
            "proto conversion must default to ThirdParty so consent is required"
        );
    }
}
