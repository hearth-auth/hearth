use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::core::ClientId;
use crate::identity::federation::{FedHttpRequest, FederationHttpTransport};
use crate::identity::oidc::GRANT_AUTHORIZATION_CODE;
use crate::identity::IdentityError;

pub(crate) const FRESH_MICROS: i64 = 60 * 60 * 1_000_000;
const MAX_URL_BYTES: usize = 512;
const MAX_DOCUMENT_BYTES: usize = 10 * 1024;

#[must_use]
pub fn parse_client_id(raw: &str) -> Option<ClientId> {
    match uuid::Uuid::parse_str(raw) {
        Ok(uuid) => Some(ClientId::new(uuid)),
        Err(_) => client_id_of_url(raw),
    }
}

#[must_use]
pub fn client_id_of_url(url: &str) -> Option<ClientId> {
    url_host(url)?;
    let mut hash = Sha256::new();
    hash.update(b"client-id-metadata-document:");
    hash.update(url.as_bytes());
    let digest = hash.finalize();
    let bytes = digest.first_chunk::<16>()?;
    Some(ClientId::new(
        uuid::Builder::from_custom_bytes(*bytes).into_uuid(),
    ))
}

#[must_use]
pub fn url_host(url: &str) -> Option<&str> {
    let (authority, path) = url.strip_prefix("https://")?.split_once('/')?;
    let host_ok = !authority.is_empty()
        && authority
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b':'));
    let path_ok = path
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\' | b'%'))
        && !path.split('/').any(|segment| matches!(segment, "." | ".."));
    (url.len() <= MAX_URL_BYTES && host_ok && path_ok).then_some(authority)
}

#[derive(Deserialize)]
struct Document {
    client_id: String,
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
}

pub(crate) struct ClientMetadata {
    pub(crate) name: String,
    pub(crate) redirect_uris: Vec<String>,
}

pub(crate) fn fetch(
    http: &dyn FederationHttpTransport,
    url: &str,
) -> Result<ClientMetadata, IdentityError> {
    let response = http
        .send(&FedHttpRequest {
            method: "GET",
            url: url.to_string(),
            headers: vec![("Accept".to_string(), "application/json".to_string())],
            body: Vec::new(),
            content_type: None,
        })
        .map_err(|e| {
            tracing::warn!(error = %e, "client metadata document: fetch failed");
            refused("it could not be fetched")
        })?;
    if response.status != 200 {
        return Err(refused("its address did not answer 200"));
    }
    if response.body.len() > MAX_DOCUMENT_BYTES {
        return Err(refused("it is larger than 10 KB"));
    }
    let document: Document =
        serde_json::from_str(&response.body).map_err(|_| refused("it is not valid metadata"))?;
    check(url, document)
}

fn check(url: &str, document: Document) -> Result<ClientMetadata, IdentityError> {
    if document.client_id != url {
        return Err(refused("its client_id is not its own address"));
    }
    if document
        .token_endpoint_auth_method
        .is_some_and(|method| method != "none")
    {
        return Err(refused("token_endpoint_auth_method must be none"));
    }
    let lists = |values: Option<Vec<String>>, wanted: &str| {
        values.is_none_or(|values| values.iter().any(|value| value == wanted))
    };
    if !lists(document.grant_types, GRANT_AUTHORIZATION_CODE)
        || !lists(document.response_types, "code")
    {
        return Err(refused("it does not allow the authorization code flow"));
    }
    let host = url_host(url).ok_or_else(|| refused("its address is not allowed"))?;
    Ok(ClientMetadata {
        name: document.client_name.unwrap_or_else(|| host.to_string()),
        redirect_uris: document.redirect_uris,
    })
}

#[must_use]
pub fn web_origins(redirect_uris: &[String]) -> Vec<String> {
    let mut origins: Vec<String> = redirect_uris
        .iter()
        .filter_map(|uri| {
            let (scheme, rest) = uri.split_once("://")?;
            let host = rest.split(['/', '?']).next()?;
            (matches!(scheme, "https" | "http") && !host.is_empty())
                .then(|| format!("{scheme}://{host}"))
        })
        .collect();
    origins.sort();
    origins.dedup();
    origins
}

pub(crate) fn refused(why: &str) -> IdentityError {
    IdentityError::InvalidInput {
        reason: format!("the client metadata document cannot be used: {why}"),
    }
}

#[cfg(test)]
mod tests;
