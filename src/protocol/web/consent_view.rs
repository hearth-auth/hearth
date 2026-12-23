use std::collections::BTreeMap;

use axum::response::Response;

use crate::core::RealmId;
use crate::identity::{ConsentKey, ConsentRecord};
use crate::rbac::{ProtectedResource, ScopeBundle};

use super::{handlers_common, WebState};

pub struct ConsentView {
    pub organization: Option<String>,
    pub resource: Option<ConsentResource>,
    pub scopes: Vec<ConsentScope>,
    pub claims: Vec<ConsentItem>,
}

pub struct ConsentResource {
    pub display_name: String,
    pub uri: String,
}

pub struct ConsentScope {
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub permissions: Vec<ConsentItem>,
    pub previously_granted: bool,
}

pub struct ConsentItem {
    pub name: String,
    pub detail: String,
    pub is_new: bool,
}

impl ConsentView {
    pub(super) async fn load(
        state: &WebState,
        realm_id: &RealmId,
        key: &ConsentKey,
        scopes: &[String],
    ) -> Result<Self, Response> {
        let failed = |e| {
            tracing::warn!(error = %e, "consent view: a lookup failed");
            handlers_common::server_error()
        };
        let preview = state.identity.consent_preview(realm_id, key, scopes).await;
        let preview = preview.map_err(failed)?;
        let realm = state.identity.get_realm(realm_id).await.map_err(failed)?;
        let config = realm
            .map(|realm| realm.config().clone())
            .unwrap_or_default();
        let organization = match &key.org_id {
            Some(org) => state
                .identity
                .get_organization(realm_id, org)
                .await
                .map_err(failed)?
                .map(|org| org.name().to_owned()),
            None => None,
        };
        let resource = key.resource.as_ref().map(crate::core::Uri::as_str);
        let registered = config
            .protected_resources
            .iter()
            .find(|registered| Some(registered.resource_uri.as_str()) == resource);
        let bundles = match resource {
            Some(_) => registered.map_or(&[][..], |registered| &registered.scopes),
            None => &config.scopes,
        };
        let labels: BTreeMap<&str, &str> = config
            .permissions
            .iter()
            .map(|p| (p.name.as_str(), p.display_name.as_str()))
            .collect();
        let held = preview.held.as_ref();
        Ok(Self {
            organization,
            resource: resource.map(|uri| resource_view(uri, registered)),
            scopes: preview
                .scopes
                .into_iter()
                .map(|(name, permissions)| scope_view(name, permissions, bundles, &labels, held))
                .collect(),
            claims: claim_items(&preview.claims, held),
        })
    }
}

fn resource_view(uri: &str, registered: Option<&ProtectedResource>) -> ConsentResource {
    ConsentResource {
        display_name: registered.map_or(uri, |r| &r.display_name).to_owned(),
        uri: uri.to_owned(),
    }
}

fn scope_view(
    name: String,
    permissions: Vec<String>,
    bundles: &[ScopeBundle],
    labels: &BTreeMap<&str, &str>,
    held: Option<&ConsentRecord>,
) -> ConsentScope {
    let bundle = bundles.iter().find(|bundle| bundle.name == name);
    let permissions: Vec<ConsentItem> = permissions
        .into_iter()
        .map(|permission| ConsentItem {
            detail: labels
                .get(permission.as_str())
                .copied()
                .unwrap_or_default()
                .to_owned(),
            is_new: held.is_some_and(|held| !held.disclosure.permissions.contains(&permission)),
            name: permission,
        })
        .collect();
    ConsentScope {
        previously_granted: held.is_some_and(|held| held.granted_scopes.contains(&name))
            && !permissions.iter().any(|permission| permission.is_new),
        display_name: bundle.map(|bundle| bundle.display_name.clone()),
        description: bundle.and_then(|bundle| bundle.description.clone()),
        permissions,
        name,
    }
}

fn claim_items(claims: &[String], held: Option<&ConsentRecord>) -> Vec<ConsentItem> {
    let mut items: Vec<ConsentItem> = Vec::new();
    for entry in claims {
        let (claim, target) = entry.rsplit_once('@').unwrap_or((entry, ""));
        let place = match target {
            "access_token" => "access token",
            "id_token" => "ID token",
            "userinfo" => "user info",
            other => other,
        };
        let is_new = held.is_some_and(|held| !held.disclosure.claims.contains(entry));
        match items.last_mut().filter(|item| item.name == claim) {
            Some(item) => {
                item.detail.push_str(", ");
                item.detail.push_str(place);
                item.is_new |= is_new;
            }
            None => items.push(ConsentItem {
                name: claim.to_owned(),
                detail: place.to_owned(),
                is_new,
            }),
        }
    }
    items
}
