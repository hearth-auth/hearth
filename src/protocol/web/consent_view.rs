use crate::core::{RealmId, Uri};
use crate::identity::{ConsentKey, ConsentRecord, IdentityError};

use super::scope_rows::{ScopeRow, ScopeTexts};
use super::WebState;

pub struct ConsentView {
    pub organization: Option<String>,
    pub resource_name: Option<String>,
    pub scopes: Vec<(ScopeRow, Vec<ConsentItem>, bool)>,
    pub claims: Vec<ConsentItem>,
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
    ) -> Result<Self, IdentityError> {
        let identity = &state.identity;
        let preview = identity.consent_preview(realm_id, key, scopes).await?;
        let texts = ScopeTexts::read(state, realm_id).await?;
        let organization = match &key.org_id {
            Some(org) => identity.get_organization(realm_id, org).await?,
            None => None,
        };
        let resource = key.resource.as_ref().map(Uri::as_str);
        let held = preview.held.as_ref();
        let (names, permissions): (Vec<_>, Vec<_>) = preview.scopes.into_iter().unzip();
        let rows = texts.rows(resource, names.iter().map(String::as_str));
        Ok(Self {
            organization: organization.map(|org| org.name().to_owned()),
            resource_name: resource.map(|resource| texts.resource_name(resource)),
            scopes: rows
                .into_iter()
                .zip(permissions)
                .map(|(row, permissions)| {
                    let items = permission_items(permissions, &texts, held);
                    let granted = held.is_some_and(|held| held.granted_scopes.contains(&row.name));
                    let all_known = !items.iter().any(|item| item.is_new);
                    (row, items, granted && all_known)
                })
                .collect(),
            claims: claim_items(&preview.claims, held),
        })
    }
}

fn permission_items(
    permissions: Vec<String>,
    texts: &ScopeTexts,
    held: Option<&ConsentRecord>,
) -> Vec<ConsentItem> {
    let item = |name: String| ConsentItem {
        detail: texts.permission_name(&name).unwrap_or_default().to_owned(),
        is_new: held.is_some_and(|held| !held.disclosure.permissions.contains(&name)),
        name,
    };
    permissions.into_iter().map(item).collect()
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
