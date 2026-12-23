use std::collections::BTreeSet;

use crate::core::{RealmId, Uri};
use crate::identity::{IdentityError, Realm, ScopesByResource};
use crate::rbac::{ProtectedResource, ScopeBundle};

use super::WebState;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct ScopeRow {
    pub name: String,
    pub title: Option<String>,
    pub detail: Option<String>,
}

#[derive(Default)]
pub(super) struct ScopeTexts(Option<Realm>);

impl ScopeTexts {
    pub(super) async fn read(state: &WebState, realm: &RealmId) -> Result<Self, IdentityError> {
        state.identity.get_realm(realm).await.map(Self)
    }

    pub(super) fn rows<'a>(
        &self,
        resource: Option<&str>,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Vec<ScopeRow> {
        let bundles = self.bundles(resource);
        names
            .into_iter()
            .map(|name| {
                let bundle = bundles.iter().find(|b| b.name == name);
                ScopeRow {
                    name: name.to_string(),
                    title: standard_scope(name)
                        .map(str::to_string)
                        .or_else(|| bundle.map(|b| b.display_name.clone())),
                    detail: bundle.and_then(|b| b.description.clone()),
                }
            })
            .collect()
    }

    pub(super) fn consented(&self, scopes: &ScopesByResource) -> Vec<ScopeRow> {
        let rows: BTreeSet<ScopeRow> = scopes
            .iter()
            .flat_map(|(resource, names)| {
                self.rows(resource.as_deref(), names.iter().map(String::as_str))
            })
            .collect();
        rows.into_iter().collect()
    }

    pub(super) fn resource_name(&self, resource: &str) -> String {
        self.resource(resource)
            .map_or(resource, |r| &r.display_name)
            .to_string()
    }

    pub(super) fn permission_name(&self, name: &str) -> Option<&str> {
        let declared = &self.0.as_ref()?.config().permissions;
        let permission = declared.iter().find(|p| p.name.as_str() == name)?;
        Some(&permission.display_name)
    }

    fn bundles(&self, resource: Option<&str>) -> &[ScopeBundle] {
        match resource {
            Some(resource) => self.resource(resource).map_or(&[], |r| &r.scopes),
            None => self.0.as_ref().map_or(&[], |r| &r.config().scopes),
        }
    }

    fn resource(&self, resource: &str) -> Option<&ProtectedResource> {
        let declared = &self.0.as_ref()?.config().protected_resources;
        declared.iter().find(|r| {
            Uri::try_from(r.resource_uri.clone()).is_ok_and(|uri| uri.as_str() == resource)
        })
    }
}

fn standard_scope(name: &str) -> Option<&'static str> {
    Some(match name {
        "openid" => "Know which account is yours",
        "profile" => "Your name and basic profile",
        "email" => "Your email address",
        "address" => "Your postal address",
        "phone" => "Your phone number",
        "offline_access" => "Keep this access while you are not using the application",
        _ => return None,
    })
}
