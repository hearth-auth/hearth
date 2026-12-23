use crate::core::{RealmId, Uri};
use crate::identity::{IdentityError, Realm};
use crate::rbac::ScopeBundle;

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

    fn bundles(&self, resource: Option<&str>) -> &[ScopeBundle] {
        let Some(config) = self.0.as_ref().map(Realm::config) else {
            return &[];
        };
        let Some(resource) = resource else {
            return &config.scopes;
        };
        config
            .protected_resources
            .iter()
            .find(|r| {
                Uri::try_from(r.resource_uri.clone()).is_ok_and(|uri| uri.as_str() == resource)
            })
            .map_or(&[], |r| &r.scopes)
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
