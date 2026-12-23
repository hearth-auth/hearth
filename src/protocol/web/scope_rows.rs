use std::collections::BTreeSet;

use crate::core::{RealmId, Uri};
use crate::identity::{IdentityError, Realm, ScopesByResource};
use crate::rbac::tool_permissions::{
    parse_tool_permission, parse_toolgroup_permission, ToolPermissionKind,
};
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

    pub(super) fn permission_text(&self, name: &str) -> Option<String> {
        if let Some(label) = tool_label(name) {
            return Some(label);
        }
        let declared = &self.0.as_ref()?.config().permissions;
        let permission = declared.iter().find(|p| p.name.as_str() == name)?;
        Some(permission.display_name.clone())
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

fn tool_label(permission: &str) -> Option<String> {
    let (tools, later, kind) = if let Some((tool, kind)) = parse_tool_permission(permission) {
        (format!("the tool {tool}"), "", kind)
    } else {
        let (group, kind) = parse_toolgroup_permission(permission)?;
        let tools = format!("every tool in the group {group}");
        (tools, ", also tools added later", kind)
    };
    Some(match kind {
        ToolPermissionKind::Invoke => format!("Use {tools}{later}"),
        ToolPermissionKind::InvokeWithApproval => {
            format!("Use {tools}{later}, each time after an approval")
        }
        ToolPermissionKind::Deny => format!("Not allowed: {tools}{later}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_group_is_shown_as_a_group() {
        for (permission, shown) in [
            ("tool.read_mail.invoke", Some("Use the tool read_mail")),
            (
                "tool.pay.invoke_with_approval",
                Some("Use the tool pay, each time after an approval"),
            ),
            (
                "toolgroup.mail.invoke",
                Some("Use every tool in the group mail, also tools added later"),
            ),
            (
                "toolgroup.mail.deny",
                Some("Not allowed: every tool in the group mail, also tools added later"),
            ),
            ("docs.view", None),
        ] {
            assert_eq!(tool_label(permission).as_deref(), shown);
        }
    }
}
