use serde::{Deserialize, Serialize};

use crate::core::{
    ClientId, OrganizationId, PageRequest, PagedResult, RealmId, UserId, MAX_PAGE_LIMIT,
};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::second_factors::OfferedMethods;
use crate::identity::{IdentityEngine, OAuthClient, Organization, Realm, RealmConfig};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MfaSetting(Option<bool>);

impl From<Option<bool>> for MfaSetting {
    fn from(value: Option<bool>) -> Self {
        Self(value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OrgMfaSetting(bool);

impl From<bool> for OrgMfaSetting {
    fn from(value: bool) -> Self {
        Self(value)
    }
}

#[must_use]
pub fn realm_requires_mfa(config: &RealmConfig) -> bool {
    config.mfa_required.0.unwrap_or(false)
}

#[must_use]
pub fn mfa_can_be_met(methods: Option<&[String]>, passkey_required: bool) -> bool {
    OfferedMethods::from_list(methods)
        .set_up_for_mfa(passkey_required)
        .is_some()
}

fn realm_can_meet_mfa(config: &RealmConfig) -> bool {
    mfa_can_be_met(
        config.mfa_methods.as_deref(),
        config.webauthn_required.unwrap_or(false),
    )
}

pub(super) fn check_org_requirement(
    realm: &RealmConfig,
    before: OrgMfaSetting,
    after: OrgMfaSetting,
) -> Result<(), IdentityError> {
    check_new_requirement(realm, before.0, after.0)
}

pub(super) fn check_client_requirement(
    realm: &RealmConfig,
    before: MfaSetting,
    after: MfaSetting,
) -> Result<(), IdentityError> {
    check_new_requirement(realm, before.0 == Some(true), after.0 == Some(true))
}

fn check_new_requirement(
    realm: &RealmConfig,
    before: bool,
    after: bool,
) -> Result<(), IdentityError> {
    if after && !before && !realm_can_meet_mfa(realm) {
        return Err(IdentityError::MfaCannotBeMet);
    }
    Ok(())
}

pub(super) fn effective_mfa_requirement(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
    client_id: Option<&ClientId>,
    role_requires_mfa: impl FnOnce(&RealmConfig) -> Result<bool, IdentityError>,
) -> Result<bool, IdentityError> {
    let realm = engine
        .get_realm(realm_id)?
        .ok_or(IdentityError::RealmNotFound)?;
    if realm_requires_mfa(realm.config()) {
        return Ok(true);
    }
    if let Some(client_id) = client_id {
        let client = engine.get_client(realm_id, client_id)?;
        if client.is_some_and(|c| c.mfa_required().0 == Some(true)) {
            return Ok(true);
        }
    }
    if org_requires_mfa(engine, realm_id, user_id)? {
        return Ok(true);
    }
    role_requires_mfa(realm.config())
}

fn org_requires_mfa(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<bool, IdentityError> {
    any_user_organization(engine, realm_id, user_id, |org_id| {
        let org = engine.get_organization(realm_id, org_id)?;
        Ok(org.is_some_and(|o| o.config().mfa_required.0))
    })
}

pub(super) fn any_user_organization(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
    matches: impl Fn(&OrganizationId) -> Result<bool, IdentityError>,
) -> Result<bool, IdentityError> {
    let mut cursor: Option<String> = None;
    loop {
        let page = engine.list_user_organizations(
            realm_id,
            user_id,
            cursor.as_deref(),
            MAX_PAGE_LIMIT as usize,
        )?;
        for membership in &page.items {
            if matches(membership.org_id())? {
                return Ok(true);
            }
        }
        match page.next_cursor {
            Some(next) if !page.items.is_empty() => cursor = Some(next),
            _ => return Ok(false),
        }
    }
}

pub fn realms_with_mfa_off(engine: &dyn IdentityEngine) -> Result<Vec<String>, IdentityError> {
    let system = engine.get_realm(&keys::system_realm_id())?;
    let system_off = system.is_some_and(|realm| !realm_requires_mfa(realm.config()));
    let mut off: Vec<String> = system_off
        .then(|| keys::SYSTEM_REALM_NAME.to_string())
        .into_iter()
        .collect();
    let named = names_where(
        |page| engine.list_realms(page),
        |realm| !realm_requires_mfa(realm.config()),
        Realm::name,
    )?;
    off.extend(named);
    Ok(off)
}

fn names_where<T>(
    list: impl Fn(&PageRequest) -> Result<PagedResult<T>, IdentityError>,
    matches: impl Fn(&T) -> bool,
    name: impl Fn(&T) -> &str,
) -> Result<Vec<String>, IdentityError> {
    let found = all_where(list, matches)?;
    Ok(found.iter().map(|item| name(item).to_string()).collect())
}

fn all_where<T>(
    list: impl Fn(&PageRequest) -> Result<PagedResult<T>, IdentityError>,
    matches: impl Fn(&T) -> bool,
) -> Result<Vec<T>, IdentityError> {
    let mut found = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = list(&PageRequest::new(offset, MAX_PAGE_LIMIT))?;
        let (n, total) = (page.items.len() as u64, page.total);
        found.extend(page.items.into_iter().filter(|item| matches(item)));
        if n == 0 || offset + n >= total {
            return Ok(found);
        }
        offset += n;
    }
}

#[derive(Debug)]
pub struct UnmetMfaSettings {
    pub realm: String,
    pub organizations: Vec<String>,
    pub applications: Vec<String>,
}

pub fn settings_no_method_can_meet(
    engine: &dyn IdentityEngine,
) -> Result<Vec<UnmetMfaSettings>, IdentityError> {
    let realms = all_where(
        |page| engine.list_realms(page),
        |realm| !realm_can_meet_mfa(realm.config()),
    )?;
    let mut unmet = Vec::new();
    for realm in realms {
        let organizations = names_where(
            |page| engine.list_organizations(realm.id(), page),
            |org| org.config().mfa_required.0,
            Organization::name,
        )?;
        let applications = names_where(
            |page| engine.list_clients(realm.id(), page),
            |client| client.mfa_required().0 == Some(true),
            OAuthClient::client_name,
        )?;
        if !organizations.is_empty() || !applications.is_empty() {
            unmet.push(UnmetMfaSettings {
                realm: realm.name().to_string(),
                organizations,
                applications,
            });
        }
    }
    Ok(unmet)
}

#[cfg(test)]
mod tests {
    use super::{MfaSetting, OrgMfaSetting};
    use crate::core::{ClientId, Timestamp};
    use crate::identity::{OAuthClient, RealmConfig};
    use serde_json::{json, Value};

    #[test]
    fn a_setting_keeps_the_wire_format_of_the_value_it_holds() {
        assert_eq!(json!(MfaSetting::from(Some(true))), json!(true));
        assert_eq!(json!(MfaSetting::from(Some(false))), json!(false));
        assert_eq!(json!(MfaSetting::default()), Value::Null);
        assert_eq!(json!(OrgMfaSetting::from(true)), json!(true));
        assert_eq!(json!(OrgMfaSetting::default()), json!(false));
        assert_eq!(
            serde_json::from_value::<MfaSetting>(json!(true)).expect("setting"),
            MfaSetting::from(Some(true))
        );
        assert_eq!(
            serde_json::from_value::<OrgMfaSetting>(json!(true)).expect("setting"),
            OrgMfaSetting::from(true)
        );
    }

    #[test]
    fn a_stored_realm_without_the_setting_reads_as_unset() {
        let mut stored = json!(RealmConfig {
            mfa_required: MfaSetting::from(Some(true)),
            ..RealmConfig::default()
        });
        assert_eq!(stored["mfa_required"], json!(true));
        stored
            .as_object_mut()
            .expect("object")
            .remove("mfa_required");
        let config: RealmConfig = serde_json::from_value(stored).expect("realm config");
        assert_eq!(config.mfa_required, MfaSetting::default());
    }

    #[test]
    fn a_client_stores_the_setting_only_when_set() {
        let mut client = OAuthClient::new(
            ClientId::generate(),
            "app".to_string(),
            vec!["https://app.example/cb".to_string()],
            Timestamp::from_micros(0),
        );
        assert_eq!(json!(client).get("mfa_required"), None);
        client.set_mfa_required(MfaSetting::from(Some(false)));
        assert_eq!(json!(client)["mfa_required"], json!(false));
        let stored: OAuthClient = serde_json::from_value(json!(client)).expect("client");
        assert_eq!(stored.mfa_required(), MfaSetting::from(Some(false)));
    }
}
