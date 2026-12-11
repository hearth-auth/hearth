//! The MFA policy (scope-trim-trusted-core, spec `mfa-policy`).
//!
//! MFA is a plain policy, never a score. A realm requires it unless its
//! `mfa_required` says `false`; a server records the value explicitly on every
//! realm it builds (YAML, the system realm, the bootstrap dev realm), so an
//! absent value only appears on a realm created in-process and reads as "not
//! required".

use serde::{Deserialize, Serialize};

use crate::core::{ClientId, PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::{IdentityEngine, RealmConfig};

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

/// Whether the realm policy alone requires MFA. The one place a realm's
/// `mfa_required` is read; every sign-in decision goes through
/// [`IdentityEngine::effective_mfa_requirement`], which starts here.
#[must_use]
pub fn realm_requires_mfa(config: &RealmConfig) -> bool {
    config.mfa_required.0.unwrap_or(false)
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
    let mut cursor: Option<String> = None;
    loop {
        let page = engine.list_user_organizations(
            realm_id,
            user_id,
            cursor.as_deref(),
            MAX_PAGE_LIMIT as usize,
        )?;
        for membership in &page.items {
            let org = engine.get_organization(realm_id, membership.org_id())?;
            if org.is_some_and(|o| o.config().mfa_required.0) {
                return Ok(true);
            }
        }
        match page.next_cursor {
            Some(next) if !page.items.is_empty() => cursor = Some(next),
            _ => return Ok(false),
        }
    }
}

/// Names every realm whose MFA requirement is off, the system realm included
/// (as `system`), for the startup warning.
///
/// # Errors
/// A realm lookup or listing failure.
pub fn realms_with_mfa_off(engine: &dyn IdentityEngine) -> Result<Vec<String>, IdentityError> {
    let mut off = Vec::new();
    if let Some(system) = engine.get_realm(&keys::system_realm_id())? {
        if !realm_requires_mfa(system.config()) {
            off.push(keys::SYSTEM_REALM_NAME.to_string());
        }
    }
    let mut offset = 0u64;
    loop {
        let page = engine.list_realms(&PageRequest::new(offset, MAX_PAGE_LIMIT))?;
        let n = page.items.len() as u64;
        off.extend(
            page.items
                .iter()
                .filter(|r| !realm_requires_mfa(r.config()))
                .map(|r| r.name().to_string()),
        );
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    Ok(off)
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
