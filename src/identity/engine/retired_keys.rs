use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;

use super::EmbeddedIdentityEngine;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeyFamily {
    Ed25519,
    IdTokenRs256,
}

impl KeyFamily {
    fn retired_record(self, realm_id: &RealmId, kid: &str) -> Vec<u8> {
        match self {
            Self::Ed25519 => keys::encode_realm_retired_signing_kid(realm_id, kid),
            Self::IdTokenRs256 => keys::encode_realm_retired_id_token_rsa_kid(realm_id, kid),
        }
    }

    fn retiring_prefix(self, realm_id: &RealmId) -> Vec<u8> {
        match self {
            Self::Ed25519 => keys::realm_retiring_key_scan_prefix(realm_id),
            Self::IdTokenRs256 => keys::realm_id_token_rsa_retiring_scan_prefix(realm_id),
        }
    }

    fn retiring_kid(self, row: &[u8]) -> Option<String> {
        match self {
            Self::Ed25519 => keys::parse_retiring_key_id(row),
            Self::IdTokenRs256 => keys::parse_id_token_rsa_retiring_key_id(row),
        }
    }

    fn retiring_deadline(self, row: &[u8]) -> Option<u64> {
        match self {
            Self::Ed25519 => keys::parse_retiring_key_deadline(row),
            Self::IdTokenRs256 => keys::parse_id_token_rsa_retiring_deadline(row),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Ed25519 => "signing key",
            Self::IdTokenRs256 => "RS256 ID-token signing key",
        }
    }
}

pub(super) struct RetiringPurge {
    pub(super) rows: Vec<Vec<u8>>,
    pub(super) kids: Vec<String>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn retired_record_puts(
        realm_id: &RealmId,
        family: KeyFamily,
        kids: &[String],
        now_secs: u64,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let stamp = now_secs.to_string().into_bytes();
        kids.iter()
            .map(|kid| (family.retired_record(realm_id, kid), stamp.clone()))
            .collect()
    }

    pub(super) fn retiring_rows_to_purge(
        &self,
        realm_id: &RealmId,
        family: KeyFamily,
        cutoff_secs: Option<u64>,
    ) -> Result<RetiringPurge, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = family.retiring_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut purge = RetiringPurge {
            rows: Vec::new(),
            kids: Vec::new(),
        };
        for entry in self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?
        {
            if let Some(now_secs) = cutoff_secs {
                if family
                    .retiring_deadline(&entry.key)
                    .is_some_and(|deadline| deadline > now_secs)
                {
                    continue;
                }
            }
            if let Some(kid) = family.retiring_kid(&entry.key) {
                purge.kids.push(kid);
            }
            purge.rows.push(entry.key);
        }
        Ok(purge)
    }

    pub(super) fn sweep_retiring_keys(
        &self,
        realm_id: &RealmId,
        now_secs: u64,
    ) -> Result<u64, IdentityError> {
        let _ending = crate::storage::ending_access();
        let mut deleted = 0;
        for family in [KeyFamily::Ed25519, KeyFamily::IdTokenRs256] {
            let purge = self.retiring_rows_to_purge(realm_id, family, Some(now_secs))?;
            if purge.rows.is_empty() {
                continue;
            }
            let mut unmarked = Vec::new();
            for kid in purge.kids {
                if !self.key_is_recorded_retired(realm_id, family, &kid)? {
                    unmarked.push(kid);
                }
            }
            let marks = Self::retired_record_puts(realm_id, family, &unmarked, now_secs);
            self.storage
                .write_batch(&keys::system_realm_id(), &marks, &purge.rows)
                .map_err(Self::storage_err)?;
            deleted += purge.rows.len() as u64;
        }
        Ok(deleted)
    }

    pub(super) fn retiring_key_is_live(
        &self,
        realm_id: &RealmId,
        family: KeyFamily,
        kid: &str,
    ) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = family.retiring_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        Ok(self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?
            .iter()
            .any(|e| family.retiring_kid(&e.key).as_deref() == Some(kid)))
    }

    pub(super) fn key_is_recorded_retired(
        &self,
        realm_id: &RealmId,
        family: KeyFamily,
        kid: &str,
    ) -> Result<bool, IdentityError> {
        Ok(self
            .storage
            .get(
                &keys::system_realm_id(),
                &family.retired_record(realm_id, kid),
            )
            .map_err(Self::storage_err)?
            .is_some())
    }

    pub(super) fn refuse_rotated_away_active_key(
        &self,
        realm_id: &RealmId,
        family: KeyFamily,
        kid: &str,
    ) -> Result<(), IdentityError> {
        if self.key_is_recorded_retired(realm_id, family, kid)?
            || self.retiring_key_is_live(realm_id, family, kid)?
        {
            return Err(Self::rotated_away(family, kid));
        }
        Ok(())
    }

    pub(super) fn refuse_purged_retiring_key(
        &self,
        realm_id: &RealmId,
        family: KeyFamily,
        kid: &str,
    ) -> Result<(), IdentityError> {
        if self.key_is_recorded_retired(realm_id, family, kid)?
            && !self.retiring_key_is_live(realm_id, family, kid)?
        {
            return Err(Self::rotated_away(family, kid));
        }
        Ok(())
    }

    fn rotated_away(family: KeyFamily, kid: &str) -> IdentityError {
        IdentityError::InvalidInput {
            reason: format!(
                "the archived {} {kid} is one this realm rotated away from; a restore never \
                 reinstalls a retired or revoked key (restore a backup made after the rotation)",
                family.describe()
            ),
        }
    }
}
