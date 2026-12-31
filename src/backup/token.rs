use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::core::{random_secret_hex, LockUnpoisoned as _, UserId, SECRET_BYTES};

pub const BACKUP_TOKEN_PREFIX: &str = "hearth_backup_";

#[derive(Default)]
pub struct BackupTokens(Mutex<BTreeMap<String, [u8; 32]>>);

#[derive(Clone, PartialEq, Eq)]
pub struct BackupTokenHolder {
    pub name: String,
    pub quota: UserId,
}

impl fmt::Debug for BackupTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupTokens").finish_non_exhaustive()
    }
}

impl fmt::Debug for BackupTokenHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupTokenHolder")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl BackupTokens {
    pub fn replace(&self, hashes: BTreeMap<String, [u8; 32]>) {
        *self.0.lock_unpoisoned() = hashes;
    }

    #[must_use]
    pub fn holder(&self, token: &str) -> Option<BackupTokenHolder> {
        let secret = token.strip_prefix(BACKUP_TOKEN_PREFIX)?;
        if secret.len() != 2 * SECRET_BYTES || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let presented: [u8; 32] = Sha256::digest(token).into();
        let tokens = self.0.lock_unpoisoned();
        let (name, hash) = tokens
            .iter()
            .find(|(_, hash)| bool::from(hash.ct_eq(&presented)))?;
        let quota = Uuid::from_slice(&hash[..16]).ok()?;
        Some(BackupTokenHolder {
            name: name.clone(),
            quota: UserId::new(quota),
        })
    }
}

#[must_use]
pub fn new_backup_token() -> (Zeroizing<String>, String) {
    let secret = Zeroizing::new(random_secret_hex());
    let token = Zeroizing::new(format!("{BACKUP_TOKEN_PREFIX}{}", *secret));
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    (token, hash)
}

#[must_use]
pub fn hide_backup_tokens(text: &str) -> String {
    let mut parts = text.split(BACKUP_TOKEN_PREFIX);
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let rest = part.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
        out.push_str(BACKUP_TOKEN_PREFIX);
        if rest.len() < part.len() {
            out.push_str("***");
        }
        out.push_str(rest);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashes(entries: &[(&str, &str)]) -> BTreeMap<String, [u8; 32]> {
        let decode = |hash: &str| {
            hex::decode(hash)
                .expect("hex")
                .try_into()
                .expect("32 bytes")
        };
        entries
            .iter()
            .map(|(name, hash)| ((*name).to_string(), decode(hash)))
            .collect()
    }

    #[test]
    fn a_token_is_known_by_its_name_until_its_entry_is_gone() {
        let (nightly, nightly_hash) = new_backup_token();
        let (weekly, weekly_hash) = new_backup_token();
        let tokens = BackupTokens::default();
        assert_eq!(tokens.holder(&nightly), None);

        tokens.replace(hashes(&[
            ("nightly", &nightly_hash),
            ("weekly", &weekly_hash),
        ]));
        let first = tokens.holder(&nightly).expect("nightly");
        let second = tokens.holder(&weekly).expect("weekly");
        assert_eq!((&*first.name, &*second.name), ("nightly", "weekly"));
        assert_ne!(first.quota, second.quota, "each token has its own quota");

        tokens.replace(hashes(&[("weekly", &weekly_hash)]));
        assert_eq!(tokens.holder(&nightly), None);
        assert_eq!(tokens.holder(&weekly), Some(second));
    }

    #[test]
    fn a_text_loses_every_token_and_nothing_else() {
        let (token, hash) = new_backup_token();
        let (token, prefix) = (token.as_str(), BACKUP_TOKEN_PREFIX);
        let text = format!("{token}: \"{token}\", {prefix} {hash}");
        let hidden = format!("{prefix}***: \"{prefix}***\", {prefix} {hash}");
        assert_eq!(hide_backup_tokens(&text), hidden);
    }

    #[test]
    fn debug_output_shows_no_part_of_a_hash() {
        let (token, hash) = new_backup_token();
        let tokens = BackupTokens::default();
        tokens.replace(hashes(&[("nightly", &hash)]));
        let holder = tokens.holder(&token).expect("nightly");
        assert_eq!(format!("{tokens:?}"), "BackupTokens { .. }");
        let shown = "BackupTokenHolder { name: \"nightly\", .. }";
        assert_eq!(format!("{holder:?}"), shown);
    }

    #[test]
    fn neither_the_hash_nor_a_chosen_password_opens_anything() {
        let (token, hash) = new_backup_token();
        let short = format!("{BACKUP_TOKEN_PREFIX}password");
        let chosen = hex::encode(Sha256::digest(short.as_bytes()));
        let tokens = BackupTokens::default();
        tokens.replace(hashes(&[("nightly", &hash), ("chosen", &chosen)]));
        let secret = token.trim_start_matches(BACKUP_TOKEN_PREFIX);
        let upper = format!("{BACKUP_TOKEN_PREFIX}{}", secret.to_uppercase());
        for wrong in ["", BACKUP_TOKEN_PREFIX, &hash, &short, secret, &upper] {
            if wrong != token.as_str() {
                assert_eq!(tokens.holder(wrong), None, "{wrong}");
            }
        }
    }
}
