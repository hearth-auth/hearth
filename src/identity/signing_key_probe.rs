use crate::cluster::{SigningKeyCheck, SigningKeyProbe};
use crate::identity::key_encryption::{unwrap_key_strict, StorageKek};
use crate::identity::keys;
use crate::identity::tokens::SigningKey;
use crate::identity::IdentityError;
use crate::storage::StorageEngine;

pub struct GlobalSigningKeyProbe {
    kek: Option<StorageKek>,
}

impl GlobalSigningKeyProbe {
    #[must_use]
    pub const fn new(kek: Option<StorageKek>) -> Self {
        Self { kek }
    }
}

impl std::fmt::Debug for GlobalSigningKeyProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalSigningKeyProbe")
            .field("kek_configured", &self.kek.is_some())
            .finish()
    }
}

impl SigningKeyProbe for GlobalSigningKeyProbe {
    fn check(&self, store: &dyn StorageEngine) -> SigningKeyCheck {
        let stored = store.get(&keys::system_realm_id(), &keys::encode_global_signing_key());
        let raw = match stored {
            Ok(Some(raw)) => raw,
            Ok(None) => return SigningKeyCheck::NotHeld,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "promotion preflight: could not read the global signing key"
                );
                return SigningKeyCheck::NotChecked;
            }
        };
        let kek = self.kek.as_ref().map(StorageKek::as_bytes);
        match unwrap_key_strict(&raw, kek)
            .map_err(IdentityError::from)
            .and_then(|pkcs8| SigningKey::from_pkcs8(&pkcs8))
        {
            Ok(_) => SigningKeyCheck::Unwrapped,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "promotion preflight: this node cannot unwrap the cluster's global signing \
                     key with its own key-encryption key. Every node needs the same \
                     HEARTH_KEK / security.key_encryption_key"
                );
                SigningKeyCheck::Failed
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::identity::key_encryption::wrap_key;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    const KEK_A: [u8; 32] = [0xA1; 32];
    const KEK_B: [u8; 32] = [0xB2; 32];

    fn store_with_key(
        dir: &tempfile::TempDir,
        kek: Option<[u8; 32]>,
    ) -> Arc<EmbeddedStorageEngine> {
        let store = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        );
        let key = SigningKey::generate().unwrap();
        let stored = wrap_key(key.pkcs8_bytes(), kek.as_ref()).unwrap();
        store
            .put(
                &keys::system_realm_id(),
                &keys::encode_global_signing_key(),
                &stored,
            )
            .unwrap();
        store
    }

    fn probe(kek: Option<[u8; 32]>) -> GlobalSigningKeyProbe {
        GlobalSigningKeyProbe::new(kek.map(StorageKek::new))
    }

    #[test]
    fn a_node_unwraps_the_global_signing_key_only_with_the_kek_that_wrapped_it() {
        let wrapped = tempfile::tempdir().unwrap();
        let wrapped = store_with_key(&wrapped, Some(KEK_A));
        assert_eq!(
            probe(Some(KEK_A)).check(&*wrapped),
            SigningKeyCheck::Unwrapped
        );
        assert_eq!(probe(Some(KEK_B)).check(&*wrapped), SigningKeyCheck::Failed);
        assert_eq!(probe(None).check(&*wrapped), SigningKeyCheck::Failed);

        let plain = tempfile::tempdir().unwrap();
        let plain = store_with_key(&plain, None);
        assert_eq!(probe(None).check(&*plain), SigningKeyCheck::Unwrapped);
        assert_eq!(probe(Some(KEK_A)).check(&*plain), SigningKeyCheck::Failed);
    }

    #[test]
    fn a_node_without_the_key_says_it_does_not_hold_it() {
        let dir = tempfile::tempdir().unwrap();
        let empty =
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap();
        assert_eq!(probe(Some(KEK_A)).check(&empty), SigningKeyCheck::NotHeld);
    }

    #[test]
    fn the_probe_never_shows_its_kek() {
        let shown = format!("{:?}", probe(Some(KEK_A)));
        assert!(shown.contains("kek_configured: true"), "{shown}");
        assert!(!shown.to_lowercase().contains("a1"), "{shown}");
    }
}
