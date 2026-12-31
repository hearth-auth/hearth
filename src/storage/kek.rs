use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{generate, SystemRandom};
use zeroize::Zeroizing;

use crate::core::RealmId;

use super::{existing_or_created, StorageEngine, StorageError};

const MAGIC: &[u8; 4] = b"HKEY";
const VERSION_V1: u8 = 1;
const VERSION_BOUND_TO_ROW: u8 = 2;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 1 + NONCE_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyEnvelopeError {
    SecretGeneration,
    WrongSecretLength(usize),
    NonceGeneration,
    CipherInit,
    Encryption,
    NotEnveloped,
    NoKek,
    TooShort,
    UnsupportedVersion(u8),
    Decryption,
}

impl KeyEnvelopeError {
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::SecretGeneration => "secret generation failed".into(),
            Self::WrongSecretLength(length) => {
                format!("stored secret has {length} bytes (expected 32)")
            }
            Self::NonceGeneration => "key envelope: nonce generation failed".into(),
            Self::CipherInit => "key envelope: AES-256-GCM init failed".into(),
            Self::Encryption => "key envelope: encryption failed".into(),
            Self::NotEnveloped => "key material is not HKEY-enveloped on a deployment with \
                                   key_encryption_key configured; refusing to use it"
                .into(),
            Self::NoKek => "key material has HKEY envelope but no key_encryption_key is \
                            configured — set security.key_encryption_key in hearth.yaml \
                            or the HEARTH_KEK environment variable"
                .into(),
            Self::TooShort => "HKEY envelope is too short — WAL entry may be corrupted".into(),
            Self::UnsupportedVersion(version) => {
                format!("unsupported HKEY envelope version {version}")
            }
            Self::Decryption => {
                "HKEY decryption failed — wrong key_encryption_key or corrupted WAL entry".into()
            }
        }
    }
}

impl std::fmt::Display for KeyEnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signing error: {}", self.reason())
    }
}

impl std::error::Error for KeyEnvelopeError {}

pub struct StorageKek(pub(crate) Zeroizing<[u8; 32]>);

impl StorageKek {
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for StorageKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageKek([REDACTED])")
    }
}

impl Clone for StorageKek {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RowName<'a> {
    pub(crate) realm: &'a RealmId,
    pub(crate) key: &'a [u8],
}

fn version_and_aad(row: Option<RowName<'_>>) -> (u8, Vec<u8>) {
    row.map_or((VERSION_V1, Vec::new()), |row| {
        let aad = [row.realm.as_uuid().as_bytes(), row.key].concat();
        (VERSION_BOUND_TO_ROW, aad)
    })
}

pub(crate) fn wrap_key(
    plaintext: &[u8],
    kek: Option<&[u8; 32]>,
) -> Result<Vec<u8>, KeyEnvelopeError> {
    wrap(plaintext, kek, None)
}

pub(crate) fn wrap(
    plaintext: &[u8],
    kek: Option<&[u8; 32]>,
    bound_to: Option<RowName<'_>>,
) -> Result<Vec<u8>, KeyEnvelopeError> {
    let Some(kek) = kek else {
        return Ok(plaintext.to_vec());
    };

    let rng = SystemRandom::new();
    let nonce_bytes: [u8; NONCE_LEN] = generate::<[u8; NONCE_LEN]>(&rng)
        .map_err(|_| KeyEnvelopeError::NonceGeneration)?
        .expose();

    let unbound =
        UnboundKey::new(&AES_256_GCM, kek.as_ref()).map_err(|_| KeyEnvelopeError::CipherInit)?;
    let aes_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let (version, aad) = version_and_aad(bound_to);
    let mut ciphertext = plaintext.to_vec();
    aes_key
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut ciphertext)
        .map_err(|_| KeyEnvelopeError::Encryption)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(version);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn stored_secret<E>(
    storage: &dyn StorageEngine,
    row: RowName<'_>,
    kek: Option<&[u8; 32]>,
    bound_to: Option<RowName<'_>>,
) -> Result<Option<[u8; 32]>, E>
where
    E: From<StorageError> + From<KeyEnvelopeError>,
{
    let Some(stored) = storage.get(row.realm, row.key)? else {
        return Ok(None);
    };
    if kek.is_some() && !is_enveloped(&stored) {
        return Err(KeyEnvelopeError::NotEnveloped.into());
    }
    let plaintext = unwrap(&stored, kek, bound_to)?;
    let secret = <[u8; 32]>::try_from(plaintext.as_slice())
        .map_err(|_| KeyEnvelopeError::WrongSecretLength(plaintext.len()))?;
    Ok(Some(secret))
}

pub(crate) fn existing_or_new_secret<E>(
    storage: &dyn StorageEngine,
    realm: &RealmId,
    key: &[u8],
    kek: Option<&[u8; 32]>,
) -> Result<[u8; 32], E>
where
    E: From<StorageError> + From<KeyEnvelopeError>,
{
    existing_or_new(storage, RowName { realm, key }, kek, None)
}

pub(crate) fn existing_or_new_bound_secret<E>(
    storage: &dyn StorageEngine,
    row: RowName<'_>,
    kek: Option<&[u8; 32]>,
) -> Result<[u8; 32], E>
where
    E: From<StorageError> + From<KeyEnvelopeError>,
{
    existing_or_new(storage, row, kek, Some(row))
}

fn existing_or_new<E>(
    storage: &dyn StorageEngine,
    row: RowName<'_>,
    kek: Option<&[u8; 32]>,
    bound_to: Option<RowName<'_>>,
) -> Result<[u8; 32], E>
where
    E: From<StorageError> + From<KeyEnvelopeError>,
{
    existing_or_created(
        || stored_secret(storage, row, kek, bound_to),
        || {
            let candidate = Zeroizing::new(
                generate::<[u8; 32]>(&SystemRandom::new())
                    .map_err(|_| KeyEnvelopeError::SecretGeneration)?
                    .expose(),
            );
            let wrapped = wrap(candidate.as_slice(), kek, bound_to)?;
            let create = || storage.put_if_absent(row.realm, row.key, &wrapped);
            if super::WriteTrace::beside_the_change(create)? {
                Ok(*candidate)
            } else {
                Err(KeyEnvelopeError::SecretGeneration.into())
            }
        },
    )
    .map(|(secret, _)| secret)
}

pub(crate) fn is_enveloped(bytes: &[u8]) -> bool {
    bytes.len() >= MAGIC.len() && &bytes[..MAGIC.len()] == MAGIC
}

pub(crate) fn unwrap_key_strict(
    bytes: &[u8],
    kek: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, KeyEnvelopeError> {
    if kek.is_some() && !is_enveloped(bytes) {
        return Err(KeyEnvelopeError::NotEnveloped);
    }
    unwrap_key(bytes, kek)
}

pub(crate) fn unwrap_key(
    bytes: &[u8],
    kek: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, KeyEnvelopeError> {
    unwrap(bytes, kek, None)
}

pub(crate) fn unwrap(
    bytes: &[u8],
    kek: Option<&[u8; 32]>,
    bound_to: Option<RowName<'_>>,
) -> Result<Zeroizing<Vec<u8>>, KeyEnvelopeError> {
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        if kek.is_some() {
            tracing::warn!(
                "key material read from WAL without HKEY envelope while \
                 key_encryption_key is configured; this key predates \
                 at-rest encryption and will be re-encrypted on next rotation"
            );
        }
        return Ok(Zeroizing::new(bytes.to_vec()));
    }

    let kek = kek.ok_or(KeyEnvelopeError::NoKek)?;

    if bytes.len() < HEADER_LEN + 16 {
        return Err(KeyEnvelopeError::TooShort);
    }

    let version = bytes[MAGIC.len()];
    let (expected, aad) = version_and_aad(bound_to);
    if version != expected {
        return Err(KeyEnvelopeError::UnsupportedVersion(version));
    }

    // INVARIANT: slice bounds guaranteed by HEADER_LEN check above.
    let nonce_bytes: [u8; NONCE_LEN] = bytes[5..HEADER_LEN]
        .try_into()
        .expect("12-byte slice guaranteed by HEADER_LEN constant");
    let ciphertext = &bytes[HEADER_LEN..];

    let unbound =
        UnboundKey::new(&AES_256_GCM, kek.as_ref()).map_err(|_| KeyEnvelopeError::CipherInit)?;
    let aes_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buf = ciphertext.to_vec();
    let plaintext_len = aes_key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| KeyEnvelopeError::Decryption)?
        .len();
    buf.truncate(plaintext_len);

    Ok(Zeroizing::new(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_kek() -> [u8; 32] {
        [0xAB; 32]
    }

    #[test]
    fn roundtrip_with_kek() {
        let plaintext = b"ed25519-pkcs8-material-here-1234";
        let wrapped = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap");
        assert_ne!(
            wrapped.as_slice(),
            plaintext,
            "wrapped must differ from plaintext"
        );
        assert_eq!(&wrapped[..4], b"HKEY", "must start with HKEY magic");
        assert_eq!(wrapped[4], VERSION_V1, "version byte must be 1");
        let unwrapped = unwrap_key(&wrapped, Some(&fixed_kek())).expect("unwrap");
        assert_eq!(unwrapped.as_slice(), plaintext);
    }

    #[test]
    fn passthrough_without_kek() {
        let plaintext = b"\x30\x26raw-pkcs8-bytes-here";
        let wrapped = wrap_key(plaintext, None).expect("wrap no-kek");
        assert_eq!(wrapped.as_slice(), plaintext);
        let unwrapped = unwrap_key(&wrapped, None).expect("unwrap no-kek");
        assert_eq!(unwrapped.as_slice(), plaintext);
    }

    #[test]
    fn plaintext_readable_when_kek_added_later() {
        let plaintext = b"\x30\x26legacy-pkcs8";
        let unwrapped = unwrap_key(plaintext, Some(&fixed_kek())).expect("unwrap legacy");
        assert_eq!(unwrapped.as_slice(), plaintext);
    }

    #[test]
    fn encrypted_requires_kek_to_read() {
        let wrapped = wrap_key(b"secret", Some(&fixed_kek())).expect("wrap");
        let err = unwrap_key(&wrapped, None).expect_err("should fail without KEK");
        assert!(matches!(err, KeyEnvelopeError::NoKek));
    }

    #[test]
    fn wrong_kek_returns_error() {
        let wrapped = wrap_key(b"secret", Some(&fixed_kek())).expect("wrap");
        let bad_kek = [0xCC; 32];
        let err = unwrap_key(&wrapped, Some(&bad_kek)).expect_err("wrong KEK");
        assert!(matches!(err, KeyEnvelopeError::Decryption));
    }

    #[test]
    fn encrypted_bytes_do_not_contain_plaintext() {
        let plaintext = b"super-secret-signing-key-material";
        let wrapped = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap");
        assert!(
            !wrapped.windows(plaintext.len()).any(|w| w == plaintext),
            "plaintext must not appear verbatim in wrapped bytes"
        );
    }

    #[test]
    fn different_nonces_produce_different_ciphertexts() {
        let plaintext = b"same-key-different-nonce";
        let w1 = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap 1");
        let w2 = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap 2");
        assert_ne!(w1, w2, "each wrap call must use a fresh nonce");
    }

    #[test]
    fn strict_unwrap_refuses_plaintext_when_kek_configured() {
        let plaintext = b"\x30\x26legacy-pkcs8";
        let err = unwrap_key_strict(plaintext, Some(&fixed_kek()))
            .expect_err("strict mode must refuse unenveloped material");
        assert!(matches!(err, KeyEnvelopeError::NotEnveloped));
        assert!(unwrap_key(plaintext, Some(&fixed_kek())).is_ok());
    }

    #[test]
    fn strict_unwrap_passes_plaintext_through_without_a_kek() {
        let plaintext = b"\x30\x26raw-pkcs8-bytes-here";
        let out = unwrap_key_strict(plaintext, None).expect("no KEK configured");
        assert_eq!(out.as_slice(), plaintext);
    }

    #[test]
    fn strict_unwrap_accepts_an_enveloped_blob() {
        let plaintext = b"ed25519-pkcs8-material-here-1234";
        let wrapped = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap");
        assert!(is_enveloped(&wrapped));
        let out = unwrap_key_strict(&wrapped, Some(&fixed_kek())).expect("strict unwrap");
        assert_eq!(out.as_slice(), plaintext);
    }

    #[test]
    fn truncated_envelope_returns_error() {
        let wrapped = wrap_key(b"data", Some(&fixed_kek())).expect("wrap");
        let truncated = &wrapped[..HEADER_LEN];
        let err = unwrap_key(truncated, Some(&fixed_kek())).expect_err("too short");
        assert!(matches!(err, KeyEnvelopeError::TooShort));
    }

    #[test]
    fn an_envelope_written_before_the_move_still_opens() {
        let stored = "484b455901b9e5dda4f0582a68b4c2cd589cd4aa36877e7ceebb8f40a6bd3ffc\
                      5e5fb141fa211a83a4066b0e5af6c2df4e898901";
        let bytes: Vec<u8> = (0..stored.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&stored[i..i + 2], 16).expect("hex"))
            .collect();
        assert!(is_enveloped(&bytes));
        let plaintext = unwrap_key_strict(&bytes, Some(&[0x42; 32])).expect("unwrap");
        assert_eq!(plaintext.as_slice(), b"hearth-envelope-pin");
    }

    #[test]
    fn an_envelope_is_magic_version_nonce_then_sealed_plaintext_and_tag() {
        let plaintext = b"layout-pin";
        let wrapped = wrap_key(plaintext, Some(&fixed_kek())).expect("wrap");
        assert_eq!(&wrapped[..4], b"HKEY");
        assert_eq!(wrapped[4], 1);
        assert_eq!(wrapped.len(), 4 + 1 + 12 + plaintext.len() + 16);
    }

    #[test]
    fn a_bound_envelope_has_version_2_and_authenticates_the_realm_and_the_row_key() {
        let kek = Some(&[0xAB; 32]);
        let realm = RealmId::new(uuid::Uuid::from_bytes([7; 16]));
        let row = Some(RowName {
            realm: &realm,
            key: b"row",
        });
        let aad = [[7; 16].as_slice(), b"row"].concat();
        assert_eq!(version_and_aad(row), (2, aad));

        let bound = wrap(b"data", kek, row).expect("wrap");
        assert_eq!((&bound[..4], bound[4]), (b"HKEY".as_slice(), 2));
        assert_eq!(
            unwrap(&bound, kek, row).expect("own row").as_slice(),
            b"data"
        );
        let refused = unwrap_key(&bound, kek).expect_err("not a key");
        assert_eq!(refused, KeyEnvelopeError::UnsupportedVersion(2));

        let mut relabelled = bound;
        relabelled[4] = 1;
        let refused = unwrap_key(&relabelled, kek).expect_err("another version byte");
        assert_eq!(refused, KeyEnvelopeError::Decryption);
        let unbound = wrap_key(b"data", kek).expect("wrap");
        let refused = unwrap(&unbound, kek, row).expect_err("not bound to a row");
        assert_eq!(refused, KeyEnvelopeError::UnsupportedVersion(1));
    }

    #[test]
    fn unsupported_version_is_refused() {
        let mut wrapped = wrap_key(b"data", Some(&fixed_kek())).expect("wrap");
        wrapped[4] = 2;
        let err = unwrap_key(&wrapped, Some(&fixed_kek())).expect_err("version 2");
        assert_eq!(err, KeyEnvelopeError::UnsupportedVersion(2));
    }

    #[test]
    fn error_text_keeps_the_signing_error_wording() {
        assert_eq!(
            KeyEnvelopeError::Decryption.to_string(),
            "signing error: HKEY decryption failed — wrong key_encryption_key or corrupted \
             WAL entry"
        );
        assert_eq!(
            KeyEnvelopeError::UnsupportedVersion(7).to_string(),
            "signing error: unsupported HKEY envelope version 7"
        );
        assert_eq!(
            KeyEnvelopeError::NotEnveloped.reason(),
            "key material is not HKEY-enveloped on a deployment with key_encryption_key \
             configured; refusing to use it"
        );
        assert_eq!(
            KeyEnvelopeError::NoKek.reason(),
            "key material has HKEY envelope but no key_encryption_key is configured — set \
             security.key_encryption_key in hearth.yaml or the HEARTH_KEK environment variable"
        );
    }

    #[test]
    fn an_envelope_cut_at_any_length_is_too_short_or_plain_bytes() {
        let kek = fixed_kek();
        let empty = wrap_key(b"", Some(&kek)).expect("wrap");
        assert_eq!(
            unwrap_key(&empty, Some(&kek))
                .expect("the shortest envelope")
                .len(),
            0
        );
        for len in 0..empty.len() {
            let opened = unwrap_key(&empty[..len], Some(&kek));
            if len < MAGIC.len() {
                assert_eq!(opened.expect("no envelope").as_slice(), &empty[..len]);
            } else {
                assert!(
                    matches!(opened, Err(KeyEnvelopeError::TooShort)),
                    "{len} bytes: {opened:?}"
                );
            }
        }
    }
}
