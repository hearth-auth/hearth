use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::ZeroizeOnDrop;

use crate::storage::error::StorageError;

pub(crate) const KEY_SIZE: usize = 32;

pub(crate) const TAG_SIZE: usize = 16;

pub(crate) const NONCE_SIZE: usize = 12;

pub const KEK_ID_SIZE: usize = 16;

pub const ENCRYPTION_HEADER_SIZE: usize = KEK_ID_SIZE + NONCE_SIZE + KEY_SIZE + TAG_SIZE;

#[derive(ZeroizeOnDrop)]
pub struct DataEncryptionKey {
    bytes: [u8; KEY_SIZE],
}

impl DataEncryptionKey {
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self { bytes }
    }

    pub(crate) fn clone_key(&self) -> Self {
        Self { bytes: self.bytes }
    }
}

#[derive(ZeroizeOnDrop)]
pub struct KeyEncryptionKey {
    bytes: [u8; KEY_SIZE],
}

impl KeyEncryptionKey {
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }

    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self { bytes }
    }

    pub(crate) fn clone_key(&self) -> Self {
        Self { bytes: self.bytes }
    }
}

#[derive(ZeroizeOnDrop)]
pub(crate) struct HostKey {
    bytes: [u8; KEY_SIZE],
}

impl HostKey {
    pub(crate) fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self { bytes }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

pub type KekId = [u8; KEK_ID_SIZE];

#[derive(Clone)]
pub struct EncryptionHeader {
    pub kek_id: KekId,
    pub wrapped_dek: [u8; KEY_SIZE + TAG_SIZE],
    pub nonce: [u8; NONCE_SIZE],
}

impl EncryptionHeader {
    pub(crate) fn to_bytes(&self) -> [u8; ENCRYPTION_HEADER_SIZE] {
        let mut buf = [0u8; ENCRYPTION_HEADER_SIZE];
        buf[0..16].copy_from_slice(&self.kek_id);
        buf[16..28].copy_from_slice(&self.nonce);
        buf[28..76].copy_from_slice(&self.wrapped_dek);
        buf
    }

    pub(crate) fn from_bytes(bytes: &[u8; ENCRYPTION_HEADER_SIZE]) -> Self {
        let mut kek_id = [0u8; KEK_ID_SIZE];
        let mut nonce = [0u8; NONCE_SIZE];
        let mut wrapped_dek = [0u8; KEY_SIZE + TAG_SIZE];
        kek_id.copy_from_slice(&bytes[0..16]);
        nonce.copy_from_slice(&bytes[16..28]);
        wrapped_dek.copy_from_slice(&bytes[28..76]);
        Self {
            kek_id,
            wrapped_dek,
            nonce,
        }
    }
}

impl std::fmt::Debug for EncryptionHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionHeader")
            .field("kek_id", &self.kek_id)
            .field("wrapped_dek", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

pub(crate) fn generate_dek() -> Result<DataEncryptionKey, StorageError> {
    let mut bytes = [0u8; KEY_SIZE];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StorageError::Crypto {
            reason: "failed to generate random DEK".to_string(),
        })?;
    Ok(DataEncryptionKey { bytes })
}

pub(crate) fn generate_kek() -> Result<KeyEncryptionKey, StorageError> {
    let mut bytes = [0u8; KEY_SIZE];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StorageError::Crypto {
            reason: "failed to generate random KEK".to_string(),
        })?;
    Ok(KeyEncryptionKey { bytes })
}

pub(crate) fn generate_host_key() -> Result<HostKey, StorageError> {
    let mut bytes = [0u8; KEY_SIZE];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StorageError::Crypto {
            reason: "failed to generate random host key".to_string(),
        })?;
    Ok(HostKey { bytes })
}

pub(crate) fn wrap_dek(
    dek: &DataEncryptionKey,
    kek: &KeyEncryptionKey,
    kek_id: KekId,
) -> Result<EncryptionHeader, StorageError> {
    let nonce_bytes = random_nonce()?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let unbound =
        UnboundKey::new(&AES_256_GCM, kek.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for DEK wrapping".to_string(),
        })?;
    let aes_key = LessSafeKey::new(unbound);

    let mut buffer = dek.bytes.to_vec();
    aes_key
        .seal_in_place_append_tag(nonce, Aad::from(&kek_id), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "DEK wrapping failed".to_string(),
        })?;

    let mut wrapped_dek = [0u8; KEY_SIZE + TAG_SIZE];
    wrapped_dek.copy_from_slice(&buffer);

    Ok(EncryptionHeader {
        kek_id,
        wrapped_dek,
        nonce: nonce_bytes,
    })
}

pub(crate) fn unwrap_dek(
    header: &EncryptionHeader,
    kek: &KeyEncryptionKey,
) -> Result<DataEncryptionKey, StorageError> {
    let nonce = Nonce::assume_unique_for_key(header.nonce);

    let unbound =
        UnboundKey::new(&AES_256_GCM, kek.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for DEK unwrapping".to_string(),
        })?;
    let aes_key = LessSafeKey::new(unbound);

    let mut buffer = header.wrapped_dek.to_vec();
    let plaintext = aes_key
        .open_in_place(nonce, Aad::from(&header.kek_id), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "DEK unwrapping failed — wrong KEK or corrupted header".to_string(),
        })?;

    let mut bytes = [0u8; KEY_SIZE];
    bytes.copy_from_slice(plaintext);

    Ok(DataEncryptionKey { bytes })
}

pub(crate) fn encrypt_section(
    plaintext: &[u8],
    dek: &DataEncryptionKey,
    nonce_bytes: &[u8; NONCE_SIZE],
    aad: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);

    let unbound =
        UnboundKey::new(&AES_256_GCM, dek.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for data encryption".to_string(),
        })?;
    let key = LessSafeKey::new(unbound);

    let mut buffer = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "data encryption failed".to_string(),
        })?;

    Ok(buffer)
}

pub(crate) struct SectionCipher {
    key: LessSafeKey,
}

impl SectionCipher {
    pub(crate) fn new(dek: &DataEncryptionKey) -> Result<Self, StorageError> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, dek.as_bytes()).map_err(|_| StorageError::Crypto {
                reason: "failed to create AEAD key for data encryption".to_string(),
            })?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    pub(crate) fn seal_into(
        &self,
        out: &mut Vec<u8>,
        plaintext: &[u8],
        nonce_bytes: &[u8; NONCE_SIZE],
        aad: &[u8],
    ) -> Result<usize, StorageError> {
        let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut out[start..])
            .map_err(|_| StorageError::Crypto {
                reason: "data encryption failed".to_string(),
            })?;
        out.extend_from_slice(tag.as_ref());
        Ok(plaintext.len() + TAG_SIZE)
    }
}

pub(crate) fn decrypt_section(
    ciphertext_with_tag: &[u8],
    dek: &DataEncryptionKey,
    nonce_bytes: &[u8; NONCE_SIZE],
    aad: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);

    let unbound =
        UnboundKey::new(&AES_256_GCM, dek.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for data decryption".to_string(),
        })?;
    let key = LessSafeKey::new(unbound);

    let mut buffer = ciphertext_with_tag.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "data decryption failed — wrong DEK or corrupted data".to_string(),
        })?;

    Ok(plaintext.to_vec())
}

pub(crate) fn rewrap_header(
    header: &EncryptionHeader,
    old_kek: &KeyEncryptionKey,
    new_kek: &KeyEncryptionKey,
    new_kek_id: KekId,
) -> Result<EncryptionHeader, StorageError> {
    let dek = unwrap_dek(header, old_kek)?;
    wrap_dek(&dek, new_kek, new_kek_id)
}

fn random_nonce() -> Result<[u8; NONCE_SIZE], StorageError> {
    let mut bytes = [0u8; NONCE_SIZE];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| StorageError::Crypto {
            reason: "failed to generate random nonce".to_string(),
        })?;
    Ok(bytes)
}

pub(crate) fn counter_nonce(counter: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

pub(crate) const SST_FOOTER_BLOCK_INDEX: u32 = u32::MAX;

pub(crate) fn block_nonce(sst_number: u64, block_index: u32) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[..8].copy_from_slice(&sst_number.to_le_bytes());
    nonce[8..12].copy_from_slice(&block_index.to_le_bytes());
    nonce
}

pub(crate) fn encrypt_kek(
    kek: &KeyEncryptionKey,
    host_key: &HostKey,
    kek_id: KekId,
) -> Result<Vec<u8>, StorageError> {
    let nonce_bytes = random_nonce()?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let unbound =
        UnboundKey::new(&AES_256_GCM, host_key.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for KEK encryption".to_string(),
        })?;
    let aes_key = LessSafeKey::new(unbound);

    let mut buffer = kek.bytes.to_vec();
    aes_key
        .seal_in_place_append_tag(nonce, Aad::from(&kek_id), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "KEK encryption failed".to_string(),
        })?;

    let mut output = nonce_bytes.to_vec();
    output.extend_from_slice(&buffer);

    Ok(output)
}

pub(crate) fn decrypt_kek(
    encrypted_kek_with_nonce: &[u8],
    host_key: &HostKey,
    kek_id: KekId,
) -> Result<KeyEncryptionKey, StorageError> {
    if encrypted_kek_with_nonce.len() < NONCE_SIZE + KEY_SIZE + TAG_SIZE {
        return Err(StorageError::Crypto {
            reason: "encrypted KEK too short".to_string(),
        });
    }

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes.copy_from_slice(&encrypted_kek_with_nonce[..NONCE_SIZE]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let unbound =
        UnboundKey::new(&AES_256_GCM, host_key.as_bytes()).map_err(|_| StorageError::Crypto {
            reason: "failed to create AEAD key for KEK decryption".to_string(),
        })?;
    let key = LessSafeKey::new(unbound);

    let mut buffer = encrypted_kek_with_nonce[NONCE_SIZE..].to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(&kek_id), &mut buffer)
        .map_err(|_| StorageError::Crypto {
            reason: "KEK decryption failed — wrong host key or corrupted data".to_string(),
        })?;

    let mut bytes = [0u8; KEY_SIZE];
    bytes.copy_from_slice(plaintext);

    Ok(KeyEncryptionKey { bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_cipher_matches_encrypt_section_byte_for_byte() {
        let dek = generate_dek().expect("dek");
        let cipher = SectionCipher::new(&dek).expect("cipher");

        for record_num in [0u64, 1, 7, 4096, u64::from(u32::MAX)] {
            let plaintext = format!("record {record_num} payload").into_bytes();
            let nonce = counter_nonce(record_num);
            let aad = record_num.to_le_bytes();

            let one_shot = encrypt_section(&plaintext, &dek, &nonce, &aad).expect("one-shot");

            let mut batched = Vec::new();
            let n = cipher
                .seal_into(&mut batched, &plaintext, &nonce, &aad)
                .expect("batched");

            assert_eq!(n, plaintext.len() + TAG_SIZE, "reported length");
            assert_eq!(batched, one_shot, "record {record_num} must match exactly");

            let round_trip = decrypt_section(&batched, &dek, &nonce, &aad).expect("decrypt");
            assert_eq!(round_trip, plaintext);
        }
    }

    #[test]
    fn section_cipher_seal_into_appends_without_clobbering() {
        let dek = generate_dek().expect("dek");
        let cipher = SectionCipher::new(&dek).expect("cipher");

        let prefix = b"\xDE\xAD\xBE\xEF".to_vec();
        let mut buf = prefix.clone();
        let plaintext = b"second record";
        let nonce = counter_nonce(9);
        cipher
            .seal_into(&mut buf, plaintext, &nonce, &9u64.to_le_bytes())
            .expect("seal");

        assert_eq!(
            &buf[..prefix.len()],
            &prefix[..],
            "prefix must be untouched"
        );
        let decrypted = decrypt_section(&buf[prefix.len()..], &dek, &nonce, &9u64.to_le_bytes())
            .expect("decrypt appended region");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn generate_dek_produces_32_bytes() {
        let dek = generate_dek().expect("generate");
        assert_eq!(dek.as_bytes().len(), 32);
    }

    #[test]
    fn generate_kek_produces_32_bytes() {
        let kek = generate_kek().expect("generate");
        assert_eq!(kek.as_bytes().len(), 32);
    }

    #[test]
    fn wrap_and_unwrap_dek_round_trip() {
        let dek = generate_dek().expect("dek");
        let kek = generate_kek().expect("kek");
        let kek_id = [0xAAu8; KEK_ID_SIZE];

        let header = wrap_dek(&dek, &kek, kek_id).expect("wrap");
        let unwrapped = unwrap_dek(&header, &kek).expect("unwrap");

        assert_eq!(dek.as_bytes(), unwrapped.as_bytes());
    }

    #[test]
    fn unwrap_dek_with_wrong_kek_fails() {
        let dek = generate_dek().expect("dek");
        let kek1 = generate_kek().expect("kek1");
        let kek2 = generate_kek().expect("kek2");
        let kek_id = [0xAAu8; KEK_ID_SIZE];

        let header = wrap_dek(&dek, &kek1, kek_id).expect("wrap");
        let result = unwrap_dek(&header, &kek2);

        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong KEK must fail DEK unwrap with Crypto"
        );
    }

    #[test]
    fn unwrap_dek_with_wrong_kek_id_fails() {
        let dek = generate_dek().expect("dek");
        let kek = generate_kek().expect("kek");
        let kek_id1 = [0xAAu8; KEK_ID_SIZE];
        let kek_id2 = [0xBBu8; KEK_ID_SIZE];

        let header = wrap_dek(&dek, &kek, kek_id1).expect("wrap");

        let mut tampered = header.clone();
        tampered.kek_id = kek_id2;

        let result = unwrap_dek(&tampered, &kek);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "AAD/kek_id mismatch must fail DEK unwrap with Crypto"
        );
    }

    #[test]
    fn encrypt_and_decrypt_section_round_trip() {
        let dek = generate_dek().expect("dek");
        let nonce = counter_nonce(42);
        let aad = 42u64.to_le_bytes();
        let plaintext = b"hello world this is some test data for encryption";

        let ciphertext = encrypt_section(plaintext, &dek, &nonce, &aad).expect("encrypt");
        assert_eq!(ciphertext.len(), plaintext.len() + TAG_SIZE);

        let decrypted = decrypt_section(&ciphertext, &dek, &nonce, &aad).expect("decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decrypt_section_with_wrong_aad_fails() {
        let dek = generate_dek().expect("dek");
        let nonce = counter_nonce(42);
        let aad = 42u64.to_le_bytes();
        let plaintext = b"test data";

        let ciphertext = encrypt_section(plaintext, &dek, &nonce, &aad).expect("encrypt");

        let wrong_aad = 99u64.to_le_bytes();
        let result = decrypt_section(&ciphertext, &dek, &nonce, &wrong_aad);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong AAD must fail section decrypt with Crypto, got {result:?}"
        );
    }

    #[test]
    fn decrypt_section_with_wrong_dek_fails() {
        let dek1 = generate_dek().expect("dek1");
        let dek2 = generate_dek().expect("dek2");
        let nonce = counter_nonce(42);
        let aad = 42u64.to_le_bytes();
        let plaintext = b"test data";

        let ciphertext = encrypt_section(plaintext, &dek1, &nonce, &aad).expect("encrypt");

        let result = decrypt_section(&ciphertext, &dek2, &nonce, &aad);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong DEK must fail section decrypt with Crypto, got {result:?}"
        );
    }

    #[test]
    fn decrypt_section_with_wrong_nonce_fails() {
        let dek = generate_dek().expect("dek");
        let nonce1 = counter_nonce(42);
        let nonce2 = counter_nonce(99);
        let aad = 42u64.to_le_bytes();
        let plaintext = b"test data";

        let ciphertext = encrypt_section(plaintext, &dek, &nonce1, &aad).expect("encrypt");

        let result = decrypt_section(&ciphertext, &dek, &nonce2, &aad);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong nonce must fail section decrypt with Crypto, got {result:?}"
        );
    }

    #[test]
    fn rewrap_header_round_trip() {
        let dek = generate_dek().expect("dek");
        let old_kek = generate_kek().expect("old kek");
        let new_kek = generate_kek().expect("new kek");
        let old_kek_id = [0x01u8; KEK_ID_SIZE];
        let new_kek_id = [0x02u8; KEK_ID_SIZE];

        let old_header = wrap_dek(&dek, &old_kek, old_kek_id).expect("wrap old");
        let new_header =
            rewrap_header(&old_header, &old_kek, &new_kek, new_kek_id).expect("rewrap");

        assert_eq!(new_header.kek_id, new_kek_id);

        let unwrapped = unwrap_dek(&new_header, &new_kek).expect("unwrap new");
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
        assert_eq!(new_header.kek_id, new_kek_id);
    }

    #[test]
    fn encrypt_and_decrypt_kek_round_trip() {
        let kek = generate_kek().expect("kek");
        let host_key = generate_host_key().expect("host key");
        let kek_id = [0x42u8; KEK_ID_SIZE];

        let encrypted = encrypt_kek(&kek, &host_key, kek_id).expect("encrypt");
        let decrypted = decrypt_kek(&encrypted, &host_key, kek_id).expect("decrypt");

        assert_eq!(decrypted.as_bytes(), kek.as_bytes());
    }

    #[test]
    fn decrypt_kek_with_wrong_host_key_fails() {
        let kek = generate_kek().expect("kek");
        let host_key1 = generate_host_key().expect("host key 1");
        let host_key2 = generate_host_key().expect("host key 2");
        let kek_id = [0x42u8; KEK_ID_SIZE];

        let encrypted = encrypt_kek(&kek, &host_key1, kek_id).expect("encrypt");
        let result = decrypt_kek(&encrypted, &host_key2, kek_id);

        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong host key must fail KEK decrypt with Crypto"
        );
    }

    #[test]
    fn decrypt_kek_with_wrong_kek_id_fails() {
        let kek = generate_kek().expect("kek");
        let host_key = generate_host_key().expect("host key");
        let kek_id1 = [0x42u8; KEK_ID_SIZE];
        let kek_id2 = [0x99u8; KEK_ID_SIZE];

        let encrypted = encrypt_kek(&kek, &host_key, kek_id1).expect("encrypt");
        let result = decrypt_kek(&encrypted, &host_key, kek_id2);

        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "wrong kek_id (AAD) must fail KEK decrypt with Crypto"
        );
    }

    #[test]
    fn encryption_header_serialization_round_trip() {
        let dek = generate_dek().expect("dek");
        let kek = generate_kek().expect("kek");
        let kek_id = [0xCCu8; KEK_ID_SIZE];

        let header = wrap_dek(&dek, &kek, kek_id).expect("wrap");
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), ENCRYPTION_HEADER_SIZE);

        let parsed = EncryptionHeader::from_bytes(&bytes);
        assert_eq!(parsed.kek_id, header.kek_id);
        assert_eq!(parsed.wrapped_dek, header.wrapped_dek);
        assert_eq!(parsed.nonce, header.nonce);
    }

    #[test]
    fn counter_nonce_produces_unique_values() {
        let n1 = counter_nonce(0);
        let n2 = counter_nonce(1);
        let n3 = counter_nonce(u64::MAX);

        assert_ne!(n1, n2);
        assert_ne!(n2, n3);

        assert_eq!(n1, counter_nonce(0));
    }

    #[test]
    fn distinct_deks_produce_different_ciphertexts() {
        let dek1 = generate_dek().expect("dek1");
        let dek2 = generate_dek().expect("dek2");
        let nonce = counter_nonce(1);
        let aad = 1u64.to_le_bytes();
        let plaintext = b"identical plaintext";

        let ct1 = encrypt_section(plaintext, &dek1, &nonce, &aad).expect("encrypt1");
        let ct2 = encrypt_section(plaintext, &dek2, &nonce, &aad).expect("encrypt2");

        assert_ne!(ct1, ct2);
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn proptest_encrypt_decrypt_round_trip(
            plaintext in prop::collection::vec(any::<u8>(), 0..4096)
        ) {
            let dek = generate_dek().expect("dek");
            let nonce = counter_nonce(42);
            let aad = 42u64.to_le_bytes();

            let ct = encrypt_section(&plaintext, &dek, &nonce, &aad).expect("encrypt");
            prop_assert_eq!(ct.len(), plaintext.len() + TAG_SIZE);

            let decrypted = decrypt_section(&ct, &dek, &nonce, &aad).expect("decrypt");
            prop_assert_eq!(decrypted, plaintext);
        }

        #[test]
        fn proptest_tampered_ciphertext_fails(
            plaintext in prop::collection::vec(any::<u8>(), 1..256)
        ) {
            let dek = generate_dek().expect("dek");
            let nonce = counter_nonce(7);
            let aad = 7u64.to_le_bytes();

            let ct = encrypt_section(&plaintext, &dek, &nonce, &aad).expect("encrypt");

            let mut tampered = ct;
            let last = tampered.len() - 1;
            tampered[last] ^= 0xFF;

            let result = decrypt_section(&tampered, &dek, &nonce, &aad);
            prop_assert!(result.is_err(), "tampering must fail GCM auth");
        }

        #[test]
        fn proptest_wrong_key_fails(
            plaintext in prop::collection::vec(any::<u8>(), 1..256)
        ) {
            let dek1 = generate_dek().expect("dek1");
            let dek2 = generate_dek().expect("dek2");
            let nonce = counter_nonce(1);
            let aad = 1u64.to_le_bytes();

            let ct = encrypt_section(&plaintext, &dek1, &nonce, &aad).expect("encrypt");
            let result = decrypt_section(&ct, &dek2, &nonce, &aad);
            prop_assert!(result.is_err(), "wrong key must fail decryption");
        }
    }

    #[test]
    fn each_wrap_of_a_key_uses_a_new_nonce() {
        let host_key = generate_host_key().expect("host key");
        let kek = generate_kek().expect("kek");
        let id = [7u8; KEK_ID_SIZE];
        let nonce_of = || encrypt_kek(&kek, &host_key, id).expect("wrap")[..NONCE_SIZE].to_vec();
        assert_ne!(nonce_of(), nonce_of());
    }

    #[test]
    fn a_wrapped_key_of_another_length_is_an_error() {
        let host_key = generate_host_key().expect("host key");
        let id = [7u8; KEK_ID_SIZE];
        let whole = encrypt_kek(&generate_kek().expect("kek"), &host_key, id).expect("wrap");
        decrypt_kek(&whole, &host_key, id).expect("the whole key opens");
        for len in 0..whole.len() {
            let opened = decrypt_kek(&whole[..len], &host_key, id).map(drop);
            opened.expect_err("a cut key");
        }

        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, host_key.as_bytes()).expect("host key bytes"),
        );
        let nonce = [3u8; NONCE_SIZE];
        let mut half = vec![5u8; KEY_SIZE / 2];
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&id),
            &mut half,
        )
        .expect("seal");
        let opened = decrypt_kek(&[&nonce[..], &half].concat(), &host_key, id).map(drop);
        opened.expect_err("a key of 16 bytes that is sealed correctly");
    }
}
