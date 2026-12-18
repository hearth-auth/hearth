use super::StorageError;

pub fn decode_u64_counter(raw: Option<&[u8]>) -> Result<u64, StorageError> {
    match raw {
        None => Ok(0),
        Some(bytes) => <[u8; 8]>::try_from(bytes)
            .map(u64::from_le_bytes)
            .map_err(|_| StorageError::DeserializationFailed {
                reason: format!("u64 counter is {} bytes, expected 8", bytes.len()),
            }),
    }
}
