use crate::identity::IdentityError;

#[must_use]
pub fn credential_prefix() -> Vec<u8> {
    crate::identity::keys::credential_scan_prefix()
}

#[must_use]
pub fn credential_history_prefix() -> Vec<u8> {
    crate::identity::keys::credential_history_scan_prefix()
}

pub const MAX_PAGE_SIZE: usize = crate::abuse::MAX_PAGE_SIZE;

pub fn cap_page_size(limit: usize) -> Result<usize, IdentityError> {
    if limit > MAX_PAGE_SIZE {
        return Err(IdentityError::InvalidInput {
            reason: format!("page size {limit} exceeds maximum {MAX_PAGE_SIZE}"),
        });
    }
    Ok(limit)
}
