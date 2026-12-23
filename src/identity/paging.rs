use crate::identity::IdentityError;

#[must_use]
pub fn credential_scan_prefix_for_migration() -> Vec<u8> {
    crate::identity::keys::credential_scan_prefix()
}

pub const MAX_PAGE_SIZE: usize = crate::abuse::MAX_PAGE_SIZE;

pub fn cap_page_size(limit: usize) -> Result<usize, IdentityError> {
    if limit == 0 {
        return Err(IdentityError::InvalidInput {
            reason: "page size must be at least 1".to_string(),
        });
    }
    if limit > MAX_PAGE_SIZE {
        return Err(IdentityError::InvalidInput {
            reason: format!("page size {limit} exceeds maximum {MAX_PAGE_SIZE}"),
        });
    }
    Ok(limit)
}
