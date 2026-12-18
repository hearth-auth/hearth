use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct PaginationParams {
    pub cursor: Option<String>,
}

impl PaginationParams {
    pub fn as_page_request(&self, per_page: u32) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        crate::core::PageRequest::new(offset, per_page)
    }

    pub fn next_cursor_from<T>(result: &crate::core::PagedResult<T>) -> Option<String> {
        let next = result.offset + result.items.len() as u64;
        if next < result.total {
            Some(next.to_string())
        } else {
            None
        }
    }
}
