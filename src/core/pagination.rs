use serde::{Deserialize, Serialize};

pub const DEFAULT_PAGE_LIMIT: u32 = 50;

pub const MAX_PAGE_LIMIT: u32 = 200;

pub const DEFAULT_COUNT_CAP: u64 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    pub offset: u64,
    pub limit: u32,
}

impl PageRequest {
    pub fn from_page_number(page: u32, per_page: u32) -> Self {
        let page = page.max(1);
        let limit = per_page.clamp(1, MAX_PAGE_LIMIT);
        let offset = u64::from(page.saturating_sub(1)).saturating_mul(u64::from(limit));
        Self { offset, limit }
    }

    pub fn new(offset: u64, limit: u32) -> Self {
        Self {
            offset,
            limit: limit.clamp(1, MAX_PAGE_LIMIT),
        }
    }
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedResult<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub offset: u64,
    pub limit: u32,
}

impl<T> Default for PagedResult<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            offset: 0,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

impl<T> PagedResult<T> {
    pub fn new(items: Vec<T>, total: u64, offset: u64, limit: u32) -> Self {
        Self {
            items,
            total,
            offset,
            limit,
        }
    }

    pub fn total_pages(&self) -> u64 {
        if self.limit == 0 || self.total == 0 {
            return 0;
        }
        self.total.div_ceil(u64::from(self.limit))
    }

    pub fn current_page(&self) -> u64 {
        if self.limit == 0 {
            return 1;
        }
        self.offset / u64::from(self.limit) + 1
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    use proptest::prelude::*;

    #[test]
    fn page_request_page_1_offset_zero() {
        let req = PageRequest::from_page_number(1, 20);
        assert_eq!(req.offset, 0);
        assert_eq!(req.limit, 20);
    }

    #[test]
    fn page_request_page_2_offset_correct() {
        let req = PageRequest::from_page_number(2, 20);
        assert_eq!(req.offset, 20);
        assert_eq!(req.limit, 20);
    }

    #[test]
    fn page_request_page_number_clamped_to_1() {
        let req = PageRequest::from_page_number(0, 10);
        assert_eq!(req.offset, 0, "page 0 treated as page 1");
    }

    #[test]
    fn page_request_limit_clamped_to_max() {
        let req = PageRequest::from_page_number(1, 9999);
        assert_eq!(req.limit, MAX_PAGE_LIMIT);
    }

    #[test]
    fn page_request_limit_clamped_to_1() {
        let req = PageRequest::from_page_number(1, 0);
        assert_eq!(req.limit, 1);
    }

    #[test]
    fn page_request_new_clamps_limit() {
        let req = PageRequest::new(100, 0);
        assert_eq!(req.limit, 1);
        let req = PageRequest::new(100, u32::MAX);
        assert_eq!(req.limit, MAX_PAGE_LIMIT);
    }

    #[test]
    fn page_request_default_is_first_page() {
        let req = PageRequest::default();
        assert_eq!(req.offset, 0);
        assert_eq!(req.limit, DEFAULT_PAGE_LIMIT);
    }

    #[test]
    fn paged_result_total_pages_rounds_up() {
        let r = PagedResult::new(vec![1u32; 10], 25, 0, 10);
        assert_eq!(r.total_pages(), 3);
    }

    #[test]
    fn paged_result_total_pages_exact() {
        let r = PagedResult::new(vec![1u32; 10], 20, 0, 10);
        assert_eq!(r.total_pages(), 2);
    }

    #[test]
    fn paged_result_total_pages_zero_when_empty() {
        let r: PagedResult<u32> = PagedResult::new(vec![], 0, 0, 10);
        assert_eq!(r.total_pages(), 0);
    }

    #[test]
    fn paged_result_current_page() {
        let r = PagedResult::new(vec![0u32; 5], 100, 40, 20);
        assert_eq!(r.current_page(), 3);
    }

    #[test]
    fn paged_result_current_page_first() {
        let r = PagedResult::new(vec![0u32; 5], 100, 0, 20);
        assert_eq!(r.current_page(), 1);
    }

    #[test]
    fn page_default_is_empty_no_cursor() {
        let p: Page<u32> = Page::default();
        assert_eq!(p.items, [] as [u32; 0]);
        assert!(p.next_cursor.is_none());
    }

    proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 256,
            ..Default::default()
        })]

        #[test]
        fn page_request_window_consistency(
            count in 0u64..=10_000,
            per_page in 1u32..=MAX_PAGE_LIMIT,
            page in 1u32..=200,
        ) {
            let req = PageRequest::from_page_number(page, per_page);
            prop_assert!(req.limit >= 1);
            prop_assert!(req.limit <= MAX_PAGE_LIMIT);

            let window_size = if req.offset >= count {
                0u64
            } else {
                (count - req.offset).min(u64::from(req.limit))
            };
            let items: Vec<u32> = vec![0; usize::try_from(window_size).expect("window fits usize")];
            let result = PagedResult::new(items, count, req.offset, req.limit);

            prop_assert!(result.items.len() as u64 <= u64::from(result.limit));

            if count == 0 {
                prop_assert_eq!(result.total_pages(), 0);
            } else {
                let expected_pages = count.div_ceil(u64::from(req.limit));
                prop_assert_eq!(result.total_pages(), expected_pages);
            }

            let expected_page = req.offset / u64::from(req.limit) + 1;
            prop_assert_eq!(result.current_page(), expected_page);
        }
    }
}
