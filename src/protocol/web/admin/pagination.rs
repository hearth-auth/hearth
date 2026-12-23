use serde::Deserialize;

use crate::core::{PageRequest, PagedResult};

pub const PAGE_SIZES: [u32; 5] = [5, 10, 25, 50, 100];

pub const DEFAULT_PER_PAGE: u32 = 25;

#[derive(Debug, Default, Deserialize)]
pub struct AdminPageParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

impl AdminPageParams {
    pub fn per_page_validated(&self) -> u32 {
        validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    pub fn as_page_request(&self) -> PageRequest {
        PageRequest::from_page_number(self.page.unwrap_or(1), self.per_page_validated())
    }
}

pub fn validate_per_page(per_page: u32) -> u32 {
    if PAGE_SIZES.contains(&per_page) {
        per_page
    } else {
        DEFAULT_PER_PAGE
    }
}

pub struct PageWindowItem {
    pub page: Option<u64>,
    pub is_current: bool,
}

impl PageWindowItem {
    pub fn is_ellipsis(&self) -> bool {
        self.page.is_none()
    }
}

pub struct PageSizeOption {
    pub size: u32,
    pub selected: bool,
}

pub struct PaginationView {
    pub current_page: u64,
    pub total_pages: u64,
    pub total: u64,
    pub per_page: u32,
    pub page_size_options: Vec<PageSizeOption>,
    pub prev_page: Option<u64>,
    pub next_page: Option<u64>,
    pub page_window: Vec<PageWindowItem>,
    pub base_url: String,
    pub preserved_params: String,
    pub filter_params: Vec<(String, String)>,
}

impl PaginationView {
    pub fn new<T>(
        result: &PagedResult<T>,
        base_url: impl Into<String>,
        preserved_params: impl Into<String>,
    ) -> Self {
        let current_page = result.current_page();
        let total_pages = result.total_pages();
        let prev_page = if current_page > 1 {
            Some(current_page - 1)
        } else {
            None
        };
        let next_page = if current_page < total_pages {
            Some(current_page + 1)
        } else {
            None
        };

        let preserved_params: String = preserved_params.into();
        let filter_params = parse_query_pairs(&preserved_params);
        let per_page = result.limit;
        let page_size_options = PAGE_SIZES
            .iter()
            .map(|&s| PageSizeOption {
                size: s,
                selected: s == per_page,
            })
            .collect();

        Self {
            current_page,
            total_pages,
            total: result.total,
            per_page,
            page_size_options,
            prev_page,
            next_page,
            page_window: build_page_window(current_page, total_pages),
            base_url: base_url.into(),
            preserved_params,
            filter_params,
        }
    }

    pub fn range_start(&self) -> u64 {
        if self.total == 0 {
            return 0;
        }
        (self.current_page - 1) * u64::from(self.per_page) + 1
    }

    pub fn range_end(&self) -> u64 {
        let end = self.current_page * u64::from(self.per_page);
        end.min(self.total)
    }
}

pub struct PrevNextPager {
    pub total: u64,
    pub range_start: u64,
    pub range_end: u64,
    pub per_page: u32,
    pub page_size_options: Vec<PageSizeOption>,
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
    pub base_url: String,
    pub filter_params: Vec<(String, String)>,
    pub show_total: bool,
}

impl PrevNextPager {
    #[must_use]
    pub fn without_total(mut self) -> Self {
        self.show_total = false;
        self
    }

    pub fn from_cursors(
        total: u64,
        per_page: u32,
        pos: u64,
        shown: usize,
        prev: Option<&str>,
        next: Option<&str>,
        base_url: impl Into<String>,
        preserved_params: &str,
    ) -> Self {
        let base_url: String = base_url.into();
        let tail = if preserved_params.is_empty() {
            String::new()
        } else {
            format!("&{preserved_params}")
        };
        let shown = shown as u64;
        let prev_href = prev.map(|id| {
            let prev_pos = pos.saturating_sub(u64::from(per_page));
            format!("{base_url}?before={id}&pos={prev_pos}&per_page={per_page}{tail}")
        });
        let next_href = next.map(|id| {
            let next_pos = pos.saturating_add(shown);
            format!("{base_url}?after={id}&pos={next_pos}&per_page={per_page}{tail}")
        });
        Self::build(
            total,
            per_page,
            pos,
            shown,
            prev_href,
            next_href,
            base_url,
            preserved_params,
        )
    }

    pub fn from_offsets<T>(
        result: &PagedResult<T>,
        base_url: impl Into<String>,
        preserved_params: &str,
    ) -> Self {
        let base_url: String = base_url.into();
        let tail = if preserved_params.is_empty() {
            String::new()
        } else {
            format!("&{preserved_params}")
        };
        let per_page = result.limit;
        let current = result.current_page();
        let prev_href = (current > 1)
            .then(|| format!("{base_url}?page={}&per_page={per_page}{tail}", current - 1));
        let next_href = (current < result.total_pages())
            .then(|| format!("{base_url}?page={}&per_page={per_page}{tail}", current + 1));
        Self::build(
            result.total,
            per_page,
            result.offset,
            result.items.len() as u64,
            prev_href,
            next_href,
            base_url,
            preserved_params,
        )
    }

    fn build(
        total: u64,
        per_page: u32,
        pos: u64,
        shown: u64,
        prev_href: Option<String>,
        next_href: Option<String>,
        base_url: String,
        preserved_params: &str,
    ) -> Self {
        let (range_start, range_end) = if shown == 0 {
            (0, 0)
        } else {
            (pos.saturating_add(1), pos.saturating_add(shown))
        };
        Self {
            total,
            range_start,
            range_end,
            per_page,
            page_size_options: PAGE_SIZES
                .iter()
                .map(|&size| PageSizeOption {
                    size,
                    selected: size == per_page,
                })
                .collect(),
            prev_href,
            next_href,
            base_url,
            filter_params: parse_query_pairs(preserved_params),
            show_total: true,
        }
    }
}

fn build_page_window(current: u64, total: u64) -> Vec<PageWindowItem> {
    if total == 0 {
        return Vec::new();
    }
    let mk = |p: u64| PageWindowItem {
        page: Some(p),
        is_current: p == current,
    };
    let ellipsis = || PageWindowItem {
        page: None,
        is_current: false,
    };

    if total <= 7 {
        return (1..=total).map(mk).collect();
    }

    let mut pages: Vec<u64> = Vec::new();
    pages.push(1);

    let window_start = current.saturating_sub(2).max(2);
    let window_end = (current + 2).min(total - 1);
    for p in window_start..=window_end {
        pages.push(p);
    }
    pages.push(total);
    pages.dedup();

    let mut out = Vec::with_capacity(pages.len() + 2);
    for (i, &p) in pages.iter().enumerate() {
        if i > 0 {
            let prev = pages[i - 1];
            if p > prev + 1 {
                out.push(ellipsis());
            }
        }
        out.push(mk(p));
    }
    out
}

pub fn encode_param(key: &str, value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        let encoded = value.replace(' ', "+");
        format!("{key}={encoded}")
    }
}

pub fn join_params(parts: &[String]) -> String {
    parts
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter_map(|pair| {
            let mut it = pair.splitn(2, '=');
            let k = it.next()?.to_string();
            let v = it.next().unwrap_or("").to_string();
            if k.is_empty() {
                None
            } else {
                Some((k, v))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_page_allowlist_valid_values_pass_through() {
        for &size in &PAGE_SIZES {
            assert_eq!(
                validate_per_page(size),
                size,
                "allowlist value {size} must pass through"
            );
        }
    }

    #[test]
    fn per_page_out_of_allowlist_clamps_to_default() {
        for &bad in &[0u32, 3, 15, 30, 99, 101, 1000, u32::MAX] {
            assert_eq!(
                validate_per_page(bad),
                DEFAULT_PER_PAGE,
                "out-of-allowlist {bad} must clamp to DEFAULT_PER_PAGE"
            );
        }
    }

    #[test]
    fn admin_page_params_default_gives_page1_default_per_page() {
        let params = AdminPageParams::default();
        let req = params.as_page_request();
        assert_eq!(req.offset, 0, "default page 1 → offset 0");
        assert_eq!(req.limit, DEFAULT_PER_PAGE);
    }

    #[test]
    fn admin_page_params_out_of_allowlist_per_page_clamped() {
        let params = AdminPageParams {
            page: Some(1),
            per_page: Some(100_000),
        };
        assert_eq!(params.per_page_validated(), DEFAULT_PER_PAGE);
        let req = params.as_page_request();
        assert_eq!(req.limit, DEFAULT_PER_PAGE);
    }

    #[test]
    fn admin_page_params_page2_offset_correct() {
        let params = AdminPageParams {
            page: Some(2),
            per_page: Some(25),
        };
        let req = params.as_page_request();
        assert_eq!(req.offset, 25);
        assert_eq!(req.limit, 25);
    }

    fn make_result(total: u64, offset: u64, limit: u32) -> PagedResult<u32> {
        let end = (offset + u64::from(limit)).min(total);
        let count = if offset < total {
            usize::try_from(end - offset).expect("page size fits usize")
        } else {
            0
        };
        PagedResult::new(vec![0u32; count], total, offset, limit)
    }

    #[test]
    fn pagination_view_first_page() {
        let r = make_result(100, 0, 25);
        let v = PaginationView::new(&r, "/items", "");
        assert_eq!(v.current_page, 1);
        assert_eq!(v.total_pages, 4);
        assert_eq!(v.prev_page, None);
        assert_eq!(v.next_page, Some(2));
        assert_eq!(v.range_start(), 1);
        assert_eq!(v.range_end(), 25);
    }

    #[test]
    fn pagination_view_last_page() {
        let r = make_result(100, 75, 25);
        let v = PaginationView::new(&r, "/items", "");
        assert_eq!(v.current_page, 4);
        assert_eq!(v.total_pages, 4);
        assert_eq!(v.prev_page, Some(3));
        assert_eq!(v.next_page, None);
        assert_eq!(v.range_start(), 76);
        assert_eq!(v.range_end(), 100);
    }

    #[test]
    fn preserved_params_carry_search_sort_and_dir_together() {
        let preserved = join_params(&[
            encode_param("q", "alice"),
            encode_param("sort", "email"),
            encode_param("dir", "desc"),
        ]);
        assert_eq!(preserved, "q=alice&sort=email&dir=desc");

        let r = make_result(100, 25, 25);
        let v = PaginationView::new(&r, "/ui/admin/admin-users", preserved);

        assert_eq!(
            v.preserved_params, "q=alice&sort=email&dir=desc",
            "prev/next hrefs embed the full preserved query"
        );
        let keys: Vec<&str> = v.filter_params.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"q"), "page-size form must resend q");
        assert!(keys.contains(&"sort"), "page-size form must resend sort");
        assert!(keys.contains(&"dir"), "page-size form must resend dir");
        assert_eq!(v.current_page, 2);
        assert_eq!(v.prev_page, Some(1));
        assert_eq!(v.next_page, Some(3));
    }

    #[test]
    fn cleared_search_drops_query_from_preserved_params() {
        let preserved = join_params(&[
            encode_param("q", ""),
            encode_param("sort", "email"),
            encode_param("dir", "asc"),
        ]);
        assert_eq!(preserved, "sort=email&dir=asc", "no dangling q= remains");
        let r = make_result(100, 0, 25);
        let v = PaginationView::new(&r, "/ui/admin/admin-users", preserved);
        let keys: Vec<&str> = v.filter_params.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!keys.contains(&"q"), "cleared search must not resurface");
    }

    #[test]
    fn pagination_view_empty_result() {
        let r = make_result(0, 0, 25);
        let v = PaginationView::new(&r, "/items", "");
        assert_eq!(v.total_pages, 0);
        assert_eq!(v.prev_page, None);
        assert_eq!(v.next_page, None);
        assert_eq!(v.range_start(), 0);
        assert_eq!(v.range_end(), 0);
    }

    #[test]
    fn page_window_small_total_no_ellipsis() {
        let w = build_page_window(1, 5);
        let pages: Vec<u64> = w.iter().filter_map(|i| i.page).collect();
        assert_eq!(pages, [1, 2, 3, 4, 5]);
        assert!(!w.iter().any(super::PageWindowItem::is_ellipsis));
    }

    #[test]
    fn page_window_large_total_has_ellipsis() {
        let w = build_page_window(1, 20);
        assert!(
            w.iter().any(super::PageWindowItem::is_ellipsis),
            "expected at least one …"
        );
        let first = w.first().expect("window non-empty").page;
        let last = w.last().expect("window non-empty").page;
        assert_eq!(first, Some(1));
        assert_eq!(last, Some(20));
    }

    #[test]
    fn page_window_middle_page_has_ellipsis_both_sides() {
        let w = build_page_window(10, 20);
        let ellipsis_count = w.iter().filter(|i| i.is_ellipsis()).count();
        assert!(
            ellipsis_count >= 2,
            "middle page on large set must have 2 ellipsis items"
        );
    }

    #[test]
    fn a_position_at_the_end_of_the_range_does_not_overflow() {
        let pager = PrevNextPager::from_cursors(
            1,
            25,
            u64::MAX,
            1,
            Some("a"),
            Some("b"),
            "/ui/admin/users",
            "",
        );
        assert_eq!((pager.range_start, pager.range_end), (u64::MAX, u64::MAX));
    }

    #[test]
    fn page_window_empty_total() {
        let w = build_page_window(1, 0);
        assert!(w.is_empty());
    }

    #[test]
    fn encode_param_empty_value_returns_empty() {
        assert_eq!(encode_param("q", ""), "");
    }

    #[test]
    fn encode_param_non_empty_value() {
        assert_eq!(encode_param("q", "foo bar"), "q=foo+bar");
    }

    #[test]
    fn join_params_filters_empty() {
        let parts = vec![encode_param("q", ""), encode_param("status", "active")];
        assert_eq!(join_params(&parts), "status=active");
    }
}
