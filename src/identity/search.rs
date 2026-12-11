#[derive(Debug, Clone)]
pub enum SearchQuery {
    MatchAll,
    Substring(String),
    Glob(Vec<GlobSegment>),
    Exact(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum GlobSegment {
    Literal(String),
    Star,
    Question,
}

impl SearchQuery {
    #[must_use]
    pub fn compile(query: &str) -> Self {
        let q = query.trim();

        if q.len() < 2 {
            return Self::MatchAll;
        }

        if q.starts_with('"') && q.ends_with('"') {
            let inner = q[1..q.len() - 1].to_lowercase();
            return Self::Exact(inner);
        }

        if q.contains('*') || q.contains('?') {
            return Self::Glob(compile_glob(q));
        }

        Self::Substring(q.to_lowercase())
    }

    #[must_use]
    pub fn matches(&self, field: &str) -> bool {
        match self {
            Self::MatchAll => true,
            Self::Substring(pat) => field.to_lowercase().contains(pat.as_str()),
            Self::Exact(pat) => field.to_lowercase() == *pat,
            Self::Glob(segments) => {
                let lower = field.to_lowercase();
                let chars: Vec<char> = lower.chars().collect();
                glob_match(segments, &chars)
            }
        }
    }

    #[must_use]
    pub fn matches_any(&self, fields: &[&str]) -> bool {
        fields.iter().any(|f| self.matches(f))
    }
}

fn compile_glob(pattern: &str) -> Vec<GlobSegment> {
    let mut segments: Vec<GlobSegment> = Vec::new();
    let mut lit = String::new();

    for ch in pattern.to_lowercase().chars() {
        match ch {
            '*' => {
                if !lit.is_empty() {
                    segments.push(GlobSegment::Literal(std::mem::take(&mut lit)));
                }
                if segments.last() != Some(&GlobSegment::Star) {
                    segments.push(GlobSegment::Star);
                }
            }
            '?' => {
                if !lit.is_empty() {
                    segments.push(GlobSegment::Literal(std::mem::take(&mut lit)));
                }
                segments.push(GlobSegment::Question);
            }
            c => lit.push(c),
        }
    }

    if !lit.is_empty() {
        segments.push(GlobSegment::Literal(lit));
    }

    segments
}

#[derive(PartialEq)]
enum GlobToken {
    Lit(char),
    Any,
    Star,
}

fn glob_match(segments: &[GlobSegment], text: &[char]) -> bool {
    let mut toks: Vec<GlobToken> = Vec::new();
    for seg in segments {
        match seg {
            GlobSegment::Literal(s) => toks.extend(s.chars().map(GlobToken::Lit)),
            GlobSegment::Question => toks.push(GlobToken::Any),
            GlobSegment::Star => toks.push(GlobToken::Star),
        }
    }

    let (mut t, mut p) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_t = 0usize;

    while t < text.len() {
        match toks.get(p) {
            Some(GlobToken::Any) => {
                t += 1;
                p += 1;
            }
            Some(GlobToken::Lit(c)) if *c == text[t] => {
                t += 1;
                p += 1;
            }
            Some(GlobToken::Star) => {
                star = Some(p);
                star_t = t;
                p += 1;
            }
            _ => {
                let Some(sp) = star else { return false };
                p = sp + 1;
                star_t += 1;
                t = star_t;
            }
        }
    }

    while matches!(toks.get(p), Some(GlobToken::Star)) {
        p += 1;
    }

    p == toks.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RealmSortField {
    #[default]
    Name,
    Status,
    Created,
}

impl RealmSortField {
    #[must_use]
    pub fn from_param(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "status" => Self::Status,
            "created" => Self::Created,
            _ => Self::Name,
        }
    }

    #[must_use]
    pub fn as_param(&self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Status => "status",
            Self::Created => "created",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrgSortField {
    #[default]
    Name,
    Slug,
}

impl OrgSortField {
    #[must_use]
    pub fn from_param(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "slug" => Self::Slug,
            _ => Self::Name,
        }
    }

    #[must_use]
    pub fn as_param(&self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Slug => "slug",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupSortField {
    #[default]
    Name,
    Slug,
}

impl GroupSortField {
    #[must_use]
    pub fn from_param(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "slug" => Self::Slug,
            _ => Self::Name,
        }
    }

    #[must_use]
    pub fn as_param(&self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Slug => "slug",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserWalk {
    All,
    Status(crate::identity::UserStatus),
}

#[derive(Debug, Clone)]
pub struct UserWalkPage {
    pub users: Vec<crate::identity::User>,
    pub last: Option<crate::core::UserId>,
    pub more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionStatusFilter {
    #[default]
    Active,
    Expired,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPageCursor {
    First,
    After(crate::core::SessionId),
    Before(crate::core::SessionId),
}

#[derive(Debug, Clone)]
pub struct SessionCursorPage {
    pub sessions: Vec<crate::identity::Session>,
    pub prev: Option<crate::core::SessionId>,
    pub next: Option<crate::core::SessionId>,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserPageCursor {
    First,
    After(crate::core::UserId),
    Before(crate::core::UserId),
}

#[derive(Debug, Clone)]
pub struct UserCursorPage {
    pub users: Vec<crate::identity::User>,
    pub has_prev: bool,
    pub has_next: bool,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserSortField {
    #[default]
    Email,
    Name,
    Status,
    Created,
}

impl UserSortField {
    #[must_use]
    pub fn from_param(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "name" => Self::Name,
            "status" => Self::Status,
            "created" => Self::Created,
            _ => Self::Email,
        }
    }

    #[must_use]
    pub fn as_param(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Name => "name",
            Self::Status => "status",
            Self::Created => "created",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDir {
    #[default]
    Asc,
    Desc,
}

impl SortDir {
    #[must_use]
    pub fn from_param(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "desc" => Self::Desc,
            _ => Self::Asc,
        }
    }

    #[must_use]
    pub fn as_param(&self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn m(query: &str, field: &str) -> bool {
        SearchQuery::compile(query).matches(field)
    }

    #[test]
    fn empty_query_matches_all() {
        assert!(m("", "anything@example.com"));
        assert!(m("", ""));
    }

    #[test]
    fn single_char_query_matches_all() {
        assert!(m("j", "john@example.com"));
        assert!(m("j", "alice@example.com"));
    }

    #[test]
    fn whitespace_padded_single_char_matches_all() {
        assert!(m(" a ", "xyz"));
    }

    #[test]
    fn compile_empty_is_match_all() {
        assert!(matches!(SearchQuery::compile(""), SearchQuery::MatchAll));
    }

    #[test]
    fn substring_matches_middle_of_field() {
        assert!(m("ohn", "john@example.com"));
    }

    #[test]
    fn substring_no_match() {
        assert!(!m("xyz", "john@example.com"));
    }

    #[test]
    fn substring_case_insensitive_upper_query() {
        assert!(m("JOHN", "john@example.com"));
    }

    #[test]
    fn substring_case_insensitive_upper_field() {
        assert!(m("john", "JOHN@EXAMPLE.COM"));
    }

    #[test]
    fn two_char_query_is_substring_not_match_all() {
        assert!(m("jo", "john"));
        assert!(!m("jo", "alice"));
    }

    #[test]
    fn exact_whole_field_equality() {
        assert!(m(r#""john@acme.com""#, "john@acme.com"));
    }

    #[test]
    fn exact_no_partial_match_prefix() {
        assert!(!m(r#""john""#, "johnny"));
    }

    #[test]
    fn exact_no_partial_match_suffix() {
        assert!(!m(r#""john""#, "mr.john"));
    }

    #[test]
    fn exact_case_insensitive_query() {
        assert!(m(r#""John@Acme.com""#, "john@acme.com"));
    }

    #[test]
    fn exact_case_insensitive_field() {
        assert!(m(r#""john@acme.com""#, "JOHN@ACME.COM"));
    }

    #[test]
    fn exact_empty_inner_matches_empty_field_only() {
        assert!(m(r#""""#, ""));
        assert!(!m(r#""""#, "nonempty"));
    }

    #[test]
    fn glob_prefix_star_matches_start() {
        assert!(m("john*", "john@example.com"));
        assert!(m("john*", "john"));
    }

    #[test]
    fn glob_prefix_star_no_match_middle() {
        assert!(!m("john*", "mr.john@example.com"));
    }

    #[test]
    fn glob_suffix_star_matches_end() {
        assert!(m("*@acme.com", "john@acme.com"));
        assert!(m("*@acme.com", "alice@acme.com"));
    }

    #[test]
    fn glob_suffix_star_no_match_different_domain() {
        assert!(!m("*@acme.com", "john@other.com"));
    }

    #[test]
    fn glob_anchored_both_ends() {
        assert!(m("a*z", "az"));
        assert!(m("a*z", "abcz"));
        assert!(!m("a*z", "abc"));
        assert!(!m("a*z", "zabc"));
    }

    #[test]
    fn glob_bare_star_matches_anything() {
        assert!(m("*", ""));
        assert!(m("*", "anything"));
    }

    #[test]
    fn glob_consecutive_stars_collapsed() {
        assert!(m("a**z", "az"));
        assert!(m("a**z", "abcz"));
        assert!(!m("a**z", "abc"));
    }

    #[test]
    fn glob_adversarial_pattern_no_catastrophic_backtracking() {
        let field = "a".repeat(64);
        assert!(!m("a*a*a*a*a*a*a*a*b", &field));
        let matching = format!("{}b", "a".repeat(64));
        assert!(m("a*a*a*a*a*a*a*a*b", &matching));
    }

    #[test]
    fn glob_question_matches_exactly_one_char() {
        assert!(m("j?hn", "john"));
        assert!(m("j?hn", "jahn"));
    }

    #[test]
    fn glob_question_no_match_too_short() {
        assert!(!m("j?hn", "jhn"));
    }

    #[test]
    fn glob_question_no_match_too_long() {
        assert!(!m("j?hn", "jooohn"));
    }

    #[test]
    fn glob_question_and_star_combined() {
        assert!(m("?ohn*", "john@example.com"));
        assert!(!m("?ohn*", "ohn@example.com"));
    }

    #[test]
    fn glob_case_insensitive_query() {
        assert!(m("JOHN*", "john@example.com"));
    }

    #[test]
    fn glob_case_insensitive_field() {
        assert!(m("*@acme.com", "ALICE@ACME.COM"));
    }

    #[test]
    fn matches_any_hits_first_field() {
        let q = SearchQuery::compile("john");
        assert!(q.matches_any(&["john@example.com", "Alice"]));
    }

    #[test]
    fn matches_any_hits_second_field() {
        let q = SearchQuery::compile("alice");
        assert!(q.matches_any(&["john@example.com", "Alice Smith"]));
    }

    #[test]
    fn matches_any_no_match() {
        let q = SearchQuery::compile("xyz");
        assert!(!q.matches_any(&["john@example.com", "Alice Smith"]));
    }

    #[test]
    fn matches_any_empty_slice_is_false() {
        let q = SearchQuery::compile("john");
        assert!(!q.matches_any(&[]));
    }

    #[test]
    fn match_all_on_empty_slice_is_false() {
        let q = SearchQuery::compile("");
        assert!(!q.matches_any(&[]));
    }
}
