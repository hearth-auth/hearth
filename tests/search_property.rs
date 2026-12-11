#![allow(clippy::unwrap_used)]

use hearth::identity::search::SearchQuery;
use proptest::prelude::*;

proptest! {
    #[test]
    fn compile_never_panics(q in ".*") {
        let _ = SearchQuery::compile(&q);
    }

    #[test]
    fn compile_glob_unicode_never_panics(
        q in r#"[*?"a-z0-9\u{0080}-\u{FFFF}]{0,64}"#,
    ) {
        let _ = SearchQuery::compile(&q);
    }

    #[test]
    fn exact_implies_substring(
        p in "[a-z0-9@._]{2,32}",
        f in "[a-z0-9@._]{0,64}",
    ) {
        let exact_query = format!("\"{}\"", p);
        let exact_matches = SearchQuery::compile(&exact_query).matches(&f);
        let substr_matches = SearchQuery::compile(&p).matches(&f);

        if exact_matches {
            prop_assert!(
                substr_matches,
                "exact matched but substring did not: pattern={p:?} field={f:?}"
            );
        }
    }
}
