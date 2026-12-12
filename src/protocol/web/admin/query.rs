use std::collections::BTreeMap;

use axum::extract::{FromRequestParts, Query};
use axum::http::request::Parts;
use axum::http::{StatusCode, Uri};
use serde::de::DeserializeOwned;

pub struct DedupQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for DedupQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let query = parts.uri.query().unwrap_or("");
        let rebuilt = dedup_query(query);
        let uri: Uri = format!("http://_/?{rebuilt}")
            .parse()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid query string"))?;
        let Query(value) = Query::<T>::try_from_uri(&uri)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid query string"))?;
        Ok(Self(value))
    }
}

fn dedup_query(query: &str) -> String {
    let mut collapsed: Vec<&str> = Vec::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let key = pair.split('=').next().unwrap_or(pair);
        if let Some(&idx) = seen.get(key) {
            collapsed[idx] = pair;
        } else {
            seen.insert(key, collapsed.len());
            collapsed.push(pair);
        }
    }
    collapsed.join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_scalar_key_keeps_last_value() {
        assert_eq!(
            dedup_query("sort=name&dir=asc&q=foo&q=foo"),
            "sort=name&dir=asc&q=foo"
        );
    }

    #[test]
    fn distinct_last_value_wins() {
        assert_eq!(dedup_query("q=old&sort=email&q=new"), "q=new&sort=email");
        assert_eq!(dedup_query("q=old&q=new"), "q=new");
    }

    #[test]
    fn preserves_order_and_singletons() {
        assert_eq!(
            dedup_query("page=2&per_page=25&sort=name&dir=desc"),
            "page=2&per_page=25&sort=name&dir=desc"
        );
    }

    #[test]
    fn empty_query_is_empty() {
        assert_eq!(dedup_query(""), "");
    }

    #[test]
    fn keyless_and_valueless_pairs_do_not_panic() {
        assert_eq!(dedup_query("a=1&&b&c=2&"), "a=1&b&c=2");
    }
}
