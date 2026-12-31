use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimValue(serde_json::Value);

impl ClaimValue {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self(serde_json::Value::String(text.into()))
    }

    #[must_use]
    pub fn texts<I, S>(texts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(serde_json::Value::Array(
            texts
                .into_iter()
                .map(|text| serde_json::Value::String(text.into()))
                .collect(),
        ))
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        self.0.as_str()
    }

    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0.is_null()
    }

    #[must_use]
    pub fn number(number: i64) -> Self {
        Self(serde_json::Value::from(number))
    }

    #[must_use]
    pub fn is_within(&self, limit: &ClaimValue) -> bool {
        match (self.0.as_f64(), limit.0.as_f64()) {
            (Some(value), Some(limit)) => value <= limit,
            _ => self == limit,
        }
    }
}

impl fmt::Display for ClaimValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CustomClaims(BTreeMap<String, ClaimValue>);

impl CustomClaims {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, value: ClaimValue) {
        self.0.insert(name.into(), value);
    }

    pub fn extend(&mut self, other: CustomClaims) {
        self.0.extend(other.0);
    }

    pub fn remove(&mut self, name: &str) -> Option<ClaimValue> {
        self.0.remove(name)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.0.retain(|name, _| keep(name));
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ClaimValue> {
        self.0.get(name)
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|value| value.0.as_str())
    }

    #[must_use]
    pub fn texts(&self, name: &str) -> Vec<String> {
        match self.0.get(name).map(|value| &value.0) {
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &ClaimValue)> {
        self.0.iter().map(|(name, value)| (name.as_str(), value))
    }
}

#[cfg(test)]
mod tests {
    use super::{ClaimValue, CustomClaims};
    use serde::{Deserialize, Serialize};

    const WIRE: &str = r#"{"employee_id":"E-17","level":3,"nested":{"b":[1,"x"],"a":null},"tags":["a","b"],"vip":true}"#;

    #[test]
    fn a_claim_set_writes_the_bytes_a_json_value_writes() {
        let claims: CustomClaims = serde_json::from_str(WIRE).expect("parse");
        let out = serde_json::to_string(&claims).expect("serialize");
        let reparsed: serde_json::Value = serde_json::from_str(&out).expect("reparse");
        let original: serde_json::Value = serde_json::from_str(WIRE).expect("original");
        assert_eq!(reparsed, original);
        assert_eq!(out, original.to_string());
    }

    #[test]
    fn a_claim_set_is_written_in_name_order() {
        let mut claims = CustomClaims::new();
        claims.insert("zeta", ClaimValue::text("z"));
        claims.insert("alpha", ClaimValue::number(1));
        assert_eq!(
            serde_json::to_string(&claims).expect("serialize"),
            r#"{"alpha":1,"zeta":"z"}"#
        );
    }

    #[test]
    fn a_claim_set_rejects_json_that_is_not_an_object() {
        assert!(serde_json::from_str::<CustomClaims>("[1,2]").is_err());
        assert!(serde_json::from_str::<CustomClaims>(r#""claims""#).is_err());
        assert!(serde_json::from_str::<CustomClaims>("7").is_err());
    }

    #[derive(Serialize, Deserialize)]
    struct Token {
        sub: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        roles: Vec<String>,
        #[serde(default, flatten)]
        custom: CustomClaims,
    }

    #[test]
    fn a_flattened_claim_set_collects_every_unknown_claim() {
        let token: Token =
            serde_json::from_str(r#"{"sub":"u1","roles":["admin"],"tier":"gold","n":2}"#)
                .expect("parse");
        assert_eq!(token.sub, "u1");
        assert_eq!(token.roles, vec!["admin".to_string()]);
        assert_eq!(token.custom.len(), 2);
        assert_eq!(token.custom.text("tier"), Some("gold"));
        assert_eq!(
            serde_json::to_string(&token).expect("serialize"),
            r#"{"sub":"u1","roles":["admin"],"n":2,"tier":"gold"}"#
        );
    }

    #[test]
    fn text_reads_only_a_string_claim() {
        let claims: CustomClaims = serde_json::from_str(WIRE).expect("parse");
        assert_eq!(claims.text("employee_id"), Some("E-17"));
        assert_eq!(claims.text("level"), None);
        assert_eq!(claims.text("tags"), None);
        assert_eq!(claims.text("missing"), None);
    }

    #[test]
    fn texts_reads_the_strings_of_an_array_claim() {
        let claims: CustomClaims =
            serde_json::from_str(r#"{"roles":["a",1,"b",null],"one":"a"}"#).expect("parse");
        assert_eq!(
            claims.texts("roles"),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(claims.texts("one"), Vec::<String>::new());
        assert_eq!(claims.texts("missing"), Vec::<String>::new());
    }

    #[test]
    fn constructors_write_the_expected_json() {
        assert_eq!(ClaimValue::text("x").to_string(), r#""x""#);
        assert_eq!(ClaimValue::texts(["a", "b"]).to_string(), r#"["a","b"]"#);
        assert_eq!(ClaimValue::texts(Vec::<String>::new()).to_string(), "[]");
        assert_eq!(ClaimValue::number(-7).to_string(), "-7");
    }

    #[test]
    fn remove_retain_and_extend_edit_the_set_by_name() {
        let mut claims: CustomClaims = serde_json::from_str(WIRE).expect("parse");
        assert_eq!(
            claims.remove("vip"),
            Some(ClaimValue(serde_json::Value::Bool(true)))
        );
        assert!(!claims.contains("vip"));
        claims.retain(|name| name != "tags");
        assert!(!claims.contains("tags"));
        let mut extra = CustomClaims::new();
        extra.insert("employee_id", ClaimValue::text("E-18"));
        extra.insert("new", ClaimValue::number(1));
        claims.extend(extra);
        assert_eq!(claims.text("employee_id"), Some("E-18"));
        assert_eq!(
            claims.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            vec!["employee_id", "level", "nested", "new"]
        );
    }

    #[test]
    fn a_number_is_within_a_larger_or_equal_number() {
        assert!(ClaimValue::number(50).is_within(&ClaimValue::number(100)));
        assert!(ClaimValue::number(100).is_within(&ClaimValue::number(100)));
        assert!(!ClaimValue::number(101).is_within(&ClaimValue::number(100)));
        let half: ClaimValue = serde_json::from_str("0.5").expect("parse");
        assert!(half.is_within(&ClaimValue::number(1)));
    }

    #[test]
    fn any_other_value_is_within_only_an_equal_value() {
        assert!(ClaimValue::text("inbox").is_within(&ClaimValue::text("inbox")));
        assert!(!ClaimValue::text("spam").is_within(&ClaimValue::text("inbox")));
        assert!(!ClaimValue::text("1").is_within(&ClaimValue::number(1)));
        assert!(!ClaimValue::number(1).is_within(&ClaimValue::text("1")));
    }

    #[test]
    fn a_claim_value_reads_operator_yaml_as_json() {
        let value: ClaimValue = serde_norway::from_str("[gold, 2]").expect("yaml");
        assert_eq!(value.to_string(), r#"["gold",2]"#);
    }
}
