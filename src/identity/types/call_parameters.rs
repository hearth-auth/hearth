use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

const MAX_DEPTH: usize = 16;
const MAX_BYTES: usize = 16 * 1024;
const MAX_NUMBER: f64 = 9_007_199_254_740_991.0;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ParameterValue {
    Null,
    Bool(bool),
    Integer(i64),
    Fraction(f64),
    Text(String),
    List(Vec<ParameterValue>),
    Object(BTreeMap<String, ParameterValue>),
}

impl ParameterValue {
    fn depth(&self) -> usize {
        match self {
            Self::List(items) => 1 + items.iter().map(Self::depth).max().unwrap_or(0),
            Self::Object(fields) => 1 + fields.values().map(Self::depth).max().unwrap_or(0),
            _ => 0,
        }
    }
}

impl fmt::Display for ParameterValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&serde_json::to_string(self).map_err(|_| fmt::Error)?)
    }
}

impl<'de> Deserialize<'de> for ParameterValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValueVisitor)
    }
}

struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = ParameterValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(ParameterValue::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(ParameterValue::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        if value.unsigned_abs() >= 1 << 53 {
            return Err(E::custom("a number is outside the exact range of 2^53 - 1"));
        }
        Ok(ParameterValue::Integer(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        self.visit_i64(i64::try_from(value).unwrap_or(i64::MAX))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        if value.abs() > MAX_NUMBER {
            return Err(E::custom("a number is outside the exact range of 2^53 - 1"));
        }
        if value.fract() == 0.0 {
            return format!("{value:.0}")
                .parse()
                .map(ParameterValue::Integer)
                .map_err(E::custom);
        }
        Ok(ParameterValue::Fraction(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(ParameterValue::Text(value.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Self::Value, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element()? {
            list.push(item);
        }
        Ok(ParameterValue::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some((name, value)) = entries.next_entry::<String, ParameterValue>()? {
            if fields.insert(name, value).is_some() {
                return Err(de::Error::custom("an object has a duplicate key"));
            }
        }
        Ok(ParameterValue::Object(fields))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CallParameters(BTreeMap<String, ParameterValue>);

impl CallParameters {
    pub fn iter(&self) -> impl Iterator<Item = (&String, &ParameterValue)> {
        self.0.iter()
    }
}

impl<'de> Deserialize<'de> for CallParameters {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = ParameterValue::deserialize(deserializer)?;
        if value.depth() > MAX_DEPTH {
            return Err(de::Error::custom("parameters are nested deeper than 16"));
        }
        if value.to_string().len() > MAX_BYTES {
            return Err(de::Error::custom("parameters are larger than 16 KiB"));
        }
        match value {
            ParameterValue::Object(fields) => Ok(Self(fields)),
            _ => Err(de::Error::custom("parameters must be an object")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<CallParameters, String> {
        serde_json::from_str(json).map_err(|e| e.to_string())
    }

    #[test]
    fn equal_values_are_equal_in_any_form() {
        for (a, b) in [
            (r#"{"a":1,"b":2}"#, r#"{ "b": 2.0, "a": 1 }"#),
            (r#"{"a":-0.0}"#, r#"{"a":0}"#),
            (r#"{"a":1e3}"#, r#"{"a":1000}"#),
            (r#"{"a":"\u0041"}"#, r#"{"a":"A"}"#),
            (r#"{"a":0.5}"#, r#"{"a":5e-1}"#),
        ] {
            assert_eq!(parse(a).unwrap(), parse(b).unwrap(), "{a} {b}");
        }
    }

    #[test]
    fn different_values_are_different() {
        for (a, b) in [
            (r#"{"a":1}"#, r#"{"a":"1"}"#),
            (r#"{"a":1}"#, r#"{"a":true}"#),
            (r#"{"a":null}"#, "{}"),
            (r#"{"a":[1,2]}"#, r#"{"a":[2,1]}"#),
            (r#"{"a":"\u00e9"}"#, r#"{"a":"e\u0301"}"#),
            (r#"{"a":0.1}"#, r#"{"a":0.10000001}"#),
        ] {
            assert_ne!(parse(a).unwrap(), parse(b).unwrap(), "{a} {b}");
        }
    }

    #[test]
    fn an_ambiguous_or_oversized_object_is_refused() {
        let nested = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
        assert!(parse(&nested(16)).is_ok_and(|p| p.iter().count() == 1));
        let long = |n: usize| format!(r#"{{"a":"{}"}}"#, "x".repeat(n));
        assert!(parse(&long(16 * 1024 - 8)).is_ok_and(|p| p.iter().count() == 1));
        for (json, why) in [
            (r#"{"to":"a","to":"b"}"#.to_string(), "duplicate key"),
            (r#"{"x":[{"to":1,"to":1}]}"#.to_string(), "duplicate key"),
            (r#"{"a":9007199254740992}"#.to_string(), "exact range"),
            (r#"{"a":-9007199254740993}"#.to_string(), "exact range"),
            (r#"{"a":99999999999999999999}"#.to_string(), "exact range"),
            (r#"{"a":1e300}"#.to_string(), "exact range"),
            (nested(17), "nested deeper"),
            (long(16 * 1024 - 7), "larger than"),
            ("[1]".to_string(), "must be an object"),
        ] {
            let refused = parse(&json).unwrap_err();
            assert!(refused.contains(why), "{why}: {refused}");
        }
    }

    #[test]
    fn the_stored_form_reads_back_the_same() {
        let json = r#"{"a":[1,2.5,null,true],"b":{"c":"x"}}"#;
        let parameters = parse(json).unwrap();
        assert_eq!(serde_json::to_string(&parameters).unwrap(), json);
    }
}
