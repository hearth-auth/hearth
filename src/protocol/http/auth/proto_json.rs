use serde::Serialize;

pub(crate) fn proto_to_rest_json<T: Serialize>(value: &T) -> serde_json::Value {
    match serde_json::to_value(value) {
        Ok(mut v) => {
            int64_strings_to_numbers(&mut v);
            v
        }
        Err(e) => {
            tracing::error!(error = %e, "proto serialization failed");
            serde_json::Value::Null
        }
    }
}

const PROTO_INT64_FIELDS: &[&str] = &[
    "added_at_micros",
    "assigned_at_micros",
    "created_at",
    "created_at_micros",
    "end_time",
    "event_count",
    "exp",
    "expires_at",
    "expires_in",
    "granted_at",
    "iat",
    "interval",
    "last_refreshed_at",
    "session_ttl_micros",
    "start_time",
    "timestamp",
    "updated_at",
    "updated_at_micros",
];

const PROTO_STRING_MAP: &str = "attributes";

fn int64_strings_to_numbers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (name, field) in map.iter_mut() {
                if PROTO_INT64_FIELDS.contains(&name.as_str()) {
                    let number = field.as_str().and_then(|s| s.parse::<i64>().ok());
                    if let Some(number) = number {
                        *field = number.into();
                    }
                } else if name != PROTO_STRING_MAP {
                    int64_strings_to_numbers(field);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(int64_strings_to_numbers),
        _ => {}
    }
}

#[cfg(test)]
mod proto_json_tests {
    use super::proto_to_rest_json;
    use crate::protocol::proto::identity::v1 as pb;

    #[test]
    fn coerces_proto_int64_field_to_json_number() {
        let resp = pb::ClientCredentialsResponse {
            access_token: "tok".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 3600,
            scope: Some("openid".to_string()),
        };
        let v = proto_to_rest_json(&resp);
        let expires = v.get("expiresIn").or_else(|| v.get("expires_in"));
        let expires = expires.expect("expires_in field present in serialized proto");
        assert!(
            expires.is_number(),
            "int64 field must be coerced to a JSON number, got: {expires:?}"
        );
        assert_eq!(expires.as_i64(), Some(3600));
    }

    #[test]
    fn preserves_large_int64_without_precision_loss() {
        let big: i64 = 9_007_199_254_740_993;
        let v = proto_to_rest_json(&serde_json::json!({ "users": [{ "exp": big.to_string() }] }));
        assert_eq!(v["users"][0]["exp"].as_i64(), Some(big));
    }

    #[test]
    fn a_string_of_digits_stays_a_string() {
        let v = proto_to_rest_json(&serde_json::json!({
            "display_name": "007",
            "attributes": { "exp": "42" },
        }));
        assert_eq!(v["display_name"].as_str(), Some("007"));
        assert_eq!(v["attributes"]["exp"].as_str(), Some("42"));
    }

    #[test]
    fn every_int64_field_of_the_protos_is_listed() {
        let protos = [
            include_str!("../../../../proto/hearth/identity/v1/identity.proto"),
            include_str!("../../../../proto/hearth/identity/v1/oauth.proto"),
            include_str!("../../../../proto/hearth/rbac/v1/rbac.proto"),
            include_str!("../../../../proto/hearth/events/v1/audit.proto"),
        ];
        let mut declared: Vec<&str> = protos
            .iter()
            .flat_map(|proto| proto.lines())
            .filter_map(|line| {
                let mut words = line
                    .split_whitespace()
                    .skip_while(|word| *word == "optional");
                matches!(words.next(), Some("int64" | "uint64")).then(|| words.next())?
            })
            .collect();
        declared.sort_unstable();
        declared.dedup();
        assert_eq!(declared, super::PROTO_INT64_FIELDS);
    }

    #[test]
    fn leaves_non_integer_strings_untouched() {
        let v = proto_to_rest_json(&serde_json::json!({
            "token": "abc123def",
            "flag": true,
            "empty": "",
        }));
        assert_eq!(v["token"].as_str(), Some("abc123def"));
        assert_eq!(v["flag"].as_bool(), Some(true));
        assert_eq!(v["empty"].as_str(), Some(""));
    }
}
