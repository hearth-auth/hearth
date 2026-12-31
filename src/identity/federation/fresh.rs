use serde::{Deserialize, Serialize};

use crate::core::Timestamp;

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_AUTH_TIME: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;
const MICROS_PER_SEC: i64 = 1_000_000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FreshSignIn {
    pub max_age_secs: i64,
    pub asked_at: Timestamp,
    pub required: bool,
}

impl FreshSignIn {
    #[must_use]
    pub fn met_by(
        self,
        authenticated_at: Option<Timestamp>,
        leeway_seconds: u32,
        now: Timestamp,
    ) -> bool {
        let Some(at) = authenticated_at else {
            return !self.required;
        };
        let at = at.add_micros(i64::from(leeway_seconds) * MICROS_PER_SEC);
        let oldest = now.add_micros(-self.max_age_secs.saturating_mul(MICROS_PER_SEC));
        at >= self.asked_at || at >= oldest
    }

    pub(super) fn ask(self, issuer: &str, query: &mut form_urlencoded::Serializer<'_, String>) {
        if issuer == GOOGLE_ISSUER {
            query.append_pair("prompt", "select_account");
            if self.required {
                query.append_pair("claims", GOOGLE_AUTH_TIME);
            }
            return;
        }
        if self.max_age_secs == 0 {
            query.append_pair("prompt", "login");
        }
        query.append_pair("max_age", &self.max_age_secs.to_string());
    }
}

pub(super) fn auth_time(seconds: Option<i64>, now: Timestamp) -> Option<Timestamp> {
    let at = seconds?.checked_mul(MICROS_PER_SEC)?;
    Some(Timestamp::from_micros(at).min(now))
}

pub(super) fn whole_seconds<'de, D>(value: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Seconds {
        Whole(i64),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Seconds::deserialize(value)? {
        Seconds::Whole(seconds) => Some(seconds),
        Seconds::Other(_) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60;

    fn secs(at: i64) -> Timestamp {
        Timestamp::from_micros(at * MICROS_PER_SEC)
    }

    #[test]
    fn a_demand_is_met_by_a_new_enough_sign_in_only() {
        let (asked, now) = (secs(10_000), secs(10_100));
        let demand = |max_age_secs, required| FreshSignIn {
            max_age_secs,
            asked_at: asked,
            required,
        };
        for (max_age, required, at, met) in [
            (0, true, Some(10_000), true),
            (0, true, Some(10_000 - MINUTE), true),
            (0, true, Some(10_000 - MINUTE - 1), false),
            (0, true, None, false),
            (0, false, None, true),
            (0, false, Some(9_000), false),
            (3_600, true, Some(10_100 - 3_600 - MINUTE), true),
            (3_600, true, Some(10_100 - 3_600 - MINUTE - 1), false),
            (i64::from(u32::MAX), true, Some(0), true),
            (i64::from(u32::MAX), true, None, false),
        ] {
            assert_eq!(
                demand(max_age, required).met_by(at.map(secs), 60, now),
                met,
                "max_age {max_age}, required {required}, at {at:?}"
            );
        }
    }

    #[test]
    fn auth_time_is_a_whole_number_and_never_in_the_future() {
        let now = secs(500);
        let read = |json: &str| {
            #[derive(Deserialize)]
            struct Claims {
                #[serde(default, deserialize_with = "whole_seconds")]
                auth_time: Option<i64>,
            }
            let claims: Claims = serde_json::from_str(json).expect("claims");
            auth_time(claims.auth_time, now)
        };
        assert_eq!(read(r#"{"auth_time":400}"#), Some(secs(400)));
        assert_eq!(read(r#"{"auth_time":900}"#), Some(now));
        for unknown in [
            "{}",
            r#"{"auth_time":"400"}"#,
            r#"{"auth_time":null}"#,
            r#"{"auth_time":9223372036854775807}"#,
        ] {
            assert_eq!(read(unknown), None, "{unknown}");
        }
    }
}
