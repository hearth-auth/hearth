use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTrustLevel {
    #[default]
    FirstParty,
    ThirdParty,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_is_first_party_unless_set_and_names_are_snake_case() {
        assert_eq!(ClientTrustLevel::default(), ClientTrustLevel::FirstParty);
        assert_eq!(
            serde_json::to_string(&ClientTrustLevel::ThirdParty).expect("serialize"),
            r#""third_party""#
        );
        let parsed: ClientTrustLevel =
            serde_json::from_str(r#""first_party""#).expect("first_party parses");
        assert_eq!(parsed, ClientTrustLevel::FirstParty);
    }
}
