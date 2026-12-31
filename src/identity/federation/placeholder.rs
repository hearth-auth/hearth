use uuid::Uuid;

use crate::core::IdpId;

#[must_use]
pub fn placeholder_address(connector: &IdpId) -> String {
    format!("{}@fed.{}.local", Uuid::new_v4(), connector.as_uuid())
}

#[must_use]
pub fn is_placeholder_address(address: &str) -> bool {
    let is_id = |text: &str| Uuid::parse_str(text).is_ok_and(|id| id.to_string() == text);
    address
        .split_once("@fed.")
        .and_then(|(person, rest)| Some((person, rest.strip_suffix(".local")?)))
        .is_some_and(|(person, connector)| is_id(person) && is_id(connector))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_made_up_address_is_recognised() {
        let made_up = placeholder_address(&IdpId::generate());
        assert!(is_placeholder_address(&made_up), "{made_up}");
        let id = Uuid::new_v4();
        for real in [
            "ann@corp.example".to_string(),
            format!("ann@fed.{id}.local"),
            format!("{id}@fed.corp.local"),
            format!("{id}@{id}.local"),
            format!("{id}@fed.{id}.local.example"),
            format!("{id}@fed.{id}.example"),
            format!("x{made_up}"),
            format!("{}@fed.{id}.local", id.simple()),
            String::new(),
        ] {
            assert!(!is_placeholder_address(&real), "{real}");
        }
    }
}
