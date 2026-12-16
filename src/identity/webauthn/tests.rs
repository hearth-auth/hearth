use super::test_helper::WebAuthnTestHelper;
use super::*;

fn test_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

mod ceremonies;
mod challenges;
mod parsing;
mod policy;
