use super::user_write_races::{disable, Fixture};
use super::*;

use crate::identity::oidc::RefreshBindContext;
use crate::identity::tokens::{decode_claims_unverified, TokenPair};

const SECOND: i64 = 1_000_000;

struct SignedIn {
    f: Fixture,
    user: UserId,
    session: SessionId,
    first: String,
    fid: String,
}

type Refreshed = Result<TokenPair, IdentityError>;

impl SignedIn {
    fn new() -> Self {
        let f = Fixture::new();
        let user = f.create("repeat@example.com").expect("user").id().clone();
        let session = f
            .engine
            .create_session(&f.realm, &user, &SessionContext::default())
            .expect("session")
            .id()
            .clone();
        let pair = f
            .engine
            .issue_tokens(&f.realm, &user, &session)
            .expect("tokens");
        let first = pair.refresh_token().to_string();
        let fid = decode_claims_unverified(&first)
            .expect("claims")
            .fid
            .expect("family");
        f.clock.advance(SECOND);
        Self {
            f,
            user,
            session,
            first,
            fid,
        }
    }

    fn another_node(&self, session: SessionConfig) -> EmbeddedIdentityEngine {
        let storage = Arc::clone(&self.f.storage) as Arc<dyn StorageEngine>;
        let clock = Arc::clone(&self.f.clock) as Arc<dyn Clock>;
        let audit = EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock));
        let config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            session,
            ..IdentityConfig::default()
        };
        EmbeddedIdentityEngine::new(storage, clock, config, Arc::new(audit)).expect("engine")
    }

    fn refresh(&self, token: &str) -> Refreshed {
        self.f
            .engine
            .refresh_tokens(&self.f.realm, token, None, None)
    }

    fn refresh_with_key(&self, token: &str, jkt: &str, jti: &str) -> Refreshed {
        let proof = RefreshBindContext {
            authenticated_client_id: None,
            dpop_jti: Some(jti.to_string()),
        };
        self.f
            .engine
            .refresh_tokens(&self.f.realm, token, Some(jkt), Some(&proof))
    }

    fn row(&self, key: &[u8]) -> Vec<u8> {
        let row = self.f.storage.get(&self.f.realm, key).expect("read");
        row.expect("the row is stored")
    }

    fn assert_signed_in(&self, signed_in: bool) {
        let session = self.f.engine.get_session(&self.f.realm, &self.session);
        assert_eq!(session.expect("read").is_some(), signed_in);
    }

    fn assert_ends_the_session(&self, token: &str) {
        let reused = self.refresh(token);
        assert!(
            matches!(reused, Err(IdentityError::TokenRevoked)),
            "{reused:?}"
        );
        self.assert_signed_in(false);
    }
}

#[test]
fn a_refresh_repeated_within_ten_seconds_gives_the_same_refresh_token() {
    let s = SignedIn::new();
    let rows = [
        keys::encode_session_id(&s.session),
        keys::encode_grant_family(&s.fid),
    ];
    let answered = s.refresh(&s.first).expect("the first refresh");
    let stored = rows.each_ref().map(|key| s.row(key));

    for wait in [0, 4 * SECOND, 6 * SECOND] {
        s.f.clock.advance(wait);
        let repeated = s.refresh(&s.first).expect("the repeat");
        assert_eq!(repeated.refresh_token(), answered.refresh_token());
        s.f.engine
            .validate_token(&s.f.realm, repeated.access_token())
            .expect("the access token of a repeat works");
    }
    assert!(
        stored == rows.each_ref().map(|key| s.row(key)),
        "a repeat changed the lifetime of the session or of the refresh token"
    );
    s.refresh(answered.refresh_token())
        .expect("the refresh token that both answers carry works");
}

#[test]
fn the_access_token_of_a_repeat_ends_with_the_session() {
    let s = SignedIn::new();
    let node = s.another_node(SessionConfig {
        ttl_micros: 60 * SECOND,
    });
    let end_of_access = |token: &str| {
        let pair = node.refresh_tokens(&s.f.realm, token, None, None);
        let pair = pair.expect("refresh");
        decode_claims_unverified(pair.access_token())
            .expect("claims")
            .exp
    };
    let first = end_of_access(&s.first);
    s.f.clock.advance(9 * SECOND);
    assert_eq!(end_of_access(&s.first), first);
}

#[test]
fn a_refresh_token_that_comes_back_after_ten_seconds_ends_the_session() {
    let s = SignedIn::new();
    s.refresh(&s.first).expect("the first refresh");
    s.f.clock.advance(10 * SECOND + 1);
    s.assert_ends_the_session(&s.first);
}

#[test]
fn a_refresh_token_whose_successor_was_used_ends_the_session() {
    let s = SignedIn::new();
    let second = s.refresh(&s.first).expect("the first refresh");
    s.refresh(second.refresh_token())
        .expect("the second refresh");
    s.assert_ends_the_session(&s.first);
}

#[test]
fn a_repeat_after_a_key_change_gives_the_token_that_the_old_key_signed() {
    let s = SignedIn::new();
    let answered = s.refresh(&s.first).expect("the first refresh");
    s.f.engine
        .rotate_realm_signing_key(&s.f.realm, 3600)
        .expect("a new key");
    let repeated = s.refresh(&s.first).expect("the repeat");
    assert_eq!(repeated.refresh_token(), answered.refresh_token());
}

#[test]
fn a_repeat_after_a_key_change_without_a_grace_period_is_refused() {
    let s = SignedIn::new();
    s.refresh(&s.first).expect("the first refresh");
    s.f.engine
        .rotate_realm_signing_key(&s.f.realm, 0)
        .expect("a new key");
    let repeated = s.refresh(&s.first);
    assert!(
        matches!(repeated, Err(IdentityError::InvalidToken)),
        "{repeated:?}"
    );
}

#[test]
fn a_repeat_runs_the_checks_of_a_first_refresh() {
    let s = SignedIn::new();
    s.refresh(&s.first).expect("the first refresh");
    disable(&s.f.engine, &s.f.realm, &s.user);
    let repeated = s.refresh(&s.first);
    assert!(repeated.is_err(), "a disabled user got {repeated:?}");

    let s = SignedIn::new();
    s.refresh(&s.first).expect("the first refresh");
    s.f.engine
        .revoke_session(&s.f.realm, &s.session)
        .expect("sign out");
    let repeated = s.refresh(&s.first);
    assert!(repeated.is_err(), "an ended session got {repeated:?}");
}

#[test]
fn a_repeat_needs_the_key_that_the_first_refresh_was_bound_to() {
    let s = SignedIn::new();
    let answered = s
        .refresh_with_key(&s.first, "key-of-the-client", "proof-1")
        .expect("the first refresh");

    for repeated in [
        s.refresh(&s.first),
        s.refresh_with_key(&s.first, "another-key", "proof-2"),
    ] {
        assert!(
            matches!(repeated, Err(IdentityError::DPopBindingMismatch)),
            "{repeated:?}"
        );
    }
    let repeated = s
        .refresh_with_key(&s.first, "key-of-the-client", "proof-3")
        .expect("the repeat with the same key");
    assert_eq!(repeated.refresh_token(), answered.refresh_token());
}

#[test]
fn a_sign_out_in_the_middle_of_a_repeat_wins() {
    let s = SignedIn::new();
    s.refresh(&s.first).expect("the first refresh");
    let fid = s.fid.clone();
    s.f.after_reading(
        keys::encode_grant_family_revoked(&s.fid),
        move |engine, realm| {
            assert!(engine.revoke_family(realm, &fid).expect("revoke"));
        },
    );
    let repeated = s.refresh(&s.first);
    s.f.assert_hook_ran();
    assert!(
        matches!(repeated, Err(IdentityError::TokenRevoked)),
        "{repeated:?}"
    );
}

#[test]
fn a_use_of_the_successor_in_the_middle_of_a_repeat_ends_the_session() {
    let s = SignedIn::new();
    let second = s.refresh(&s.first).expect("the first refresh");
    let other_node = s.another_node(SessionConfig::default());
    let successor = second.refresh_token().to_string();
    s.f.after_reading(
        keys::encode_grant_family_revoked(&s.fid),
        move |_, realm| {
            other_node
                .refresh_tokens(realm, &successor, None, None)
                .expect("the successor is used on another node");
        },
    );
    s.assert_ends_the_session(&s.first);
    s.f.assert_hook_ran();
}

#[test]
fn the_store_holds_no_refresh_token_that_can_be_read_out() {
    let s = SignedIn::new();
    let second = s.refresh(&s.first).expect("the first refresh");
    let secrets = [s.first.as_str(), second.refresh_token()]
        .map(|token| token.rsplit('.').next().expect("signature"));
    for realm in [&s.f.realm, &keys::system_realm_id()] {
        for row in s.f.storage.scan(realm, &[], &[0xff]).expect("scan") {
            for secret in secrets {
                assert!(
                    !row.value
                        .windows(secret.len())
                        .any(|part| part == secret.as_bytes()),
                    "{} holds the signature of a refresh token",
                    String::from_utf8_lossy(&row.key)
                );
            }
        }
    }
}
