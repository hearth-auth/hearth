use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{ClientId, Clock, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::{
    ClientTrustLevel, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError,
    RefreshBindContext, RegisterClientRequest, Rfc8693Request, SessionContext,
    TokenIssuanceContext, TokenPair,
};
use hearth::storage::StorageEngine;
use hearth_test_support::approvals;
use hearth_test_support::common::{self, ListedExchange};
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::pages::{signed_in, Pages};
use reqwest::StatusCode;

const MINUTE: i64 = 60_000_000;

struct Fixture {
    h: common::TestHarness,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
    app: ClientId,
}

async fn fixture() -> Fixture {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let h = common::TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .unwrap();
    let realm = h.create_realm();
    h.declare_scopes(&realm, &["mail:read", "mail:send"]);
    let user = approvals::user_with(h.identity(), h.rbac(), &realm, "tool.mail.invoke");
    let app = RegisterClientRequest {
        client_name: "Mail app".to_string(),
        redirect_uris: vec!["https://mail.example.com/cb".to_string()],
        grant_types: ["authorization_code", "refresh_token"]
            .map(String::from)
            .to_vec(),
        trust_level: ClientTrustLevel::FirstParty,
        require_pkce: true,
        ..RegisterClientRequest::default()
    };
    let app = h.identity().register_client(&realm, &app).unwrap();
    let app = app.client_id().clone();
    Fixture {
        h,
        clock,
        realm,
        user,
        app,
    }
}

impl Fixture {
    fn exchanger(&self, name: &str) -> ClientId {
        let request = RegisterClientRequest {
            client_name: name.to_string(),
            redirect_uris: vec!["https://exchanger.example.com/cb".to_string()],
            client_secret: Some("exchanger-secret-0123456789".to_string()),
            grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
            trust_level: ClientTrustLevel::FirstParty,
            ..RegisterClientRequest::default()
        };
        let client = self.h.identity().register_client(&self.realm, &request);
        client.unwrap().client_id().clone()
    }

    fn sign_in(&self, user: &UserId) -> TokenPair {
        let id = self.h.identity();
        let session = id
            .create_session(&self.realm, user, &SessionContext::default())
            .unwrap();
        let context = TokenIssuanceContext {
            amr: Vec::new(),
            client_id: Some(self.app.clone()),
            granted_scopes: ["mail:read", "mail:send"].map(String::from).into(),
            oid: None,
            resource: None,
            dpop_jkt: None,
        };
        id.issue_tokens_with_context(&self.realm, user, session.id(), &context)
            .unwrap()
    }

    fn refresh(&self, tokens: &TokenPair) -> TokenPair {
        let bound = RefreshBindContext {
            authenticated_client_id: Some(self.app.clone()),
            ..RefreshBindContext::default()
        };
        self.h
            .identity()
            .refresh_tokens(&self.realm, tokens.refresh_token(), None, Some(&bound))
            .unwrap()
    }

    fn request(subject: &TokenPair, actor: &ClientId, scope: &str) -> Rfc8693Request {
        Rfc8693Request {
            client_id: actor.clone(),
            subject_token: subject.access_token().to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: Some(scope.to_string()),
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        }
    }

    fn exchange(
        &self,
        subject: &TokenPair,
        actor: &ClientId,
        scope: &str,
    ) -> Result<String, IdentityError> {
        let request = Self::request(subject, actor, scope);
        self.h
            .identity()
            .listed_exchange(&self.realm, &request)
            .map(|answer| answer.access_token)
    }

    fn refused(&self, subject: &TokenPair, actor: &ClientId) -> bool {
        matches!(
            self.exchange(subject, actor, "mail:read"),
            Err(IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            })
        )
    }

    fn revoke_path(actor: &ClientId) -> String {
        format!("/ui/consent/delegations/actors/{}/revoke", actor.as_uuid())
    }

    async fn revoke(&self, user: &UserId, actor: &ClientId) -> StatusCode {
        let cookie = signed_in(&self.h, &self.realm, user);
        let pages = Pages::new(&self.h, false, false);
        pages
            .post(&cookie, &Self::revoke_path(actor), "")
            .await
            .status
    }
}

#[tokio::test]
async fn the_page_has_one_named_row_for_each_actor() {
    let f = fixture().await;
    let helper = f.exchanger("Mail helper");
    let other = f.exchanger("Calendar bot");
    let tokens = f.sign_in(&f.user);
    f.exchange(&tokens, &helper, "mail:read").unwrap();
    f.clock.advance(MINUTE);
    f.exchange(&tokens, &helper, "mail:send").unwrap();
    f.exchange(&tokens, &other, "mail:read").unwrap();

    let cookie = signed_in(&f.h, &f.realm, &f.user);
    let pages = Pages::new(&f.h, false, false);
    let page = pages.get(&cookie, "/ui/consent/delegations").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(
        page.html.matches("data-testid=\"delegation-row\"").count(),
        2
    );
    for text in [
        "Mail helper",
        "Calendar bot",
        "First granted",
        "Last expiry",
    ] {
        assert!(page.html.contains(text), "{text}");
    }
    let rows = page.html.split("data-testid=\"delegation-row\"");
    let row = rows
        .skip(1)
        .find(|row| row.contains("Mail helper"))
        .unwrap();
    for scope in [">mail:read<", ">mail:send<"] {
        assert_eq!(row.matches(scope).count(), 1, "{scope}");
    }
    assert_eq!(row.matches("/revoke\"").count(), 1);
    assert!(page.html.contains("until you sign in again to the app"));
    let account = pages.get(&cookie, "/ui/account").await.html;
    assert!(account.contains("href=\"/ui/consent/delegations\""));
}

#[tokio::test]
async fn a_revoked_actor_stays_out_until_the_next_sign_in_to_the_app() {
    let f = fixture().await;
    let (helper, other) = (f.exchanger("Mail helper"), f.exchanger("Calendar bot"));
    let member = approvals::user_with(f.h.identity(), f.h.rbac(), &f.realm, "tool.mail.invoke");
    let (tokens, unused, of_member) = (f.sign_in(&f.user), f.sign_in(&f.user), f.sign_in(&member));
    let given = [
        f.exchange(&tokens, &helper, "mail:read").unwrap(),
        f.exchange(&tokens, &helper, "mail:send").unwrap(),
    ];
    let kept = f.exchange(&tokens, &other, "mail:read").unwrap();
    f.clock.advance(MINUTE);

    assert_eq!(f.revoke(&f.user, &helper).await, StatusCode::SEE_OTHER);

    let valid = |token: &str| f.h.identity().validate_token(&f.realm, token).is_ok();
    assert_eq!(given.each_ref().map(|token| valid(token)), [false, false]);
    assert!(valid(&kept));
    f.clock.advance(MINUTE);
    let refreshed = f.refresh(&tokens);
    assert!(f.refused(&tokens, &helper));
    assert!(f.refused(&refreshed, &helper), "a refresh is not a sign-in");
    assert!(
        f.refused(&unused, &helper),
        "an older sign-in gives no access"
    );
    f.exchange(&refreshed, &other, "mail:read").unwrap();
    f.exchange(&of_member, &helper, "mail:read").unwrap();

    let again = f.sign_in(&f.user);
    f.exchange(&again, &helper, "mail:read").unwrap();
    assert!(
        f.refused(&refreshed, &helper),
        "the older sign-in stays out"
    );
}

#[tokio::test]
async fn only_a_known_actor_can_be_revoked_and_only_with_the_form_token() {
    let f = fixture().await;
    let helper = f.exchanger("Mail helper");
    let tokens = f.sign_in(&f.user);
    let nobody = ClientId::new(uuid::Uuid::new_v4());
    assert_eq!(f.revoke(&f.user, &nobody).await, StatusCode::NOT_FOUND);
    let cookie = signed_in(&f.h, &f.realm, &f.user).replace("page-csrf", "another");
    let pages = Pages::new(&f.h, true, true);
    let path = Fixture::revoke_path(&helper);
    let refused = pages.post(&cookie, &path, "").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    f.exchange(&tokens, &helper, "mail:read").unwrap();
}

#[tokio::test]
async fn deleting_a_user_deletes_the_memory_of_their_revokes() {
    let f = fixture().await;
    let helper = f.exchanger("Mail helper");
    f.exchange(&f.sign_in(&f.user), &helper, "mail:read")
        .unwrap();
    assert_eq!(f.revoke(&f.user, &helper).await, StatusCode::SEE_OTHER);
    let rows = || {
        let rows =
            f.h.storage()
                .scan(&f.realm, b"dgrant:stopped:", b"dgrant:stopped;");
        rows.unwrap().len()
    };
    assert_eq!(rows(), 1);
    f.h.identity().delete_user(&f.realm, &f.user).unwrap();
    assert_eq!(rows(), 0);
}

#[tokio::test]
async fn a_revoke_during_an_exchange_leaves_no_access() {
    let f = fixture().await;
    let helper = f.exchanger("Mail helper");
    let tokens = f.sign_in(&f.user);
    common::list_exchanger(f.h.identity(), &f.realm, tokens.access_token(), &helper);
    let storage = Arc::new(HookedStorage::new(f.h.storage_arc()));
    let audit = EmbeddedAuditEngine::new(f.h.storage_arc(), f.h.clock_arc());
    let slow = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        f.h.clock_arc(),
        IdentityConfig::default(),
        f.h.rbac_arc(),
        Arc::new(audit),
    )
    .unwrap();
    let slow: Arc<dyn IdentityEngine> = Arc::new(slow);
    let fast = f.h.identity_arc();
    let (realm, user, actor) = (f.realm.clone(), f.user.clone(), helper.clone());
    storage.before_next_write("dgrant:id:", move || {
        fast.revoke_delegations_of_actor(&realm, &user, &actor)
            .unwrap();
    });

    let request = Fixture::request(&tokens, &helper, "mail:read");
    let answer = slow.rfc8693_token_exchange(&f.realm, &request);
    assert!(
        matches!(answer, Err(IdentityError::TokenExchangeRejected { .. })),
        "{answer:?}"
    );
    let left =
        f.h.identity()
            .list_delegation_grants(&f.realm, &f.user.to_string());
    assert_eq!(left.unwrap().len(), 0);
}
