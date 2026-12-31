use super::super::auth;
use super::*;
use crate::identity::ClientTrustLevel;
use crate::protocol::admin_auth::TokenRateLimitOutcome;

fn admin_with(permissions: &[&str]) -> auth::AdminAuth {
    auth::AdminAuth {
        realm_id: RealmId::generate(),
        user_id: crate::core::UserId::generate(),
        session_id: None,
        permissions: permissions.iter().map(ToString::to_string).collect(),
    }
}

fn status<T: std::fmt::Debug>(
    refused: Result<T, (StatusCode, axum::Json<serde_json::Value>)>,
) -> StatusCode {
    refused.expect_err("refused").0
}

#[test]
fn only_a_superuser_administers_a_first_party_app() {
    let clients_admin = admin_with(&["hearth.clients.admin"]);
    let superuser = admin_with(&["hearth.admin"]);
    let users_admin = admin_with(&["hearth.users.admin"]);

    auth::require_app_admin(&clients_admin, ClientTrustLevel::ThirdParty).expect("their job");
    auth::require_app_admin(&superuser, ClientTrustLevel::FirstParty).expect("superuser");
    assert_eq!(
        status(auth::require_app_admin(
            &clients_admin,
            ClientTrustLevel::FirstParty
        )),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(auth::require_app_admin(
            &users_admin,
            ClientTrustLevel::ThirdParty
        )),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn one_of_several_permissions_is_needed_and_enough() {
    let accepted = ["hearth.realm.admin", "hearth.users.admin"];
    for held in ["hearth.realm.admin", "hearth.users.admin", "hearth.admin"] {
        auth::require_any_admin_permission(&admin_with(&[held]), &accepted).expect(held);
    }
    for held in [&["hearth.clients.admin"][..], &[]] {
        assert_eq!(
            status(auth::require_any_admin_permission(
                &admin_with(held),
                &accepted
            )),
            StatusCode::FORBIDDEN,
            "{held:?}"
        );
    }
}

#[test]
fn an_export_needs_the_export_permission_even_from_a_superuser() {
    auth::check_export_capability(&admin_with(&["hearth.users.admin", "hearth.export"]))
        .expect("an exporter");
    assert_eq!(
        status(auth::check_export_capability(&admin_with(&[
            "hearth.admin"
        ]))),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn a_refused_request_is_told_when_to_try_again() {
    auth::token_rate_limit_outcome(&TokenRateLimitOutcome::Allowed).expect("allowed");
    let by_client = auth::token_rate_limit_outcome(&TokenRateLimitOutcome::Exceeded {
        retry_after_secs: 45,
    })
    .expect_err("refused");
    for refused in [by_client, auth::make_ip_rate_limit_response(45)] {
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.headers()["retry-after"], "45");
    }
}

fn sent_as(scheme: &str) -> axum::http::HeaderMap {
    let value = format!("{scheme} a.b.c").parse().expect("header value");
    axum::http::HeaderMap::from_iter([(axum::http::header::AUTHORIZATION, value)])
}

#[test]
fn a_bound_token_is_sent_as_dpop_and_an_unbound_one_as_bearer() {
    auth::check_token_scheme(&sent_as("DPoP"), true).expect("bound, as DPoP");
    auth::check_token_scheme(&sent_as("Bearer"), false).expect("unbound, as Bearer");
    for (scheme, bound) in [("Bearer", true), ("DPoP", false)] {
        assert_eq!(
            status(auth::check_token_scheme(&sent_as(scheme), bound)),
            StatusCode::UNAUTHORIZED,
            "{scheme}, bound: {bound}"
        );
    }
}

#[test]
fn an_admin_over_the_limit_is_told_to_wait() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(dir.path());
    let admin = crate::core::UserId::generate();
    let refused = (0..=crate::protocol::admin_auth::ADMIN_RATE_LIMIT)
        .map(|_| auth::check_admin_rate_limit(&state, &admin))
        .find(Result::is_err);
    assert_eq!(
        status(refused.expect("one call over the limit")),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[test]
fn a_saml_failure_has_the_status_of_its_cause() {
    use crate::identity::federation::saml::SamlError;

    for (error, expected) in [
        (
            SamlError::MetadataFetch {
                reason: "no answer".to_string(),
            },
            StatusCode::BAD_GATEWAY,
        ),
        (SamlError::UnknownIdp, StatusCode::NOT_FOUND),
        (SamlError::NoSigningKey, StatusCode::CONFLICT),
        (SamlError::NoKeyWaiting, StatusCode::CONFLICT),
        (SamlError::KeyWaiting, StatusCode::CONFLICT),
        (SamlError::Signature, StatusCode::BAD_REQUEST),
    ] {
        let error = crate::identity::IdentityError::Saml(error);
        assert_eq!(auth::identity_error_to_response(&error).0, expected);
    }
}
