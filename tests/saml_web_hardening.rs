use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use hearth::audit::AuditEngine;
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::federation::compute_federation_state_mac;
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    RealmConfig,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [9u8; 32];

fn null_email_service() -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

fn build_app() -> axum::Router {
    build_app_full().0
}

fn build_app_full() -> (axum::Router, Arc<dyn IdentityEngine>, hearth::core::RealmId) {
    let (app, identity, realm_id, _audit) = build_app_audited();
    (app, identity, realm_id)
}

fn build_app_audited() -> (
    axum::Router,
    Arc<dyn IdentityEngine>,
    hearth::core::RealmId,
    Arc<dyn AuditEngine>,
) {
    build_app_with_mail(null_email_service())
}

fn build_app_with_mail(
    mail: Arc<EmailService>,
) -> (
    axum::Router,
    Arc<dyn IdentityEngine>,
    hearth::core::RealmId,
    Arc<dyn AuditEngine>,
) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("open storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "demo".to_string(),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));

    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(mail),
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_trust_forwarded_proto(true);

    (
        web::router(state),
        Arc::clone(&identity),
        realm.id().clone(),
        Arc::clone(&audit),
    )
}

fn cert_der_to_pem(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let b64 = B64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid utf8"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn send(app: &axum::Router, req: Request<Body>) -> axum::http::Response<Body> {
    let answer_and_mails = async {
        let response = app.clone().oneshot(req).await.expect("router response");
        tokio::task::spawn_blocking(|| ())
            .await
            .expect("earlier jobs, such as mails, are done");
        response
    };
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
        .block_on(answer_and_mails)
}

fn urlencoding_lite(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '+' => out.push_str("%2B"),
            '/' => out.push_str("%2F"),
            '=' => out.push_str("%3D"),
            other => out.push(other),
        }
    }
    out
}

fn register_saml_idp(
    identity: &dyn IdentityEngine,
    realm_id: &hearth::core::RealmId,
    name: &str,
    entity_id: &str,
    cert_pem: String,
) -> hearth::core::IdpId {
    register_saml_idp_trusting(identity, realm_id, name, entity_id, cert_pem, true)
}

fn register_saml_idp_trusting(
    identity: &dyn IdentityEngine,
    realm_id: &hearth::core::RealmId,
    name: &str,
    entity_id: &str,
    cert_pem: String,
    trust_asserted_email: bool,
) -> hearth::core::IdpId {
    use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
    let now = SystemClock.now();
    let id = hearth::core::IdpId::generate();
    let mut claim_mappings = BTreeMap::new();
    claim_mappings.insert("email".to_string(), "NameID".to_string());
    identity
        .register_idp(&IdpConfig {
            id: id.clone(),
            realm_id: realm_id.clone(),
            name: name.to_string(),
            kind: IdpKind::Saml,
            display_name: "Corp SAML".to_string(),
            issuer: entity_id.to_string(),
            authorization_endpoint: format!("{entity_id}/sso"),
            token_endpoint: String::new(),
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: Vec::new(),
            client_id: String::new(),
            client_secret: FederationSecret::new(cert_pem),
            claim_mappings,
            leeway_seconds: 60,
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email,
            disabled: false,
            allow_new_users: true,
            apple: None,
            created_at: now,
            updated_at: now,
        })
        .expect("register saml idp");
    id
}

fn signed_saml_response_b64(
    key: &hearth::identity::tokens::RsaSigningKey,
    request_id: &str,
    acs_url: &str,
    sp_entity_id: &str,
    idp_entity_id: &str,
    email: &str,
) -> String {
    let parties = [acs_url, sp_entity_id, idp_entity_id];
    signed_saml_response_with(key, request_id, parties, email, "")
}

fn signed_saml_response_with(
    key: &hearth::identity::tokens::RsaSigningKey,
    request_id: &str,
    [acs_url, sp_entity_id, idp_entity_id]: [&str; 3],
    email: &str,
    session_end: &str,
) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use hearth::identity::federation::saml::{build_response_xml, sign_element, ResponseBuilder};

    let now = SystemClock.now();
    let attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_resp_19_5",
        in_response_to: Some(request_id),
        issue_instant: now,
        destination: acs_url,
        issuer: idp_entity_id,
        audience: sp_entity_id,
        assertion_id: "_assert_19_5",
        subject_name_id: email,
        subject_name_id_format: hearth::identity::federation::saml::SamlNameIdFormat::EmailAddress
            .as_uri(),
        session_index: "sess-19-5",
        not_before: hearth::core::Timestamp::from_micros(now.as_micros() - 60_000_000),
        not_on_or_after: hearth::core::Timestamp::from_micros(now.as_micros() + 600_000_000),
        attributes: &attrs,
    });
    let statement = format!("<saml:AuthnStatement{session_end} ");
    let xml = xml.replace("<saml:AuthnStatement ", &statement);
    let signed = sign_element(xml.as_bytes(), "_resp_19_5", key).expect("sign response");
    B64.encode(signed)
}

fn seed_saml_state(
    identity: &dyn IdentityEngine,
    realm_id: &hearth::core::RealmId,
    idp_id: &hearth::core::IdpId,
    token: &str,
    request_id: &str,
) {
    use hearth::identity::federation::saml::SamlStateBag;
    identity
        .put_saml_state(&SamlStateBag {
            token: token.to_string(),
            request_id: request_id.to_string(),
            realm_id: realm_id.clone(),
            idp_id: idp_id.clone(),
            return_to: Some("/ui/account".to_string()),
            created_at: SystemClock.now(),
            fresh: None,
            replaces: None,
        })
        .expect("put saml state");
}

fn post_acs(
    app: &axum::Router,
    saml_response_b64: &str,
    relay_state: &str,
    extra_headers: &[(&str, &str)],
) -> axum::http::Response<Body> {
    let mac = compute_federation_state_mac(&COOKIE_SECRET, relay_state);
    let cookie = format!("hearth_fed_bind={mac}");
    let mut headers = vec![("cookie", cookie.as_str())];
    headers.extend_from_slice(extra_headers);
    post_acs_from(app, saml_response_b64, relay_state, &headers)
}

fn post_acs_from(
    app: &axum::Router,
    saml_response_b64: &str,
    relay_state: &str,
    headers: &[(&str, &str)],
) -> axum::http::Response<Body> {
    let body = format!(
        "SAMLResponse={}&RelayState={}",
        urlencoding_lite(saml_response_b64),
        urlencoding_lite(relay_state)
    );
    let mut builder = Request::builder()
        .method("POST")
        .uri("/ui/realms/demo/federation/saml/acs")
        .header("content-type", "application/x-www-form-urlencoded");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    send(app, builder.body(Body::from(body)).unwrap())
}

fn query_of(url: &str) -> BTreeMap<String, String> {
    let uri: axum::http::Uri = url.parse().expect("URL");
    axum::extract::Query::<BTreeMap<String, String>>::try_from_uri(&uri)
        .expect("query")
        .0
}

fn request_id_of(query: &BTreeMap<String, String>) -> String {
    use base64::Engine as _;
    use std::io::Read as _;
    let deflated = base64::engine::general_purpose::STANDARD
        .decode(&query["SAMLRequest"])
        .expect("base64");
    let mut request = String::new();
    flate2::read::DeflateDecoder::new(&deflated[..])
        .read_to_string(&mut request)
        .expect("inflate");
    let after = request.split(" ID=\"").nth(1).expect("AuthnRequest ID");
    after.split('"').next().expect("closing quote").to_string()
}

fn location_of(resp: &axum::http::Response<Body>) -> String {
    let location = resp.headers().get("location").expect("a redirect");
    location.to_str().expect("ascii location").to_string()
}

fn cookie_pairs(resp: &axum::http::Response<Body>) -> String {
    let cookies = resp.headers().get_all("set-cookie").iter();
    let pairs: Vec<&str> = cookies
        .filter_map(|v| v.to_str().expect("ascii cookie").split(';').next())
        .collect();
    pairs.join("; ")
}

struct StartedSignIn {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: hearth::core::RealmId,
    relay_state: String,
    response_b64: String,
    bind_cookie: Option<String>,
}

fn start_sign_in() -> StartedSignIn {
    start_sign_in_over(|_, _| String::new())
}

fn start_sign_in_over(
    open: impl FnOnce(&dyn IdentityEngine, &hearth::core::RealmId) -> String,
) -> StartedSignIn {
    let (app, identity, realm_id) = build_app_full();
    let cookie = open(identity.as_ref(), &realm_id);
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );
    let begin = Request::builder()
        .uri("/ui/realms/demo/federation/saml/begin?idp=corp")
        .header("cookie", cookie)
        .body(Body::empty())
        .expect("request");
    let resp = send(&app, begin);
    assert_eq!(resp.status().as_u16(), 303, "begin redirects to the IdP");
    let bind_cookie = resp
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().expect("ascii cookie").to_string());
    let query = query_of(&location_of(&resp));
    let request_id = request_id_of(&query);
    let sp = "http://localhost:8420/ui/realms/demo";
    let response_b64 = signed_saml_response_b64(
        &idp_key,
        &request_id,
        &format!("{sp}/federation/saml/acs"),
        sp,
        "https://corp-idp.example",
        "alice@corp.example",
    );
    StartedSignIn {
        relay_state: query["RelayState"].clone(),
        app,
        identity,
        realm_id,
        response_b64,
        bind_cookie,
    }
}

fn signs_in(resp: &axum::http::Response<Body>) -> bool {
    resp.headers().get_all("set-cookie").iter().any(|v| {
        let cookie = v.to_str().expect("ascii cookie");
        cookie.starts_with("hearth_ui_session=") && !cookie.contains("Max-Age=0")
    })
}

#[test]
fn a_saml_sign_in_ends_the_session_of_another_person_in_the_same_browser() {
    let mut bobs = None;
    let started = start_sign_in_over(|identity, realm| {
        let request = hearth::identity::CreateUserRequest {
            email: "bob@corp.example".to_string(),
            display_name: "Bob".to_string(),
            ..Default::default()
        };
        let bob = identity.create_user(realm, &request).expect("bob");
        let session = identity
            .create_session(
                realm,
                bob.id(),
                &hearth::identity::SessionContext::default(),
            )
            .expect("session");
        let secret = CookieSecret::from_bytes(COOKIE_SECRET);
        let issued = web::auth::session_cookies(&secret, realm, session.id(), false);
        bobs = Some(session.id().clone());
        let pair = issued.session_cookie.split(';').next();
        pair.expect("cookie").to_string()
    });
    let bobs = bobs.expect("session");
    let open = |id| {
        let session = started.identity.get_session(&started.realm_id, id);
        session.expect("read").is_some()
    };
    assert!(open(&bobs));

    let resp = post_acs(
        &started.app,
        &started.response_b64,
        &started.relay_state,
        &[],
    );

    assert!(signs_in(&resp));
    assert!(!open(&bobs), "the first person's session is still open");
}

#[test]
fn a_saml_sign_in_finishes_only_in_the_browser_that_began_it() {
    let started = start_sign_in();
    let other_mac = compute_federation_state_mac(&COOKIE_SECRET, "another-sign-in");
    let other_cookie = format!("hearth_fed_bind={other_mac}");
    let other_browsers: [&[(&str, &str)]; 2] = [&[], &[("cookie", &other_cookie)]];
    for headers in other_browsers {
        let resp = post_acs_from(
            &started.app,
            &started.response_b64,
            &started.relay_state,
            headers,
        );
        assert!(!signs_in(&resp), "another browser was signed in");
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "another browser got a cookie"
        );
        assert_saml_refusal(resp, 400, "HEARTH_SAML_INVALID", "another browser");
    }

    let set_cookie = started.bind_cookie.expect("begin sets a cookie");
    let pair = set_cookie.split(';').next().expect("cookie pair");
    let resp = post_acs_from(
        &started.app,
        &started.response_b64,
        &started.relay_state,
        &[("cookie", "theme=x"), ("cookie", pair)],
    );
    assert!(signs_in(&resp), "the browser that began: {}", resp.status());
}

#[test]
fn saml_begin_sets_a_cookie_that_a_cross_site_post_carries() {
    let cookie = start_sign_in().bind_cookie.expect("begin sets a cookie");
    assert!(cookie.starts_with("hearth_fed_bind="), "{cookie}");
    for attribute in [
        "HttpOnly",
        "Path=/",
        "SameSite=None",
        "Secure",
        "Max-Age=600",
    ] {
        assert!(
            cookie.split("; ").any(|part| part == attribute),
            "{attribute} missing in {cookie}"
        );
    }
}

#[test]
fn sp_acs_valid_assertion_creates_a_session() {
    let (app, identity, realm_id) = build_app_full();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );
    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-19-5",
        "_req_19_5",
    );

    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let acs_url = format!("{sp_entity_id}/federation/saml/acs");
    let b64 = signed_saml_response_b64(
        &idp_key,
        "_req_19_5",
        &acs_url,
        sp_entity_id,
        "https://corp-idp.example",
        "saml-user@corp.example",
    );

    let resp = post_acs(&app, &b64, "relay-19-5", &[]);
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap_or_default().to_string())
        .collect();

    assert_eq!(
        status, 303,
        "a validated assertion must redirect the browser"
    );
    assert!(
        cookies.iter().any(|c| c.starts_with("hearth_ui_session=")),
        "the SP assertion consumer must issue a Hearth session cookie; got {cookies:?}"
    );
    assert!(
        identity
            .get_user_by_email(&realm_id, "saml-user@corp.example")
            .expect("lookup")
            .is_some(),
        "the asserted subject must be provisioned as a real user"
    );
}

#[test]
fn sp_acs_refuses_a_new_user_that_the_realm_does_not_admit() {
    let (app, identity, realm_id) = build_app_full();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );
    let connector = identity
        .get_idp(&realm_id, &idp_id)
        .expect("look up connector")
        .expect("connector exists");
    identity
        .register_idp(&hearth::identity::federation::IdpConfig {
            allow_new_users: false,
            ..connector
        })
        .expect("update connector");
    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-join",
        "_req_join",
    );
    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let b64 = signed_saml_response_b64(
        &idp_key,
        "_req_join",
        &format!("{sp_entity_id}/federation/saml/acs"),
        sp_entity_id,
        "https://corp-idp.example",
        "new@corp.example",
    );

    let resp = post_acs(&app, &b64, "relay-join", &[]);

    assert_eq!(resp.status().as_u16(), 403);
    assert!(identity
        .get_user_by_email(&realm_id, "new@corp.example")
        .expect("lookup")
        .is_none());
}

#[test]
fn sp_acs_untrusted_email_provisions_an_account_pending_verification() {
    let (app, identity, realm_id) = build_app_full();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp_trusting(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
        false,
    );
    seed_saml_state(identity.as_ref(), &realm_id, &idp_id, "relay-g3", "_req_g3");
    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let acs_url = format!("{sp_entity_id}/federation/saml/acs");
    let b64 = signed_saml_response_b64(
        &idp_key,
        "_req_g3",
        &acs_url,
        sp_entity_id,
        "https://corp-idp.example",
        "unproven@corp.example",
    );

    let resp = post_acs(&app, &b64, "relay-g3", &[]);
    let cookies: Vec<String> = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        !cookies.iter().any(|c| c.starts_with("hearth_ui_session=")),
        "no session on an unproven address; got {cookies:?}"
    );
    let user = identity
        .get_user_by_email(&realm_id, "unproven@corp.example")
        .expect("lookup")
        .expect("the asserted subject is provisioned");
    assert_eq!(
        user.status(),
        hearth::identity::UserStatus::PendingVerification
    );
}

#[test]
fn sp_acs_ignores_x_forwarded_host_when_choosing_the_audience() {
    let (app, identity, realm_id) = build_app_full();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );
    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-19-6",
        "_req_19_6",
    );

    let evil_entity_id = "https://evil.attacker.example/ui/realms/demo";
    let acs_url = format!("{evil_entity_id}/federation/saml/acs");
    let b64 = signed_saml_response_b64(
        &idp_key,
        "_req_19_6",
        &acs_url,
        evil_entity_id,
        "https://corp-idp.example",
        "victim@corp.example",
    );

    let resp = post_acs(
        &app,
        &b64,
        "relay-19-6",
        &[
            ("x-forwarded-host", "evil.attacker.example"),
            ("x-forwarded-proto", "https"),
        ],
    );
    assert_eq!(
        resp.status().as_u16(),
        400,
        "an assertion bound to an X-Forwarded-Host origin must be rejected"
    );
    assert!(
        identity
            .get_user_by_email(&realm_id, "victim@corp.example")
            .expect("lookup")
            .is_none(),
        "a rejected assertion must not provision a user"
    );
}

fn count_audit(
    audit: &dyn AuditEngine,
    realm_id: &hearth::core::RealmId,
    action: hearth::audit::AuditAction,
) -> usize {
    let mut q = hearth::audit::AuditQuery::for_realm(realm_id.clone());
    q.action = Some(action);
    audit.query(&q).expect("audit query").len()
}

#[test]
fn sp_acs_audits_completed_only_for_a_login_that_happened() {
    use hearth::audit::AuditAction;

    let (app, identity, realm_id, audit) = build_app_audited();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );

    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let acs_url = format!("{sp_entity_id}/federation/saml/acs");

    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-bad",
        "_req_bad",
    );
    let bad = signed_saml_response_b64(
        &idp_key,
        "_req_bad",
        &acs_url,
        "https://other-sp.example/ui/realms/demo",
        "https://corp-idp.example",
        "nobody@corp.example",
    );
    let resp = post_acs(&app, &bad, "relay-bad", &[]);
    assert_eq!(
        resp.status().as_u16(),
        400,
        "an assertion minted for another SP must be refused"
    );
    assert_eq!(
        count_audit(audit.as_ref(), &realm_id, AuditAction::SamlLoginCompleted),
        0,
        "a refused assertion must never be audited as a completed login"
    );
    assert_eq!(
        count_audit(audit.as_ref(), &realm_id, AuditAction::SamlLoginFailed),
        1,
        "a refused assertion must be audited as a failure"
    );

    seed_saml_state(identity.as_ref(), &realm_id, &idp_id, "relay-ok", "_req_ok");
    let good = signed_saml_response_b64(
        &idp_key,
        "_req_ok",
        &acs_url,
        sp_entity_id,
        "https://corp-idp.example",
        "audited@corp.example",
    );
    let resp = post_acs(&app, &good, "relay-ok", &[]);
    assert_eq!(resp.status().as_u16(), 303);

    let mut q = hearth::audit::AuditQuery::for_realm(realm_id.clone());
    q.action = Some(AuditAction::SamlLoginCompleted);
    let completed = audit.query(&q).expect("audit query");
    assert_eq!(
        completed.len(),
        1,
        "the accepted assertion must be audited as exactly one completed login"
    );
    let user = identity
        .find_user_by_external_identity(&realm_id, &idp_id, "audited@corp.example")
        .expect("lookup")
        .expect("user");
    assert_eq!(completed[0].actor, user.as_uuid().to_string());
    for action in [
        AuditAction::SamlLoginCompleted,
        AuditAction::FederationJitProvisioned,
        AuditAction::FederationAccountLinked,
    ] {
        let mut q = hearth::audit::AuditQuery::for_realm(realm_id.clone());
        q.action = Some(action.clone());
        let named = audit
            .query(&q)
            .expect("audit query")
            .into_iter()
            .any(|event| {
                let details = serde_json::to_string(&event.metadata).expect("details");
                event.actor == user.as_uuid().to_string()
                    && details.contains(r#""external_sub":"audited@corp.example""#)
            });
        assert!(
            named,
            "{action:?} names the user and the user ID at the provider"
        );
    }
}

#[test]
fn an_empty_saml_name_signs_nobody_in() {
    let (app, identity, realm_id, _audit) = build_app_audited();
    let key = hearth::identity::tokens::RsaSigningKey::generate("corp", 365, SystemClock.now())
        .expect("key");
    let issuer = "https://corp-idp.example";
    let pem = cert_der_to_pem(key.cert_der());
    let idp_id = register_saml_idp(identity.as_ref(), &realm_id, "corp", issuer, pem);
    let sp = "http://localhost:8420/ui/realms/demo";
    let acs = format!("{sp}/federation/saml/acs");
    for (relay, name) in [("relay-empty", ""), ("relay-blank", " ")] {
        seed_saml_state(identity.as_ref(), &realm_id, &idp_id, relay, "_req");
        let answer = signed_saml_response_b64(&key, "_req", &acs, sp, issuer, name);
        let resp = post_acs(&app, &answer, relay, &[]);
        let at = resp.headers().get("location").and_then(|v| v.to_str().ok());
        let at = at.unwrap_or_default();
        assert!(
            at.starts_with("/ui/realms/demo/login?error=federation_failed"),
            "{name:?}: {} {at}",
            resp.status()
        );
        let page = hearth::core::PageRequest::new(0, 1);
        let users = identity.list_users(&realm_id, &page).expect("users");
        assert_eq!(users.total, 0, "{name:?}");
    }
}

#[test]
fn an_assertion_without_the_mapped_user_id_signs_nobody_in() {
    let (app, identity, realm_id, audit) = build_app_audited();
    let key = hearth::identity::tokens::RsaSigningKey::generate("corp", 365, SystemClock.now())
        .expect("key");
    let issuer = "https://corp-idp.example";
    let pem = cert_der_to_pem(key.cert_der());
    let idp_id = register_saml_idp(identity.as_ref(), &realm_id, "corp", issuer, pem);
    let read = identity.get_idp(&realm_id, &idp_id);
    let mut config = read.expect("read").expect("connector");
    let (to, from) = ("external_sub".to_string(), "uid".to_string());
    config.claim_mappings.insert(to, from);
    identity.register_idp(&config).expect("update");

    let sp = "http://localhost:8420/ui/realms/demo";
    let acs = format!("{sp}/federation/saml/acs");
    seed_saml_state(identity.as_ref(), &realm_id, &idp_id, "relay", "_req");
    let answer = signed_saml_response_b64(&key, "_req", &acs, sp, issuer, "ann@corp.example");
    let resp = post_acs(&app, &answer, "relay", &[("accept", "text/html")]);
    assert!(!signs_in(&resp));
    let at = location_of(&resp);
    assert!(
        at.starts_with("/ui/realms/demo/login?error=federation_no_user_id"),
        "{at}"
    );
    let page = hearth::core::PageRequest::new(0, 1);
    let users = identity.list_users(&realm_id, &page).expect("users");
    assert_eq!(users.total, 0);
    let mut query = hearth::audit::AuditQuery::for_realm(realm_id);
    query.action = Some(hearth::audit::AuditAction::SamlLoginFailed);
    let events = audit.query(&query).expect("audit query");
    let reason = events[0].metadata.as_ref().map(|m| format!("{m:?}"));
    assert!(reason.expect("metadata").contains("user_id"));
}

#[test]
fn a_realm_whose_methods_leave_out_federation_starts_no_saml_sign_in() {
    let (app, identity, realm_id, _audit) = build_app_audited();
    let key = hearth::identity::tokens::RsaSigningKey::generate("corp", 365, SystemClock.now())
        .expect("key");
    let pem = cert_der_to_pem(key.cert_der());
    let issuer = "https://corp-idp.example";
    register_saml_idp(identity.as_ref(), &realm_id, "corp", issuer, pem);
    let begin = || {
        let resp = get(&app, "/ui/realms/demo/federation/saml/begin?idp=corp");
        let to = resp.headers().get("location").expect("a redirect");
        to.to_str().expect("text").to_string()
    };
    assert!(begin().starts_with(issuer), "{}", begin());

    let request = hearth::identity::UpdateRealmRequest {
        config: Some(RealmConfig {
            allowed_auth_methods: Some(vec!["password".to_string()]),
            ..RealmConfig::default()
        }),
        ..Default::default()
    };
    identity.update_realm(&realm_id, &request).expect("update");
    let refused = "/ui/realms/demo/login?error=federation_not_allowed";
    assert!(begin().starts_with(refused), "{}", begin());
}

fn csp_of(resp: &axum::http::Response<Body>) -> String {
    resp.headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

#[test]
fn shared_ui_csp_still_applies_to_ordinary_pages() {
    let app = build_app();
    let resp = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/ui/realms/demo/login")
            .body(Body::empty())
            .unwrap(),
    );
    let csp = csp_of(&resp);
    assert!(
        csp.contains("form-action 'self'"),
        "a page with no policy of its own must still get the shared strict CSP, got: {csp}"
    );
}

#[test]
fn sp_acs_accepts_an_assertion_signed_by_the_second_certificate_of_a_bundle() {
    let (app, identity, realm_id) = build_app_full();
    let old_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-old", 365, SystemClock.now())
            .expect("key");
    let new_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-new", 365, SystemClock.now())
            .expect("key");
    let bundle = format!(
        "{}{}",
        cert_der_to_pem(old_key.cert_der()),
        cert_der_to_pem(new_key.cert_der())
    );
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        bundle,
    );
    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-roll",
        "_req_roll",
    );

    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let acs_url = format!("{sp_entity_id}/federation/saml/acs");
    let b64 = signed_saml_response_b64(
        &new_key,
        "_req_roll",
        &acs_url,
        sp_entity_id,
        "https://corp-idp.example",
        "rollover-user@corp.example",
    );

    let resp = post_acs(&app, &b64, "relay-roll", &[]);
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        status, 303,
        "an assertion signed by the bundle's second certificate must be accepted"
    );
    assert!(
        cookies.iter().any(|c| c.starts_with("hearth_ui_session=")),
        "the accepted assertion must produce a session; got {cookies:?}"
    );
}

fn body_json(resp: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(axum::body::to_bytes(resp.into_body(), 1 << 20))
        .expect("body");
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

fn assert_saml_refusal(resp: axum::http::Response<Body>, status: u16, code: &str, what: &str) {
    assert_eq!(resp.status().as_u16(), status, "{what}: status");
    let body = body_json(resp);
    assert_eq!(
        body["error_code"], code,
        "{what}: the refusal must carry the wire code; body {body}"
    );
}

#[test]
fn sp_acs_refusals_carry_the_saml_wire_code() {
    let (app, identity, realm_id) = build_app_full();
    let idp_key =
        hearth::identity::tokens::RsaSigningKey::generate("corp-idp", 365, SystemClock.now())
            .expect("key");
    let idp_id = register_saml_idp(
        identity.as_ref(),
        &realm_id,
        "corp",
        "https://corp-idp.example",
        cert_der_to_pem(idp_key.cert_der()),
    );
    let sp_entity_id = "http://localhost:8420/ui/realms/demo";
    let acs_url = format!("{sp_entity_id}/federation/saml/acs");
    let b64 = signed_saml_response_b64(
        &idp_key,
        "_req_629",
        &acs_url,
        sp_entity_id,
        "https://corp-idp.example",
        "saml-629@corp.example",
    );

    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-629-a",
        "_req_629",
    );
    let resp = post_acs(&app, &b64, "relay-629-a", &[]);
    assert_eq!(
        resp.status().as_u16(),
        303,
        "control: the first use logs in"
    );

    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-629-b",
        "_req_629",
    );
    let resp = post_acs(&app, &b64, "relay-629-b", &[]);
    assert_saml_refusal(resp, 400, "HEARTH_SAML_INVALID", "a replayed assertion");

    seed_saml_state(
        identity.as_ref(),
        &realm_id,
        &idp_id,
        "relay-629-c",
        "_req_629",
    );
    let resp = post_acs(&app, "not*base64!", "relay-629-c", &[]);
    assert_saml_refusal(
        resp,
        400,
        "HEARTH_SAML_INVALID",
        "an undecodable SAMLResponse",
    );

    let resp = post_acs(&app, &b64, "relay-629-unknown", &[]);
    assert_saml_refusal(resp, 400, "HEARTH_SAML_INVALID", "an unknown RelayState");
}

#[test]
fn saml_endpoints_answer_an_unknown_idp_with_entity_not_found() {
    let (app, _identity, _realm_id) = build_app_full();
    for path in [
        "/ui/realms/demo/federation/saml/metadata?idp=no-such-idp",
        "/ui/realms/demo/federation/saml/begin?idp=no-such-idp",
    ] {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        let resp = send(&app, req);
        assert_saml_refusal(resp, 404, "HEARTH_SAML_ENTITY_NOT_FOUND", path);
    }
}

const PORTAL_SP: &str = "http://localhost:8420/ui/realms/demo";
const CORP: &str = "https://corp-idp.example";

struct Corp {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: hearth::core::RealmId,
    audit: Arc<dyn AuditEngine>,
    key: hearth::identity::tokens::RsaSigningKey,
}

fn corp_with(change: impl FnOnce(&mut hearth::identity::federation::IdpConfig)) -> Corp {
    corp_with_mail(null_email_service(), change)
}

fn corp_with_mail(
    mail: Arc<EmailService>,
    change: impl FnOnce(&mut hearth::identity::federation::IdpConfig),
) -> Corp {
    let (app, identity, realm_id, audit) = build_app_with_mail(mail);
    let key = hearth::identity::tokens::RsaSigningKey::generate("corp", 365, SystemClock.now())
        .expect("key");
    let pem = cert_der_to_pem(key.cert_der());
    let id = register_saml_idp(identity.as_ref(), &realm_id, "corp", CORP, pem);
    let mut config = identity
        .get_idp(&realm_id, &id)
        .expect("read connector")
        .expect("connector");
    change(&mut config);
    identity.register_idp(&config).expect("update connector");
    Corp {
        app,
        identity,
        realm_id,
        audit,
        key,
    }
}

fn get(app: &axum::Router, uri: &str) -> axum::http::Response<Body> {
    let request = Request::builder().uri(uri).body(Body::empty());
    send(app, request.expect("request"))
}

fn body_text(resp: axum::http::Response<Body>) -> String {
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    let bytes = runtime
        .expect("runtime")
        .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn portal_message(issuer: &str, in_response_to: Option<&str>) -> String {
    use base64::Engine as _;
    use hearth::identity::federation::saml::{build_response_xml, ResponseBuilder};
    let now = SystemClock.now();
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_portal",
        in_response_to,
        issue_instant: now,
        destination: "http://localhost:8420/ui/realms/demo/federation/saml/acs",
        issuer,
        audience: PORTAL_SP,
        assertion_id: "_portal_assertion",
        subject_name_id: "mallory@corp.example",
        subject_name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        session_index: "portal",
        not_before: hearth::core::Timestamp::from_micros(now.as_micros() - 60_000_000),
        not_on_or_after: hearth::core::Timestamp::from_micros(now.as_micros() + 600_000_000),
        attributes: &BTreeMap::new(),
    });
    base64::engine::general_purpose::STANDARD.encode(xml)
}

fn verifies(location: &str, certificate: &[u8]) -> bool {
    use base64::Engine as _;
    let (_, raw_query) = location.split_once('?').expect("query");
    let (signed, _) = raw_query.split_once("&Signature=").expect("Signature");
    let signature = base64::engine::general_purpose::STANDARD
        .decode(&query_of(location)["Signature"])
        .expect("base64");
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate).expect("certificate");
    let public = &certificate.public_key().subject_public_key.data;
    let algorithm = &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256;
    aws_lc_rs::signature::UnparsedPublicKey::new(algorithm, public)
        .verify(signed.as_bytes(), &signature)
        .is_ok()
}

#[test]
fn a_signed_authn_request_verifies_with_the_published_certificate() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let corp = corp_with(|config| config.sign_authn_requests = true);
    let resp = get(&corp.app, "/ui/realms/demo/federation/saml/begin?idp=corp");
    let location = location_of(&resp);
    let query = query_of(&location);
    assert_eq!(
        query.get("SigAlg").map(String::as_str),
        Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
    );
    let (_, raw_query) = location.split_once('?').expect("query");
    let (signed, _) = raw_query.split_once("&Signature=").expect("Signature");
    assert!(signed.starts_with("SAMLRequest="), "{signed}");
    let names: Vec<&str> = signed
        .split('&')
        .filter_map(|pair| pair.split('=').next())
        .collect();
    assert_eq!(names, ["SAMLRequest", "RelayState", "SigAlg"]);

    let key = corp
        .identity
        .get_or_create_saml_signing_key(&corp.realm_id, PORTAL_SP)
        .expect("signing key");
    assert!(
        verifies(&location, key.cert_der()),
        "covers the query as sent"
    );

    let metadata = get(
        &corp.app,
        "/ui/realms/demo/federation/saml/metadata?idp=corp",
    );
    let metadata = body_text(metadata);
    assert!(
        metadata.contains(r#"AuthnRequestsSigned="true""#),
        "{metadata}"
    );
    assert!(
        metadata.contains(&STANDARD.encode(key.cert_der())),
        "{metadata}"
    );
}

#[test]
fn a_provider_can_import_the_new_certificate_before_requests_are_signed_with_it() {
    use base64::Engine as _;
    use hearth::identity::SamlKeyStep;
    let corp = corp_with(|config| config.sign_authn_requests = true);
    let request = || {
        location_of(&get(
            &corp.app,
            "/ui/realms/demo/federation/saml/begin?idp=corp",
        ))
    };
    let certificates = || {
        let uri = "/ui/realms/demo/federation/saml/metadata?idp=corp";
        let metadata = body_text(get(&corp.app, uri));
        let parts = metadata.split("<ds:X509Certificate>").skip(1);
        parts
            .map(|rest| rest.split('<').next().expect("end").to_string())
            .map(|text| base64::engine::general_purpose::STANDARD.decode(text))
            .collect::<Result<Vec<_>, _>>()
            .expect("base64")
    };
    let step = |step| {
        corp.identity
            .replace_saml_signing_key(&corp.realm_id, step)
            .expect("step")
    };
    let old = certificates().pop().expect("a certificate");

    let new = step(SamlKeyStep::Publish);
    assert_eq!(certificates(), [old.clone(), new.clone()]);
    let sent = request();
    assert!(verifies(&sent, &old) && !verifies(&sent, &new));

    step(SamlKeyStep::Switch);
    assert_eq!(certificates(), std::slice::from_ref(&new));
    let sent = request();
    assert!(verifies(&sent, &new) && !verifies(&sent, &old));
}

#[test]
fn a_sign_in_under_way_ends_well_when_the_key_is_replaced_at_once() {
    let started = start_sign_in();
    get(
        &started.app,
        "/ui/realms/demo/federation/saml/metadata?idp=corp",
    );
    started
        .identity
        .replace_saml_signing_key(&started.realm_id, hearth::identity::SamlKeyStep::Now)
        .expect("replace");

    let set_cookie = started.bind_cookie.expect("begin sets a cookie");
    let pair = set_cookie.split(';').next().expect("cookie pair");
    let resp = post_acs_from(
        &started.app,
        &started.response_b64,
        &started.relay_state,
        &[("cookie", pair)],
    );
    assert!(signs_in(&resp), "{}", resp.status());
}

#[test]
fn an_authn_request_is_unsigned_unless_the_connector_asks() {
    let corp = corp_with(|_| {});
    let resp = get(&corp.app, "/ui/realms/demo/federation/saml/begin?idp=corp");
    let query = query_of(&location_of(&resp));
    assert!(!query.contains_key("SigAlg") && !query.contains_key("Signature"));
    let metadata = get(
        &corp.app,
        "/ui/realms/demo/federation/saml/metadata?idp=corp",
    );
    assert!(body_text(metadata).contains(r#"AuthnRequestsSigned="false""#));
}

#[test]
fn a_portal_message_starts_a_fresh_sign_in_for_the_providers_user() {
    let corp = corp_with(|config| config.portal_sign_in = true);
    let resp = post_acs_from(&corp.app, &portal_message(CORP, None), "", &[]);
    assert_eq!(resp.status().as_u16(), 303, "the portal starts a sign-in");
    assert!(!signs_in(&resp), "the portal's own message signs nobody in");
    let location = location_of(&resp);
    assert!(
        location.starts_with("https://corp-idp.example/sso?"),
        "{location}"
    );
    let query = query_of(&location);
    let cookies = cookie_pairs(&resp);

    let answer = signed_saml_response_b64(
        &corp.key,
        &request_id_of(&query),
        &format!("{PORTAL_SP}/federation/saml/acs"),
        PORTAL_SP,
        CORP,
        "alice@corp.example",
    );
    let resp = post_acs_from(
        &corp.app,
        &answer,
        &query["RelayState"],
        &[("cookie", &cookies)],
    );
    assert!(signs_in(&resp), "alice is signed in: {}", resp.status());
    let user = |email: &str| corp.identity.get_user_by_email(&corp.realm_id, email);
    assert!(user("alice@corp.example").expect("lookup").is_some());
    assert!(user("mallory@corp.example").expect("lookup").is_none());
    let ends_the_round = resp.headers().get_all("set-cookie").iter().any(|v| {
        let cookie = v.to_str().expect("ascii cookie");
        cookie.starts_with("hearth_saml_portal")
            && cookie.contains("=;")
            && cookie.contains("Max-Age=0")
    });
    assert!(
        ends_the_round,
        "the next visit from the portal works at once"
    );
}

#[test]
fn a_second_portal_message_in_a_row_is_refused() {
    let corp = corp_with(|config| config.portal_sign_in = true);
    let first = post_acs_from(&corp.app, &portal_message(CORP, None), "", &[]);
    assert_eq!(first.status(), 303, "the first starts");
    let cookies = cookie_pairs(&first);
    let second = post_acs_from(
        &corp.app,
        &portal_message(CORP, None),
        "",
        &[("cookie", &cookies)],
    );
    assert_saml_refusal(second, 400, "HEARTH_SAML_INVALID", "a second round");
}

#[test]
fn a_portal_round_of_one_connector_does_not_block_another() {
    let corp = corp_with(|config| config.portal_sign_in = true);
    let mut other = corp
        .identity
        .get_idp_by_name(&corp.realm_id, "corp")
        .expect("read")
        .expect("connector");
    other.id = hearth::core::IdpId::generate();
    other.name = "other".to_string();
    other.issuer = "https://other-idp.example".to_string();
    corp.identity.register_idp(&other).expect("register");

    let first = post_acs_from(&corp.app, &portal_message(CORP, None), "", &[]);
    let cookies = cookie_pairs(&first);
    let second = post_acs_from(
        &corp.app,
        &portal_message(&other.issuer, None),
        "",
        &[("cookie", &cookies)],
    );
    assert_eq!(second.status(), 303, "the other provider's portal works");
}

#[test]
fn a_portal_message_is_refused_unless_one_connector_allows_it() {
    let allowed = corp_with(|config| config.portal_sign_in = true);
    let off = corp_with(|_| {});
    let twice = corp_with(|config| config.portal_sign_in = true);
    let id = register_saml_idp(
        twice.identity.as_ref(),
        &twice.realm_id,
        "corp-2",
        CORP,
        cert_der_to_pem(twice.key.cert_der()),
    );
    let mut second = twice
        .identity
        .get_idp(&twice.realm_id, &id)
        .expect("read connector")
        .expect("connector");
    second.portal_sign_in = true;
    twice.identity.register_idp(&second).expect("update");

    let cases = [
        ("switched off", &off, portal_message(CORP, None)),
        (
            "unknown issuer",
            &allowed,
            portal_message("https://other.example", None),
        ),
        (
            "an answer to a request",
            &allowed,
            portal_message(CORP, Some("_another")),
        ),
        ("not a response", &allowed, "PHg+".to_string()),
        ("two connectors", &twice, portal_message(CORP, None)),
    ];
    for (case, corp, message) in cases {
        let resp = post_acs_from(&corp.app, &message, "", &[]);
        assert!(resp.headers().get("location").is_none(), "{case}");
        assert_saml_refusal(resp, 400, "HEARTH_SAML_INVALID", case);
    }
}

fn saml_answer(
    corp: &Corp,
    id: &hearth::core::IdpId,
    token: &str,
    name_id: &str,
) -> axum::http::Response<Body> {
    seed_saml_state(corp.identity.as_ref(), &corp.realm_id, id, token, "_req");
    let acs = format!("{PORTAL_SP}/federation/saml/acs");
    let message = signed_saml_response_b64(&corp.key, "_req", &acs, PORTAL_SP, CORP, name_id);
    post_acs(&corp.app, &message, token, &[])
}

#[test]
fn the_login_page_button_of_a_saml_connector_reaches_the_provider() {
    let corp = corp_with(|_| {});
    let html = body_text(get(&corp.app, "/ui/realms/demo/login?return_to=%2Fui%2Fx"));
    let start = html.find("/ui/realms/demo/federation/").expect("button");
    let href = html[start..].split('"').next().unwrap();
    let href = href.replace("&amp;", "&").replace("&#38;", "&");
    let to = location_of(&get(&corp.app, &href));
    assert!(to.starts_with("https://corp-idp.example/sso?"), "got {to}");
    let state = corp
        .identity
        .take_saml_state(&corp.realm_id, &query_of(&to)["RelayState"])
        .expect("state");
    assert_eq!(state.return_to.as_deref(), Some("/ui/x"));
}

#[test]
fn a_saml_name_that_is_no_address_gets_its_own_account() {
    for name_id in ["alice@corp.example", "opaque-id-1", "f:1:alice"] {
        let corp = corp_with(|idp| idp.trust_asserted_email = false);
        let id = corp.identity.list_idps(&corp.realm_id).expect("list")[0]
            .id
            .clone();
        let local = corp
            .identity
            .create_user(
                &corp.realm_id,
                &hearth::identity::CreateUserRequest {
                    email: "alice@corp.example".to_string(),
                    display_name: "Alice".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("local user");
        let resp = saml_answer(&corp, &id, name_id, name_id);
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::SEE_OTHER,
            "{name_id}"
        );
        let user = corp
            .identity
            .find_user_by_external_identity(&corp.realm_id, &id, name_id)
            .expect("lookup");
        if name_id.contains('@') {
            assert_eq!(user, None, "{name_id}");
            assert_eq!(location_of(&resp), "/ui/realms/demo/register/sent");
        } else {
            assert_ne!(&user.expect("linked"), local.id(), "{name_id}");
        }
    }
}

#[test]
fn a_cancelled_saml_sign_in_returns_to_the_login_page() {
    use base64::Engine as _;
    let corp = corp_with(|_| {});
    let id = corp.identity.list_idps(&corp.realm_id).expect("list")[0]
        .id
        .clone();
    seed_saml_state(corp.identity.as_ref(), &corp.realm_id, &id, "relay", "_req");
    let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="_req"><saml:Issuer>https://corp-idp.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"></samlp:StatusCode></samlp:StatusCode></samlp:Status></samlp:Response>"#;
    let message = base64::engine::general_purpose::STANDARD.encode(xml);
    let resp = post_acs(&corp.app, &message, "relay", &[]);
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&resp),
        "/ui/realms/demo/login?error=federation_denied&return_to=%2Fui%2Faccount"
    );
    one_failure(&corp, "refused by the provider", "provider_refused");
}

fn failures(corp: &Corp) -> Vec<hearth::audit::AuditEvent> {
    let mut query = hearth::audit::AuditQuery::for_realm(corp.realm_id.clone());
    query.action = Some(hearth::audit::AuditAction::SamlLoginFailed);
    corp.audit.query(&query).expect("audit query")
}

fn one_failure(corp: &Corp, case: &str, reason: &str) {
    let events = failures(corp);
    assert_eq!(events.len(), 1, "{case}: one event, got {events:?}");
    let details = events[0].metadata.as_ref().expect("details");
    assert_eq!(details["reason"], reason, "{case}");
    assert!(details["ip"].is_string(), "{case}: no address in {details}");
    assert_eq!(events[0].actor, "anonymous", "{case}");
}

#[test]
fn a_saml_answer_refused_before_its_signature_is_read_is_recorded() {
    let portal = |config: &mut hearth::identity::federation::IdpConfig| {
        config.portal_sign_in = true;
    };
    let bound = |token: &str| {
        let mac = compute_federation_state_mac(&COOKIE_SECRET, token);
        format!("hearth_fed_bind={mac}")
    };

    let corp = corp_with(|_| {});
    let answer = portal_message(CORP, Some("_req"));
    post_acs_from(&corp.app, &answer, "relay", &[]);
    one_failure(&corp, "another browser", "browser");

    let corp = corp_with(portal);
    post_acs_from(&corp.app, "PHg+", "", &[]);
    one_failure(&corp, "portal, not a response", "browser");

    let corp = corp_with(portal);
    let message = portal_message(CORP, None);
    let begun = post_acs_from(&corp.app, &message, "", &[]);
    assert!(failures(&corp).is_empty(), "a portal entry is no failure");
    let cookies = cookie_pairs(&begun);
    post_acs_from(&corp.app, &message, "", &[("cookie", &cookies)]);
    one_failure(&corp, "a second portal round", "portal_repeated");

    let corp = corp_with(|_| {});
    post_acs(&corp.app, "%%%", "relay", &[]);
    one_failure(&corp, "unreadable answer", "parse");

    let corp = corp_with(|_| {});
    let cookie = bound("never-stored");
    post_acs_from(&corp.app, &answer, "never-stored", &[("cookie", &cookie)]);
    one_failure(&corp, "unknown RelayState", "relay_state");
}

#[test]
fn a_flood_of_begun_sign_ins_is_limited_and_does_not_hide_a_failed_one() {
    use hearth::audit::{AuditAction, AuditQuery};
    let corp = corp_with(|_| {});
    for _ in 0..603 {
        let resp = get(&corp.app, "/ui/realms/demo/federation/saml/begin?idp=corp");
        assert_eq!(resp.status().as_u16(), 303);
    }
    let query = AuditQuery {
        action: Some(AuditAction::SamlLoginInitiated),
        limit: None,
        ..AuditQuery::for_realm(corp.realm_id.clone())
    };
    assert_eq!(corp.audit.query(&query).expect("audit query").len(), 600);

    post_acs(&corp.app, "%%%", "relay", &[]);
    one_failure(&corp, "after the flood", "parse");
}

#[test]
fn a_saml_sign_in_into_a_suspended_realm_is_refused_on_the_login_page() {
    use hearth::audit::{Actor, AuditAction, AuditContext};
    let corp = corp_with(|_| {});
    let id = corp.identity.list_idps(&corp.realm_id).expect("list")[0]
        .id
        .clone();
    let admin = AuditContext {
        actor: Actor::Anonymous,
        metadata: None,
    };
    corp.identity
        .set_realm_suspended(&corp.realm_id, true, &admin)
        .expect("suspend");
    let resp = saml_answer(&corp, &id, "relay", "alice@corp.example");
    assert!(!signs_in(&resp));
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&resp),
        "/ui/realms/demo/login?error=federation_account_blocked"
    );
    one_failure(&corp, "suspended realm", "realm_suspended");
    assert_eq!(
        count_audit(
            corp.audit.as_ref(),
            &corp.realm_id,
            AuditAction::FederationLoginCompleted
        ),
        0
    );
}

#[test]
fn a_saml_session_is_limited_by_the_providers_session_end() {
    let hour = 3_600_000_000;
    for (offset, refused) in [(Some(hour), false), (Some(-hour), true), (None, false)] {
        let corp = corp_with(|_| {});
        let idp = corp
            .identity
            .get_idp_by_name(&corp.realm_id, "corp")
            .expect("read")
            .expect("connector");
        seed_saml_state(
            corp.identity.as_ref(),
            &corp.realm_id,
            &idp.id,
            "relay",
            "_req",
        );
        let until = offset.map(|micros| SystemClock.now().add_micros(micros));
        let session_end = until.map_or(String::new(), |until| {
            let at = hearth::identity::federation::saml::authn_request::format_xsd_datetime(until);
            format!(" SessionNotOnOrAfter=\"{at}\"")
        });
        let sp = "http://localhost:8420/ui/realms/demo";
        let acs = format!("{sp}/federation/saml/acs");
        let message = signed_saml_response_with(
            &corp.key,
            "_req",
            [&acs, sp, CORP],
            "limited@corp.example",
            &session_end,
        );
        let resp = post_acs(&corp.app, &message, "relay", &[]);
        assert_eq!(signs_in(&resp), !refused, "{offset:?}: {}", resp.status());
        let user = corp
            .identity
            .get_user_by_email(&corp.realm_id, "limited@corp.example")
            .expect("lookup");
        if refused {
            assert!(user.is_none(), "no account is left behind");
            continue;
        }
        let page = hearth::core::PageRequest::new(0, 10);
        let sessions = corp
            .identity
            .list_sessions_by_user(&corp.realm_id, user.expect("account").id(), &page)
            .expect("sessions");
        let hearth::identity::SignInMethod::FederatedBy(provider) = sessions.items[0].sign_in()
        else {
            panic!("{:?}", sessions.items[0].sign_in());
        };
        assert_eq!(provider.connector(), idp.id);
        let seconds = |at: hearth::core::Timestamp| at.as_micros() / 1_000_000;
        assert_eq!(provider.until().map(seconds), until.map(seconds));
    }
}

#[derive(Default)]
struct Outbox(std::sync::Mutex<Vec<hearth::identity::email::EmailMessage>>);

impl hearth::identity::email::EmailSender for Outbox {
    fn send(
        &self,
        message: &hearth::identity::email::EmailMessage,
    ) -> Result<(), hearth::identity::email::EmailError> {
        self.0.lock().expect("outbox").push(message.clone());
        Ok(())
    }
}

#[test]
fn a_saml_account_linked_to_an_existing_account_is_mailed_and_a_new_one_is_not() {
    use hearth::identity::federation::LinkMode;
    use hearth::identity::{CreateUserRequest, SessionContext, UpdateRealmRequest};

    for (case, mode, exists) in [
        ("without asking", LinkMode::Auto, true),
        ("confirmed", LinkMode::Confirm, true),
        ("new account", LinkMode::Auto, false),
    ] {
        let outbox = Arc::new(Outbox::default());
        let mail = EmailService::new(
            Arc::clone(&outbox) as Arc<dyn hearth::identity::email::EmailSender>,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        );
        let corp = corp_with_mail(Arc::new(mail.expect("email service")), |_| {});
        let config = RealmConfig {
            federation_link_mode: Some(mode),
            ..RealmConfig::default()
        };
        let update = UpdateRealmRequest {
            only_from_status: None,
            name: None,
            status: None,
            config: Some(config),
        };
        corp.identity
            .update_realm(&corp.realm_id, &update)
            .expect("link mode");
        let local = exists.then(|| {
            let request = CreateUserRequest {
                email: "alice@corp.example".to_string(),
                display_name: "Alice".to_string(),
                ..CreateUserRequest::default()
            };
            let user = corp.identity.create_user(&corp.realm_id, &request);
            user.expect("local user").id().clone()
        });
        let id = corp.identity.list_idps(&corp.realm_id).expect("list")[0]
            .id
            .clone();

        let answer = saml_answer(&corp, &id, "state", "alice@corp.example");

        if let (LinkMode::Confirm, Some(user)) = (mode, &local) {
            let session = corp
                .identity
                .create_session(&corp.realm_id, user, &SessionContext::default())
                .expect("session");
            let secret = CookieSecret::from_bytes(COOKIE_SECRET);
            let signed_in =
                web::auth::session_cookies(&secret, &corp.realm_id, session.id(), false);
            let session = signed_in.session_cookie.split(';').next().expect("pair");
            let offered = cookie_pairs(&answer);
            let ticket = offered
                .split_once("hearth_ui_fed_confirm=")
                .and_then(|(_, rest)| rest.split('.').next())
                .expect("a ticket");
            let request = Request::builder()
                .method("POST")
                .uri(location_of(&answer))
                .header(
                    "cookie",
                    format!("{offered}; hearth_ui_csrf=c-1; {session}"),
                )
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("ticket={ticket}&_csrf=c-1")));
            send(&corp.app, request.expect("request"));
        }

        let holder = corp
            .identity
            .find_user_by_external_identity(&corp.realm_id, &id, "alice@corp.example")
            .expect("lookup");
        assert!(holder.is_some(), "{case}");
        let mails = outbox.0.lock().expect("outbox").clone();
        let about_link: Vec<_> = mails
            .iter()
            .filter(|mail| mail.text_body.contains("An outside sign-in was added to"))
            .map(|mail| mail.to.as_str())
            .collect();
        if exists {
            assert_eq!(holder, local, "{case}");
            assert_eq!(about_link, ["alice@corp.example"], "{case}");
        } else {
            assert!(about_link.is_empty(), "{case}");
        }
    }
}
