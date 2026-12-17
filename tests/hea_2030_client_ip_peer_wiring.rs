use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use hearth::core::pagination::PageRequest;
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;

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

struct LoginRig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    user_id: UserId,
    realm_name: String,
}

fn build_login_rig() -> LoginRig {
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
    )) as Arc<dyn hearth::audit::AuditEngine>;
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

    let realm_name = "acme".to_string();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@acme.test".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let password = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    identity
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate user");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        audit,
        onboarding,
        CookieSecret::from_bytes([42u8; 32]),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    debug_assert!(
        state.trusted_proxies.is_empty(),
        "regression must exercise the vulnerable direct-bind default (no trusted proxies)"
    );
    let app = web::router(state);

    LoginRig {
        app,
        identity,
        realm_id: realm.id().clone(),
        user_id: user.id().clone(),
        realm_name,
    }
}

async fn login_from_source(server: SocketAddr, src: Ipv4Addr, realm: &str) {
    let sock = TcpSocket::new_v4().expect("v4 socket");
    sock.bind(SocketAddr::new(IpAddr::V4(src), 0))
        .expect("bind source address");
    let mut stream = sock.connect(server).await.expect("connect to server");

    let body = "email=alice%40acme.test&password=correct-horse-battery-staple&csrf=";
    let request = format!(
        "POST /ui/realms/{realm}/login HTTP/1.1\r\n\
         Host: {server}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        len = body.len(),
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write login request");
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .expect("read login response");
    let text = String::from_utf8_lossy(&resp);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    let refresh = head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("refresh")
            .then(|| value.trim())
    });
    assert!(
        head.starts_with("HTTP/1.1 200") && refresh.is_some_and(|v| v.starts_with("0;url=")),
        "login did not succeed (expected the continue page: 200 + Refresh: 0;url=…); \
         response head: {head:?}"
    );
}

#[tokio::test]
async fn login_sessions_capture_the_real_peer_ip_not_fallback() {
    let rig = build_login_rig();

    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");

    let app = rig.app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .ok();
    });

    login_from_source(addr, Ipv4Addr::new(127, 0, 0, 2), &rig.realm_name).await;
    login_from_source(addr, Ipv4Addr::new(127, 0, 0, 3), &rig.realm_name).await;

    let sessions = rig
        .identity
        .list_sessions_by_user(
            &rig.realm_id,
            &rig.user_id,
            &PageRequest {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list sessions");

    let ips: Vec<String> = sessions
        .items
        .iter()
        .map(|s| s.ip_address().unwrap_or("<none>").to_string())
        .collect();

    assert_eq!(
        sessions.items.len(),
        2,
        "expected exactly two sessions (one per login); got IPs {ips:?}"
    );
    assert!(
        !ips.iter().any(|ip| ip == "127.0.0.1"),
        "no session may carry the FALLBACK_PEER address 127.0.0.1 — that is the \
         HEA-2030 collapse. Captured IPs: {ips:?}"
    );
    let mut sorted = ips.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted,
        vec!["127.0.0.2".to_string(), "127.0.0.3".to_string()],
        "the two logins must be attributed to their two distinct real peer IPs; \
         a collapse to a single bucket would show one repeated IP. Captured: {ips:?}"
    );
}
