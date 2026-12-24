use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, CreateAuditEvent};
use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::common;
use tower::ServiceExt as _;

static LIVE: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);

struct PeakAllocator;

fn bytes(n: usize) -> i64 {
    i64::try_from(n).expect("byte count fits i64")
}

fn note(delta: i64) {
    let now = LIVE.fetch_add(delta, Ordering::SeqCst) + delta;
    PEAK.fetch_max(now, Ordering::SeqCst);
}

// SAFETY: each method passes its arguments unchanged to `System`. The counting around the
// call uses only atomics, which do not allocate.
unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(-bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

const EVENTS: u64 = 10_000;
const EVENT_BYTES: usize = 1_000;
const BUDGET_BYTES: i64 = 4 << 20;

#[tokio::test]
async fn the_check_of_a_long_audit_log_does_not_load_it() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "long-log".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    h.rbac().seed_realm(&realm).expect("seed realm");
    let admin = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "admin@example.com".to_string(),
                display_name: "Admin".to_string(),
                ..Default::default()
            },
        )
        .expect("admin")
        .id()
        .clone();
    let role = h.rbac().get_role_by_name(&realm, "hearth.realm.admin");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.clone()),
                role_id: role.expect("lookup").expect("role").id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let audit = h.audit_arc();
    for _ in 0..EVENTS {
        audit
            .append(&CreateAuditEvent {
                realm_id: realm.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserUpdated,
                resource_type: "user".to_string(),
                resource_id: "x".repeat(EVENT_BYTES),
                metadata: None,
            })
            .expect("append");
    }
    h.storage()
        .flush_memtable()
        .expect("write the log to a table");
    let in_block_cache = audit.count_events(&realm).expect("read every block once");
    assert!(in_block_cache >= EVENTS);
    let session = h
        .identity()
        .create_session(&realm, &admin, &SessionContext::default())
        .expect("session");
    let tokens = h
        .identity()
        .issue_tokens(&realm, &admin, session.id())
        .expect("tokens");
    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    let request = Request::builder()
        .method("POST")
        .uri("/admin/audit/verify")
        .header("authorization", format!("Bearer {}", tokens.access_token()))
        .header("x-realm-id", realm.as_uuid().to_string())
        .body(Body::empty())
        .expect("request");

    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let response = app.oneshot(request).await.expect("response");
    let peak = PEAK.load(Ordering::SeqCst) - before;

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 16).await.expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(body["ok"], true);
    assert!(body["event_count"].as_u64() >= Some(EVENTS), "{body}");
    assert!(
        peak <= BUDGET_BYTES,
        "the check of {EVENTS} events held {peak} bytes at its peak (budget {BUDGET_BYTES})"
    );
}
