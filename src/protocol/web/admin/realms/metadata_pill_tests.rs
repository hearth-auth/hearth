use super::audit::truncate_pill_value;
use super::build_metadata_pills;
use crate::audit::AuditAction;
use serde_json::json;

#[test]
fn pill_truncation_survives_a_multibyte_char_on_the_offset() {
    let value = format!("{}é{}", "a".repeat(23), "b".repeat(40));
    let out = truncate_pill_value(&json!(value));
    assert!(out.ends_with('…'), "long value must be marked truncated");
    assert!(
        out.chars().count() <= 25,
        "expected 24 characters plus the ellipsis, got {}",
        out.chars().count()
    );
}

#[test]
fn non_string_pill_truncation_survives_a_multibyte_char() {
    let value = json!({ "k": format!("{}é{}", "a".repeat(16), "b".repeat(40)) });
    let out = truncate_pill_value(&value);
    assert!(out.ends_with('…'), "long value must be marked truncated");
}

#[test]
fn pill_truncation_never_panics_on_any_offset() {
    for filler in 0..40 {
        for ch in ['é', '☃', '🔥'] {
            let s = format!("{}{ch}{}", "a".repeat(filler), "b".repeat(40));
            let _ = truncate_pill_value(&json!(s.clone()));
            let _ = truncate_pill_value(&json!({ "k": s }));
        }
    }
}

#[test]
fn short_values_are_returned_verbatim() {
    assert_eq!(truncate_pill_value(&json!("héllo")), "héllo");
}

fn keys(pills: &[(String, String)]) -> Vec<&str> {
    pills.iter().map(|(k, _)| k.as_str()).collect()
}

#[test]
fn session_created_surfaces_ip_inline() {
    let meta = json!({
        "auth_method": "password",
        "ip": "203.0.113.4",
        "user_agent": "Mozilla/5.0",
        "session_id": "sess_abc",
    });
    let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
    let k = keys(&pills);
    assert_eq!(k[0], "IP");
    assert_eq!(k[1], "Agent");
    assert_eq!(pills.len(), 3);
    assert_eq!(extra, 1);
    assert!(k[2] == "Auth Method" || k[2] == "Session Id");
}

#[test]
fn consent_granted_surfaces_client_and_scopes() {
    let meta = json!({
        "actor": "self",
        "client_id": "web-app",
        "scopes": "openid email profile",
        "tenant": "acme",
    });
    let (pills, extra) = build_metadata_pills(&AuditAction::ClientConsentGranted, Some(&meta));
    let k = keys(&pills);
    assert_eq!(k[0], "Client");
    assert_eq!(k[1], "Scopes");
    assert_eq!(pills.len(), 3);
    assert_eq!(extra, 1);
}

#[test]
fn consent_revoked_uses_same_priority_as_granted() {
    let meta = json!({"client_id": "cli", "scopes": "openid", "by": "admin"});
    let (pills, _) = build_metadata_pills(&AuditAction::ClientConsentRevoked, Some(&meta));
    let k = keys(&pills);
    assert_eq!(&k[..2], &["Client", "Scopes"]);
}

#[test]
fn credential_changed_lifts_method_first() {
    let meta = json!({"actor": "admin", "method": "password_reset"});
    let (pills, extra) = build_metadata_pills(&AuditAction::CredentialChanged, Some(&meta));
    assert_eq!(keys(&pills)[0], "Method");
    assert_eq!(extra, 0);
}

#[test]
fn federation_login_completed_lifts_provider_and_external_id() {
    let meta = json!({
        "mode": "jit",
        "provider": "google",
        "external_id": "1109283749",
        "email": "ada@example.com",
    });
    let (pills, _) = build_metadata_pills(&AuditAction::FederationLoginCompleted, Some(&meta));
    let k = keys(&pills);
    assert_eq!(k[0], "Provider");
    assert_eq!(k[1], "Ext ID");
}

#[test]
fn default_falls_back_to_alphabetic_first_three() {
    let meta = json!({"zebra": 1, "apple": 2, "mango": 3, "kiwi": 4});
    let (pills, extra) = build_metadata_pills(&AuditAction::UserCreated, Some(&meta));
    assert_eq!(keys(&pills), vec!["Apple", "Kiwi", "Mango"]);
    assert_eq!(extra, 1);
}

#[test]
fn missing_priority_keys_fall_through_to_defaults() {
    let meta = json!({"trust": "high", "channel": "browser"});
    let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
    assert_eq!(pills.len(), 2);
    assert_eq!(extra, 0);
    let k = keys(&pills);
    assert!(k.contains(&"Trust") && k.contains(&"Channel"));
}

#[test]
fn non_object_metadata_returns_empty() {
    let meta = json!("scalar string");
    let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
    assert_eq!(pills, [] as [(std::string::String, std::string::String); 0]);
    assert_eq!(extra, 0);
}

#[test]
fn none_metadata_returns_empty() {
    let (pills, extra) = build_metadata_pills(&AuditAction::UserCreated, None);
    assert_eq!(pills, [] as [(std::string::String, std::string::String); 0]);
    assert_eq!(extra, 0);
}

#[test]
fn priority_key_value_is_truncated() {
    let long_ua = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
    let meta = json!({"ip": "10.0.0.1", "user_agent": long_ua});
    let (pills, _) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
    let ua = pills
        .iter()
        .find(|(k, _)| k == "Agent")
        .map(|(_, v)| v.as_str())
        .expect("user_agent pill present");
    assert!(ua.ends_with('…'), "long values must be truncated: {ua}");
}
