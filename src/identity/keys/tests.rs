use super::*;
use crate::core::{ClientId, IdpId, InvitationId, OrganizationId, RealmId, SessionId};
use uuid::Uuid;

fn fed_state_scan_prefix() -> Vec<u8> {
    FED_STATE_PREFIX.as_bytes().to_vec()
}

fn fed_confirm_scan_prefix() -> Vec<u8> {
    FED_CONFIRM_PREFIX.as_bytes().to_vec()
}

fn fed_ext_scan_prefix() -> Vec<u8> {
    FED_EXT_PREFIX.as_bytes().to_vec()
}

#[test]
fn the_user_record_prefix_is_the_one_the_storage_engine_counts() {
    assert_eq!(
        USER_ID_PREFIX.as_bytes(),
        crate::core::USER_RECORD_KEY_PREFIX
    );
    assert!(crate::core::COUNTED_KEY_PREFIXES.contains(&USER_ID_PREFIX.as_bytes()));
}

#[test]
fn every_rate_limit_row_has_the_prefix_of_a_node_local_row() {
    for prefix in [
        ATTEMPT_TRACKER_PREFIX,
        IP_LOGIN_TRACKER_PREFIX,
        MFA_TRACKER_PREFIX,
        MAGIC_LINK_RL_PREFIX,
        PASSWORD_RESET_RL_PREFIX,
        REGISTRATION_EMAIL_RL_PREFIX,
        PROMPT_NONE_TRACKER_PREFIX,
    ] {
        assert!(
            prefix
                .as_bytes()
                .starts_with(crate::core::NODE_LOCAL_KEY_PREFIX),
            "{prefix}"
        );
    }
}

#[test]
fn the_live_session_prefix_is_the_one_the_storage_engine_counts() {
    assert_eq!(
        SESSION_LIVE_PREFIX.as_bytes(),
        crate::core::LIVE_SESSION_KEY_PREFIX
    );
    assert!(crate::core::COUNTED_KEY_PREFIXES.contains(&SESSION_LIVE_PREFIX.as_bytes()));
}

#[test]
fn a_live_session_key_and_its_record_key_map_to_each_other() {
    let session_id = SessionId::new(Uuid::new_v4());
    let live = encode_live_session(&session_id);
    let record = encode_session_id(&session_id);
    assert!(live.starts_with(&live_session_scan_prefix()));
    assert_eq!(session_record_key_of_live(&live), Some(record.clone()));
    assert_eq!(live_session_key_of_record(&record), Some(live.clone()));
    assert_eq!(session_record_key_of_live(&record), None);
    assert_eq!(live_session_key_of_record(&live), None);
}

#[test]
fn encode_user_id_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(uuid);
    let key = encode_user_id(&user_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "usr:id:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn encode_user_email_format() {
    let key = encode_user_email("alice@example.com");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "usr:email:alice@example.com");
}

#[test]
fn user_id_value_round_trips_canonically() {
    let user_id = UserId::generate();
    let encoded = encode_user_id_value(&user_id);
    assert_eq!(encoded.len(), 16, "canonical form is 16 raw UUID bytes");
    assert_eq!(
        decode_user_id_value(&encoded).expect("decodes"),
        user_id,
        "canonical encoding must round-trip"
    );
}

#[test]
fn user_id_value_heals_legacy_string_form() {
    let user_id = UserId::generate();
    let legacy = user_id.as_uuid().to_string().into_bytes();
    assert_eq!(legacy.len(), 36);
    assert_eq!(
        decode_user_id_value(&legacy).expect("decodes"),
        user_id,
        "index entries from the mixed-format window must still resolve"
    );
}

#[test]
fn user_id_value_rejects_garbage() {
    assert!(decode_user_id_value(b"not-a-uuid").is_none());
    assert!(decode_user_id_value(&[0xff, 0xfe, 0xfd]).is_none());
    assert!(decode_user_id_value(b"").is_none());
}

#[test]
fn user_id_scan_prefix_format() {
    let prefix = user_id_scan_prefix();
    let prefix_str = std::str::from_utf8(&prefix).expect("utf8");
    assert_eq!(prefix_str, "usr:id:");
}

#[test]
fn user_id_key_starts_with_scan_prefix() {
    let user_id = UserId::generate();
    let key = encode_user_id(&user_id);
    let prefix = user_id_scan_prefix();
    assert!(key.starts_with(&prefix));
}

#[test]
fn prefix_end_increments_last_byte() {
    let prefix = user_id_scan_prefix();
    let end = prefix_end(&prefix);
    assert_eq!(end.last(), Some(&0x3B));
    assert!(end > prefix);
}

#[test]
fn prefix_end_empty() {
    let end = prefix_end(b"");
    assert_eq!(end, [] as [u8; 0]);
}

#[test]
fn encode_credential_key_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(uuid);
    let key = encode_credential_key(&user_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "cred:user:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn different_users_produce_different_keys() {
    let id1 = UserId::generate();
    let id2 = UserId::generate();
    let key1 = encode_user_id(&id1);
    let key2 = encode_user_id(&id2);
    assert_ne!(key1, key2);
}

#[test]
fn different_emails_produce_different_keys() {
    let key1 = encode_user_email("alice@example.com");
    let key2 = encode_user_email("bob@example.com");
    assert_ne!(key1, key2);
}

#[test]
fn rate_limit_email_keys_are_hashed_and_distinct() {
    let alice = "alice@example.com";
    let bob = "bob@example.com";
    for (a, b) in [
        (
            encode_magic_link_rl_tracker(alice),
            encode_magic_link_rl_tracker(bob),
        ),
        (
            encode_password_reset_rl_tracker(alice),
            encode_password_reset_rl_tracker(bob),
        ),
        (
            encode_registration_email_rl_tracker(alice),
            encode_registration_email_rl_tracker(bob),
        ),
    ] {
        let a_str = std::str::from_utf8(&a).expect("utf8");
        assert!(!a_str.contains(alice), "key carries the address: {a_str}");
        assert!(
            !a_str.contains("alice"),
            "key carries the local part: {a_str}"
        );
        assert_ne!(a, b, "two addresses must not share a bucket");
    }
    assert_eq!(
        encode_magic_link_rl_tracker(alice),
        encode_magic_link_rl_tracker(alice),
        "the digest must be stable across calls"
    );
}

#[test]
fn encode_session_id_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let session_id = SessionId::new(uuid);
    let key = encode_session_id(&session_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "ses:id:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn encode_user_session_format() {
    let user_uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let session_uuid = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(user_uuid);
    let session_id = SessionId::new(session_uuid);
    let key = encode_user_session(&user_id, &session_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(
        key_str,
        "ses:user:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000"
    );
}

#[test]
fn user_sessions_prefix_enables_scan() {
    let user_id = UserId::generate();
    let session_id = SessionId::generate();
    let key = encode_user_session(&user_id, &session_id);
    let prefix = encode_user_sessions_prefix(&user_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn different_sessions_produce_different_keys() {
    let id1 = SessionId::generate();
    let id2 = SessionId::generate();
    let key1 = encode_session_id(&id1);
    let key2 = encode_session_id(&id2);
    assert_ne!(key1, key2);
}

#[test]
fn encode_oauth_client_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let client_id = ClientId::new(uuid);
    let key = encode_oauth_client(&client_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "oauth:client:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn encode_oauth_code_format() {
    let hash = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let key = encode_oauth_code(hash);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(
        key_str,
        "oauth:code:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
    );
}

#[test]
fn different_clients_produce_different_keys() {
    let id1 = ClientId::generate();
    let id2 = ClientId::generate();
    let key1 = encode_oauth_client(&id1);
    let key2 = encode_oauth_client(&id2);
    assert_ne!(key1, key2);
}

#[test]
fn system_realm_id_is_nil_uuid() {
    let sys = system_realm_id();
    assert_eq!(*sys.as_uuid(), Uuid::nil());
}

#[test]
fn system_realm_id_is_stable() {
    assert_eq!(system_realm_id(), system_realm_id());
}

#[test]
fn encode_realm_id_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let realm_id = RealmId::new(uuid);
    let key = encode_realm_id(&realm_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "realm:id:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn realm_id_key_starts_with_scan_prefix() {
    let realm_id = RealmId::generate();
    let key = encode_realm_id(&realm_id);
    let prefix = realm_id_scan_prefix();
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_realm_signing_key_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let realm_id = RealmId::new(uuid);
    let key = encode_realm_signing_key(&realm_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "realm:key:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn encode_mfa_totp_key_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(uuid);
    let key = encode_mfa_totp_key(&user_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "mfa:totp:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn encode_webauthn_credential_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(uuid);
    let key = encode_webauthn_credential(&user_id, "cred123");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(
        key_str,
        "webauthn:cred:550e8400-e29b-41d4-a716-446655440000:cred123"
    );
}

#[test]
fn webauthn_credential_prefix_enables_scan() {
    let user_id = UserId::generate();
    let key = encode_webauthn_credential(&user_id, "credABC");
    let prefix = encode_webauthn_credentials_prefix(&user_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_webauthn_discoverable_format() {
    let key = encode_webauthn_discoverable("abc123");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "webauthn:disc:abc123");
}

#[test]
fn different_realms_produce_different_keys() {
    let id1 = RealmId::generate();
    let id2 = RealmId::generate();
    assert_ne!(encode_realm_id(&id1), encode_realm_id(&id2));
    assert_ne!(
        encode_realm_signing_key(&id1),
        encode_realm_signing_key(&id2)
    );
}

#[test]
fn encode_org_id_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let org_id = OrganizationId::new(uuid);
    let key = encode_org_id(&org_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "org:id:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn org_id_key_starts_with_scan_prefix() {
    let org_id = OrganizationId::generate();
    let key = encode_org_id(&org_id);
    let prefix = org_id_scan_prefix();
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_org_slug_format() {
    let key = encode_org_slug("acme-corp");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "org:slug:acme-corp");
}

#[test]
fn membership_by_org_format() {
    let org_id = OrganizationId::generate();
    let user_id = UserId::generate();
    let key = encode_membership_by_org(&org_id, &user_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert!(key_str.starts_with("orgm:org:"));
    assert!(key_str.contains(":user:"));
}

#[test]
fn membership_by_org_starts_with_prefix() {
    let org_id = OrganizationId::generate();
    let user_id = UserId::generate();
    let key = encode_membership_by_org(&org_id, &user_id);
    let prefix = membership_by_org_prefix(&org_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn membership_by_user_format() {
    let org_id = OrganizationId::generate();
    let user_id = UserId::generate();
    let key = encode_membership_by_user(&user_id, &org_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert!(key_str.starts_with("orgm:user:"));
    assert!(key_str.contains(":org:"));
}

#[test]
fn membership_by_user_starts_with_prefix() {
    let org_id = OrganizationId::generate();
    let user_id = UserId::generate();
    let key = encode_membership_by_user(&user_id, &org_id);
    let prefix = membership_by_user_prefix(&user_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_invitation_id_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let inv_id = InvitationId::new(uuid);
    let key = encode_invitation_id(&inv_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "orgi:id:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn invitation_id_starts_with_scan_prefix() {
    let inv_id = InvitationId::generate();
    let key = encode_invitation_id(&inv_id);
    let prefix = invitation_id_scan_prefix();
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_invitation_token_format() {
    let key = encode_invitation_token("abc123def456");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "orgi:token:abc123def456");
}

#[test]
fn encode_invitation_org_email_format() {
    let org_id = OrganizationId::generate();
    let key = encode_invitation_org_email(&org_id, "alice@example.com");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert!(key_str.starts_with("orgi:org:"));
    assert!(key_str.ends_with(":email:alice@example.com"));
}

#[test]
fn invitation_list_starts_with_prefix() {
    let org_id = OrganizationId::generate();
    let inv_id = InvitationId::generate();
    let key = encode_invitation_list(&org_id, &inv_id);
    let prefix = invitation_list_prefix(&org_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_consent_key_format() {
    let user_id =
        UserId::new(uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid"));
    let client_id = ClientId::new(
        uuid::Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid"),
    );
    let org = crate::core::OrganizationId::new(
        uuid::Uuid::parse_str("770e8400-e29b-41d4-a716-446655440000").expect("valid"),
    );
    let realm_row = crate::identity::types::ConsentKey {
        user_id: user_id.clone(),
        client_id: client_id.clone(),
        org_id: None,
        resource: None,
    };
    assert_eq!(
        String::from_utf8(encode_consent_key(&realm_row)).expect("valid"),
        "oauth:consent:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000:_realm:_default"
    );
    let org_row = crate::identity::types::ConsentKey {
        org_id: Some(org),
        resource: Some(
            crate::core::Uri::try_from("https://mcp.acme.com".to_string()).expect("valid"),
        ),
        ..realm_row
    };
    let key = String::from_utf8(encode_consent_key(&org_row)).expect("valid");
    assert!(key.ends_with(":770e8400-e29b-41d4-a716-446655440000:https://mcp.acme.com"));
    assert!(key
        .as_bytes()
        .starts_with(&encode_consent_prefix_for_client(&user_id, &client_id)));
    assert!(key
        .as_bytes()
        .starts_with(&encode_consent_prefix_for_user(&user_id)));
    assert!(key.as_bytes().starts_with(&oauth_consent_scan_prefix()));
}

#[test]
fn different_users_produce_different_consent_prefixes() {
    let u1 = UserId::generate();
    let u2 = UserId::generate();
    assert_ne!(
        encode_consent_prefix_for_user(&u1),
        encode_consent_prefix_for_user(&u2)
    );
}

#[test]
fn encode_pending_auth_key_format() {
    let key = encode_pending_auth_key("ticket-abc-123");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "oauth:pending_auth:ticket-abc-123");
}

#[test]
fn pending_auth_key_starts_with_scan_prefix() {
    let key = encode_pending_auth_key("t1");
    let prefix = oauth_pending_auth_scan_prefix();
    assert!(key.starts_with(&prefix));
}

#[test]
fn encode_idp_key_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let idp_id = IdpId::new(uuid);
    let key = encode_idp_key(&idp_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "fed:idp:550e8400-e29b-41d4-a716-446655440000");
}

#[test]
fn idp_key_starts_with_scan_prefix() {
    let key = encode_idp_key(&IdpId::generate());
    assert!(key.starts_with(&fed_idp_scan_prefix()));
}

#[test]
fn encode_federation_state_key_format() {
    let key = encode_federation_state_key("state-token-abc");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "fed:state:state-token-abc");
}

#[test]
fn federation_state_key_starts_with_scan_prefix() {
    let key = encode_federation_state_key("xyz");
    assert!(key.starts_with(&fed_state_scan_prefix()));
}

#[test]
fn encode_federation_confirm_key_format() {
    let key = encode_federation_confirm_key("ticket-uuid-1");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(key_str, "fed:confirm:ticket-uuid-1");
}

#[test]
fn federation_confirm_key_starts_with_scan_prefix() {
    let key = encode_federation_confirm_key("t");
    assert!(key.starts_with(&fed_confirm_scan_prefix()));
}

#[test]
fn encode_federation_ext_key_format() {
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let idp_id = IdpId::new(uuid);
    let key = encode_federation_ext_key(&idp_id, "google-sub-12345");
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(
        key_str,
        "fed:ext:550e8400-e29b-41d4-a716-446655440000:google-sub-12345"
    );
}

#[test]
fn federation_ext_key_starts_with_idp_prefix() {
    let idp_id = IdpId::generate();
    let key = encode_federation_ext_key(&idp_id, "sub-abc");
    let prefix = encode_federation_ext_prefix_for_idp(&idp_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn federation_ext_key_starts_with_realm_scan_prefix() {
    let key = encode_federation_ext_key(&IdpId::generate(), "sub");
    assert!(key.starts_with(&fed_ext_scan_prefix()));
}

#[test]
fn different_idps_produce_disjoint_ext_prefixes() {
    let p1 = encode_federation_ext_prefix_for_idp(&IdpId::generate());
    let p2 = encode_federation_ext_prefix_for_idp(&IdpId::generate());
    assert_ne!(p1, p2);
    assert!(!p1.starts_with(&p2));
    assert!(!p2.starts_with(&p1));
}

#[test]
fn encode_federation_ext_fwd_key_format() {
    let user_uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let idp_uuid = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
    let user_id = UserId::new(user_uuid);
    let idp_id = IdpId::new(idp_uuid);
    let key = encode_federation_ext_fwd_key(&user_id, &idp_id);
    let key_str = std::str::from_utf8(&key).expect("utf8");
    assert_eq!(
        key_str,
        "fed:ext_fwd:550e8400-e29b-41d4-a716-446655440000:660e8400-e29b-41d4-a716-446655440000"
    );
}

#[test]
fn federation_ext_fwd_key_starts_with_user_prefix() {
    let user_id = UserId::generate();
    let idp_id = IdpId::generate();
    let key = encode_federation_ext_fwd_key(&user_id, &idp_id);
    let prefix = encode_federation_ext_fwd_prefix_for_user(&user_id);
    assert!(key.starts_with(&prefix));
}

#[test]
fn federation_ext_fwd_key_starts_with_realm_scan_prefix() {
    let key = encode_federation_ext_fwd_key(&UserId::generate(), &IdpId::generate());
    assert!(key.starts_with(&fed_ext_fwd_scan_prefix()));
}

#[test]
fn different_users_produce_disjoint_ext_fwd_prefixes() {
    let p1 = encode_federation_ext_fwd_prefix_for_user(&UserId::generate());
    let p2 = encode_federation_ext_fwd_prefix_for_user(&UserId::generate());
    assert_ne!(p1, p2);
    assert!(!p1.starts_with(&p2));
    assert!(!p2.starts_with(&p1));
}

#[test]
fn federation_prefixes_do_not_overlap_with_legacy_prefixes() {
    let fed = fed_idp_scan_prefix();
    let legacy_prefixes = [
        user_id_scan_prefix(),
        session_id_scan_prefix(),
        oauth_client_scan_prefix(),
        oauth_consent_scan_prefix(),
        oauth_pending_auth_scan_prefix(),
        org_id_scan_prefix(),
    ];
    for p in &legacy_prefixes {
        assert!(!fed.starts_with(p));
        assert!(!p.starts_with(&fed));
    }
}

#[test]
fn fed_ext_fwd_decoder_inverts_encoder() {
    let user = UserId::new(Uuid::parse_str("3f2504e0-4f89-41d3-9a0c-0305e82c3301").expect("uuid"));
    let idp = IdpId::new(Uuid::parse_str("9c858901-8a57-4791-81fe-4c455b099bc9").expect("uuid"));
    let encoded = encode_federation_ext_fwd_key(&user, &idp);
    let (decoded_user, decoded_idp) =
        decode_federation_ext_fwd(&encoded).expect("decoder must invert the encoder");
    assert_eq!(decoded_user, user);
    assert_eq!(decoded_idp, idp);

    assert!(decode_federation_ext_fwd(&encode_federation_ext_key(&idp, "sub-123")).is_none());
    assert!(decode_federation_ext_fwd(b"fed:ext_fwd:not-a-uuid:also-not").is_none());
}

#[test]
fn scim_external_id_decoders_invert_encoders() {
    for raw in ["ext-1", "urn:ietf:params:scim:x", "with spaces"] {
        let encoded = encode_scim_ext_user_key(raw);
        assert_eq!(
            decode_scim_ext_user_external_id(&encoded).as_deref(),
            Some(raw)
        );
        let encoded = encode_scim_ext_group_key(raw);
        assert_eq!(
            decode_scim_ext_group_external_id(&encoded).as_deref(),
            Some(raw)
        );
    }
    assert!(decode_scim_ext_user_external_id(b"scim:ext_user:").is_none());
    assert!(decode_scim_ext_user_external_id(b"usr:id:whatever").is_none());
}

#[test]
fn retiring_key_decoders_invert_encoder() {
    let realm =
        RealmId::new(Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("uuid"));
    let encoded = encode_realm_retiring_key(&realm, 1_764_000_000, "kid-abc");
    assert_eq!(parse_retiring_key_deadline(&encoded), Some(1_764_000_000));
    assert_eq!(parse_retiring_key_id(&encoded).as_deref(), Some("kid-abc"));
    assert!(parse_retiring_key_id(b"realm:key:whatever").is_none());
}

#[test]
fn id_token_rsa_key_layout_is_disjoint_from_every_other_key_family() {
    let realm =
        RealmId::new(Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("uuid"));
    assert_eq!(
        encode_realm_id_token_rsa_key(&realm),
        b"realm:idtoken_rsa:11111111-2222-3333-4444-555555555555".to_vec()
    );

    let retiring = encode_realm_id_token_rsa_retiring_key(&realm, 1_764_000_000, "kid-rsa");
    assert_eq!(
        parse_id_token_rsa_retiring_deadline(&retiring),
        Some(1_764_000_000)
    );
    assert_eq!(
        parse_id_token_rsa_retiring_key_id(&retiring).as_deref(),
        Some("kid-rsa")
    );
    assert!(retiring.starts_with(&realm_id_token_rsa_retiring_scan_prefix(&realm)));

    assert!(parse_retiring_key_deadline(&retiring).is_none());
    let ed_retiring = encode_realm_retiring_key(&realm, 1_764_000_000, "kid-ed");
    assert!(parse_id_token_rsa_retiring_deadline(&ed_retiring).is_none());

    let in_range = |key: &[u8], prefix: &[u8]| key >= prefix && key < &prefix_end(prefix)[..];
    let active = encode_realm_id_token_rsa_key(&realm);
    assert!(in_range(&active, &realm_id_token_rsa_key_scan_prefix()));
    assert!(!in_range(&retiring, &realm_id_token_rsa_key_scan_prefix()));
    assert!(in_range(
        &retiring,
        &realm_id_token_rsa_retiring_all_scan_prefix()
    ));
    for other in [
        realm_id_scan_prefix(),
        realm_signing_key_scan_prefix(),
        realm_retiring_key_all_scan_prefix(),
        realm_saml_key_scan_prefix(),
        legacy_oidc_rsa_scan_prefix(),
    ] {
        assert!(!in_range(&active, &other));
        assert!(!in_range(&retiring, &other));
    }
    assert!(is_key_material(&active));
    assert!(is_key_material(&retiring));
}

const ROWS_DELETED_ELSEWHERE: [(&str, &str); 14] = [
    ("encode_user_id", "remove_user"),
    ("encode_ra_generation", "remove_user"),
    ("encode_mfa_totp_key", "second_factor_rows"),
    ("encode_webauthn_credential", "second_factor_rows"),
    ("encode_attempt_tracker", "clear_attempts"),
    ("encode_mfa_tracker", "clear_mfa_attempts"),
    (
        "encode_user_session",
        "cascade_user_sessions_and_memberships",
    ),
    (
        "encode_membership_by_org",
        "cascade_user_sessions_and_memberships",
    ),
    (
        "encode_membership_by_user",
        "cascade_user_sessions_and_memberships",
    ),
    ("encode_federation_ext_fwd_key", "cascade_user_links"),
    ("encode_scim_ext_user_fwd_key", "cascade_user_links"),
    ("encode_consumed_totp_step", "expires"),
    ("encode_consumed_recovery_code", "expires"),
    ("config_migration_progress_key", "row of a migration"),
];

#[test]
fn every_row_of_a_user_is_deleted_with_the_user() {
    let source = include_str!("../keys.rs");
    let list = source
        .split_once("fn rows_of_user(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .map(|(body, _)| body)
        .expect("rows_of_user");
    let unknown: Vec<&str> = source
        .split("pub(crate) fn ")
        .skip(1)
        .filter_map(|function| {
            let (name, rest) = function.split_once('(')?;
            let (arguments, _) = rest.split_once("->")?;
            arguments.contains("user_id: &UserId").then_some(name)
        })
        .filter(|name| !name.contains("prefix") && *name != "encode_user_id_value")
        .filter(|name| *name != "rows_of_user" && !list.contains(&format!("{name}(")))
        .filter(|name| ROWS_DELETED_ELSEWHERE.iter().all(|(row, _)| row != name))
        .collect();
    assert_eq!(
        unknown,
        Vec::<&str>::new(),
        "a new row of a user belongs into `rows_of_user`, or into the list of this test with \
         the function that deletes it"
    );
}
