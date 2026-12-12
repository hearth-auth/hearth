#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    AgentOwner, CleartextPassword, CreateAgentApiKeyRequest, CreateAgentRequest,
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, CreateWebhookRequest,
    PasswordPolicy, RealmConfig,
};

const NAMED_FAMILIES: &[&str] = &[
    "cred:history:",
    "wh:id:",
    "agt:cred:",
    "mfa:dek:key",
    "agt:dpop:nonce-secret",
];

fn realm_keys(h: &common::TestHarness, realm_id: &RealmId) -> Vec<String> {
    h.storage()
        .scan(realm_id, &[], &[0xFF; 256])
        .expect("full key-space scan")
        .iter()
        .map(|e| String::from_utf8_lossy(&e.key).into_owned())
        .collect()
}

fn build_realm_with_every_secret_family(h: &common::TestHarness) -> RealmId {
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "secret-residue".to_string(),
            config: Some(RealmConfig {
                password_policy: Some(PasswordPolicy {
                    history_depth: Some(2),
                    ..PasswordPolicy::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let realm_id = realm.id().clone();
    h.rbac().seed_realm(&realm_id).expect("seed rbac");

    let user = h
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "holder@secret-residue.test".to_string(),
                display_name: "Holder".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    for secret in ["valid-password123", "valid-password456"] {
        h.identity()
            .set_password(
                &realm_id,
                user.id(),
                &CleartextPassword::from_string(secret.to_string()),
            )
            .expect("set password");
    }

    h.identity()
        .create_webhook(
            &realm_id,
            &CreateWebhookRequest {
                url: "https://hook.secret-residue.test/events".to_string(),
                secret: Some("a-webhook-signing-secret".to_string()),
                events: Vec::new(),
                enabled: true,
            },
        )
        .expect("create webhook");

    let org = h
        .identity()
        .create_organization(
            &realm_id,
            &CreateOrganizationRequest {
                name: "Residue Org".to_string(),
                slug: "secret-residue-org".to_string(),
                description: None,
                config: None,
                attributes: BTreeMap::new(),
            },
        )
        .expect("create organization");
    let agent = h
        .identity()
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Residue Agent".to_string(),
                description: None,
                owner: AgentOwner::Organization(org.id().clone()),
                capabilities: Vec::new(),
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent");
    h.identity()
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest {
                label: "residue key".to_string(),
            },
            None,
        )
        .expect("create agent api key");

    h.identity()
        .enroll_totp(&realm_id, user.id())
        .expect("enroll totp");

    realm_id
}

#[tokio::test]
async fn realm_deletion_removes_every_named_secret_family() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_id = build_realm_with_every_secret_family(&h);

    let before = realm_keys(&h, &realm_id);
    for family in NAMED_FAMILIES {
        if *family == "agt:dpop:nonce-secret" {
            continue;
        }
        assert!(
            before.iter().any(|k| k.starts_with(family)),
            "precondition: {family} must exist before the delete, saw {before:?}"
        );
    }

    h.archive_realm(&realm_id);
    h.identity().delete_realm(&realm_id).expect("delete realm");

    let after = realm_keys(&h, &realm_id);
    assert!(
        after.is_empty(),
        "{} key(s) survived realm deletion: {after:?}",
        after.len()
    );
}
