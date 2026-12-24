use super::user_write_races::Fixture;
use super::*;

use crate::audit::Actor;
use crate::core::{ClientId, OrganizationId, Uri};
use crate::identity::types::{ConsentGrant, ConsentKey, ConsentSurface};
use crate::identity::{
    AgentOwner, ApprovalRequestStatus, CreateAgentRequest, CreateInvitationRequest,
    CreateOrganizationRequest, CreateWebhookRequest, OrganizationRole,
    RegisterProtectedResourceRequest, UpdateProtectedResourceRequest, UpdateWebhookRequest,
};

fn client(f: &Fixture) -> ClientId {
    register_test_client(&f.engine, &f.realm)
        .client_id()
        .clone()
}

#[test]
fn a_webhook_deleted_during_a_change_stays_deleted() {
    let f = Fixture::new();
    let webhook = CreateWebhookRequest {
        url: "https://hook.example.com".to_string(),
        secret: None,
        events: vec!["user_created".to_string()],
        enabled: true,
    };
    let id = f.engine.create_webhook(&f.realm, &webhook).expect("create");
    let id = id.id().clone();
    let target = id.clone();
    f.after_reading(keys::encode_webhook_id(&id), move |engine, realm| {
        engine.delete_webhook(realm, &target).expect("delete");
    });

    let change = UpdateWebhookRequest {
        url: "https://other.example.com".to_string(),
        secret: None,
        events: webhook.events,
        enabled: true,
    };
    let changed = f.engine.update_webhook(&f.realm, &id, &change);

    f.assert_hook_ran();
    assert!(matches!(changed, Err(IdentityError::WebhookNotFound)));
    let stored = f.engine.get_webhook(&f.realm, &id).expect("read");
    assert!(stored.is_none());
}

#[test]
fn a_protected_resource_narrowed_during_another_change_stays_narrowed() {
    let f = Fixture::new();
    let resource = RegisterProtectedResourceRequest {
        resource_uri: "https://mcp.example.com/".to_string(),
        display_name: "MCP".to_string(),
        scopes: vec!["docs:read".to_string(), "docs:write".to_string()],
        required_claims: Vec::new(),
        introspection_client_id: None,
    };
    let resource = f.engine.register_protected_resource(&f.realm, &resource);
    let id = resource.expect("register").id;
    let target = id.clone();
    f.after_reading(
        keys::encode_resource_server_id(&id),
        move |engine, realm| {
            let narrow = UpdateProtectedResourceRequest {
                scopes: Some(vec!["docs:read".to_string()]),
                ..UpdateProtectedResourceRequest::default()
            };
            engine
                .update_protected_resource(realm, &target, &narrow)
                .expect("narrow");
        },
    );

    let rename = UpdateProtectedResourceRequest {
        display_name: Some("Renamed".to_string()),
        ..UpdateProtectedResourceRequest::default()
    };
    let changed = f
        .engine
        .update_protected_resource(&f.realm, &id, &rename)
        .expect("rename");

    f.assert_hook_ran();
    assert_eq!(changed.display_name, "Renamed");
    assert_eq!(changed.scopes, ["docs:read"]);
    let stored = f.engine.get_protected_resource(&f.realm, &id);
    let stored = stored.expect("read").expect("resource");
    assert_eq!(stored.scopes, ["docs:read"]);
}

#[test]
fn a_consent_revoked_during_a_new_one_does_not_come_back() {
    let f = Fixture::new();
    let user = f.create("someone@example.com").expect("user").id().clone();
    let client_id = client(&f);
    let grant = |scope: &str| ConsentGrant {
        key: ConsentKey {
            user_id: user.clone(),
            client_id: client_id.clone(),
            org_id: None,
            resource: None::<Uri>,
        },
        scopes: vec![scope.to_string()],
        via: ConsentSurface::Web,
    };
    let first = grant("email");
    f.engine.grant_consent(&f.realm, &first).expect("first");
    let (whose, which) = (user.clone(), client_id.clone());
    f.after_reading(
        keys::encode_consent_key(&first.key),
        move |engine, realm| {
            engine
                .revoke_consent(realm, &whose, &which, &Actor::System)
                .expect("revoke");
        },
    );

    f.engine
        .grant_consent(&f.realm, &grant("profile"))
        .expect("second");

    f.assert_hook_ran();
    let held = f.engine.get_consent(&f.realm, &first.key).expect("read");
    assert_eq!(held.expect("consent").granted_scopes, ["profile"]);
}

#[test]
fn two_new_generations_at_once_both_count() {
    let f = Fixture::new();
    let user = f.create("someone@example.com").expect("user").id().clone();
    let before = f.engine.ra_generation(&f.realm, &user).expect("read");
    let other_node = Arc::clone(&f.storage);
    let realm = f.realm.clone();
    let row = keys::encode_ra_generation(&user);
    f.storage.on_reading(row.clone(), move || {
        other_node
            .put(&realm, &row, &(before + 1).to_le_bytes())
            .expect("bump on the other node");
    });

    f.engine
        .bump_ra_generation(&f.realm, &user)
        .expect("bump here");

    f.assert_hook_ran();
    let after = f.engine.ra_generation(&f.realm, &user).expect("read");
    assert_eq!(after, before + 2);
}

fn organization(f: &Fixture) -> OrganizationId {
    let request = CreateOrganizationRequest {
        name: "Org".to_string(),
        slug: "org".to_string(),
        ..CreateOrganizationRequest::default()
    };
    let organization = f.engine.create_organization(&f.realm, &request);
    organization.expect("organization").id().clone()
}

#[test]
fn two_invitations_at_once_for_one_address_leave_one() {
    let f = Fixture::new();
    let request = CreateInvitationRequest {
        org_id: organization(&f),
        email: "guest@example.com".to_string(),
        role: OrganizationRole::Member,
        invited_by: UserId::generate(),
    };
    let same = request.clone();
    let row = keys::encode_invitation_org_email(&request.org_id, &request.email);
    f.after_reading(row, move |engine, realm| {
        engine.create_invitation(realm, &same).expect("first");
    });

    let second = f.engine.create_invitation(&f.realm, &request);

    f.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::DuplicateInvitation)));
    let open = f
        .engine
        .list_invitations(&f.realm, &request.org_id, None, 10);
    assert_eq!(open.expect("list").items.len(), 1);
}

#[test]
fn an_invitation_that_could_not_be_withdrawn_can_be_withdrawn_again() {
    let f = Fixture::new();
    let request = CreateInvitationRequest {
        org_id: organization(&f),
        email: "guest@example.com".to_string(),
        role: OrganizationRole::Member,
        invited_by: UserId::generate(),
    };
    let (invitation, _) = f
        .engine
        .create_invitation(&f.realm, &request)
        .expect("invite");
    f.refuse_next_write_of(keys::encode_invitation_id(invitation.id()));

    let refused = f.engine.revoke_invitation(&f.realm, invitation.id());
    f.assert_write_was_refused();
    assert!(matches!(refused, Err(IdentityError::Storage(_))));

    f.engine
        .revoke_invitation(&f.realm, invitation.id())
        .expect("withdraw again");
    f.engine
        .create_invitation(&f.realm, &request)
        .expect("invite again");
}

#[test]
fn an_approval_that_could_not_be_stored_can_be_given_again() {
    let f = Fixture::new();
    let owner = f.create("owner@example.com").expect("user").id().clone();
    let agent = CreateAgentRequest {
        display_name: "agent".to_string(),
        description: None,
        owner: AgentOwner::User(owner),
        capabilities: vec![],
        max_delegation_depth: 1,
        endpoint_url: None,
    };
    let agent = f
        .engine
        .create_agent(&f.realm, &agent, None)
        .expect("agent");
    let id = ask_for_approval(&f.engine, &f.realm, agent.id(), None);
    f.refuse_next_write_of(keys::encode_approval_request_id(&id));

    let decide = || {
        f.engine
            .approve_approval_request(&f.realm, &id, &some_agent_admin(), None)
    };
    let refused = decide();
    f.assert_write_was_refused();
    assert!(matches!(refused, Err(IdentityError::Storage(_))));

    let approved = decide().expect("approve again");
    assert_eq!(approved.status, ApprovalRequestStatus::Approved);
}
