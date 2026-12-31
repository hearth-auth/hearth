use std::collections::BTreeSet;

use hearth::core::{ClientId, OrganizationId, RealmId, Timestamp, UserId};
use hearth::identity::claims_config::{ClaimMapping, ClaimProfile, ClaimSource};
use hearth::identity::{
    AccessTokenAuthorization, ClientTrustLevel, CreateOrganizationRequest, CreateRealmRequest,
    CreateUserRequest, DecidePermissionRequest, OperatorTokenIssuer, OrganizationRole,
    OrganizationStatus, RealmConfig, RegisterClientRequest, Rfc8693Request, SessionContext,
    TokenIntrospectionRequest, TokenIssuanceContext, UpdateOrganizationRequest,
};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember, Permission,
    RoleId, Scope, ScopeSpec, Subject, UserPermissionGrant,
};
use hearth_test_support::common;
use serde_json::{json, Value};

const MAIL: &str = "tool.mail.invoke";
const READ: &str = "tool.read.invoke";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    org: OrganizationId,
    api: ClientId,
    exchanger: ClientId,
}

fn realm_config() -> RealmConfig {
    let mut config = RealmConfig::default();
    config
        .tool_groups
        .insert("post".into(), vec!["mail".into(), "fax".into()]);
    config.claim_profile = Some(ClaimProfile {
        mappings: vec![ClaimMapping {
            claim: "user_permissions".into(),
            source: ClaimSource::EffectivePermissions,
            include_in_access_token: false,
            include_in_id_token: false,
            include_in_userinfo: true,
            first_party_only: false,
            required_scopes: None,
            allowed_clients: None,
        }],
        updated_at: None,
    });
    config
}

async fn fixture() -> Fixture {
    let h = common::TestHarness::server_with_agent_approval()
        .await
        .unwrap();
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("denies-{}", uuid::Uuid::new_v4()),
            config: Some(realm_config()),
        })
        .unwrap()
        .id()
        .clone();
    h.rbac()
        .reconcile_scopes(
            &realm,
            &[ScopeSpec {
                name: "tools".into(),
                permissions: Some(vec![MAIL.into(), READ.into()]),
            }],
        )
        .unwrap();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "user@example.com".into(),
                display_name: "User".into(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    let org = h
        .identity()
        .create_organization(
            &realm,
            &CreateOrganizationRequest {
                name: "Org".into(),
                slug: "org".into(),
                ..CreateOrganizationRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    h.identity()
        .add_member(&realm, &org, &user, OrganizationRole::Member)
        .unwrap();
    let client = |request: RegisterClientRequest| {
        h.identity()
            .register_client(&realm, &request)
            .unwrap()
            .client_id()
            .clone()
    };
    let api = client(RegisterClientRequest {
        client_name: "api".into(),
        grant_types: vec!["client_credentials".into()],
        client_secret: Some("api-secret-0123456789-abcdefgh".into()),
        access_token_authorization: AccessTokenAuthorization::Introspection,
        trust_level: ClientTrustLevel::FirstParty,
        ..RegisterClientRequest::default()
    });
    let exchanger = client(RegisterClientRequest {
        client_name: "exchanger".into(),
        redirect_uris: vec!["https://exchanger.example.com/cb".into()],
        client_secret: Some("exchanger-secret-0123456789".into()),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".into()],
        trust_level: ClientTrustLevel::FirstParty,
        ..RegisterClientRequest::default()
    });
    let f = Fixture {
        h,
        realm,
        user,
        org,
        api,
        exchanger,
    };
    let caller = f.role(&[MAIL, READ], &[]);
    f.assign(Subject::User(f.user.clone()), caller, Scope::Realm);
    f
}

impl Fixture {
    fn role(&self, permissions: &[&str], parent_roles: &[RoleId]) -> RoleId {
        let request = CreateRoleRequest {
            name: format!("role-{}", uuid::Uuid::new_v4()),
            permissions: permissions
                .iter()
                .map(|p| Permission::new(*p).unwrap())
                .collect(),
            parent_roles: parent_roles.to_vec(),
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        self.h.rbac().create_role(&self.realm, &request).unwrap().id
    }

    fn assign(&self, subject: Subject, role_id: RoleId, scope: Scope) {
        let request = AssignRoleRequest {
            subject,
            role_id,
            scope,
            assigned_by: None,
        };
        self.h.rbac().assign_role(&self.realm, &request).unwrap();
    }

    fn group_with(&self, member: &GroupMember) -> GroupId {
        let slug = format!("group-{}", uuid::Uuid::new_v4());
        let request = CreateGroupRequest {
            name: slug.clone(),
            slug,
            description: None,
        };
        let group = self
            .h
            .rbac()
            .create_group(&self.realm, &request)
            .unwrap()
            .id;
        self.h
            .rbac()
            .add_group_member(&self.realm, &group, member)
            .unwrap();
        group
    }

    fn deny(&self, way: &str, deny: &str) {
        let user = Subject::User(self.user.clone());
        let member = GroupMember::User(self.user.clone());
        match way {
            "role" => self.assign(user, self.role(&[deny], &[]), Scope::Realm),
            "parent role" => {
                let parent = self.role(&[deny], &[]);
                self.assign(user, self.role(&[], &[parent]), Scope::Realm);
            }
            "group" => {
                let group = self.group_with(&member);
                self.assign(Subject::Group(group), self.role(&[deny], &[]), Scope::Realm);
            }
            "nested group" => {
                let inner = self.group_with(&member);
                let outer = self.group_with(&GroupMember::Group(inner));
                self.assign(Subject::Group(outer), self.role(&[deny], &[]), Scope::Realm);
            }
            "extra permission" => {
                let grant = UserPermissionGrant {
                    realm_id: self.realm.clone(),
                    user_id: self.user.clone(),
                    permission: Permission::new(deny).unwrap(),
                    scope: Scope::Realm,
                    granted_at: Timestamp::from_micros(1),
                    granted_by: None,
                };
                self.h
                    .rbac()
                    .grant_user_permission(&self.realm, &grant)
                    .unwrap();
            }
            "undeclared permission" => {
                let declared = [MAIL, READ].map(String::from);
                let rbac = self.h.rbac();
                rbac.reconcile_permissions(&self.realm, &[deny.to_string()])
                    .unwrap();
                self.assign(user, self.role(&[deny], &[]), Scope::Realm);
                rbac.archive_removed_permissions(&self.realm, &declared.into())
                    .unwrap();
            }
            _ => {
                let scope = Scope::Org {
                    org_id: self.org.clone(),
                };
                self.assign(user, self.role(&[deny], &[]), scope);
            }
        }
    }

    fn token(&self) -> String {
        self.token_for(&TokenIssuanceContext {
            granted_scopes: BTreeSet::from(["tools".to_string()]),
            oid: Some(self.org.to_string()),
            ..TokenIssuanceContext::default()
        })
    }

    fn token_for(&self, context: &TokenIssuanceContext) -> String {
        let identity = self.h.identity();
        let session = identity
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .unwrap();
        let context = TokenIssuanceContext {
            client_id: Some(self.exchanger.clone()),
            ..context.clone()
        };
        identity
            .issue_tokens_with_context(&self.realm, &self.user, session.id(), &context)
            .unwrap()
            .access_token()
            .to_string()
    }

    fn exchanged(&self, subject_token: &str) -> String {
        let request = Rfc8693Request {
            client_id: self.exchanger.clone(),
            subject_token: subject_token.into(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: None,
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        };
        self.h
            .identity()
            .rfc8693_token_exchange(&self.realm, &request)
            .unwrap()
            .access_token
    }

    fn in_token(&self, token: &str) -> Vec<String> {
        let claims = self.h.identity().validate_token(&self.realm, token);
        claims.unwrap().permissions.clone()
    }

    fn decides(&self, token: &str, permission: &str) -> bool {
        let request = DecidePermissionRequest {
            token: token.into(),
            permission: permission.into(),
            organization_id: None,
            resource: None,
        };
        self.h
            .identity()
            .decide_token_permission(&self.realm, &request)
            .unwrap()
            .allowed
    }

    fn introspected(&self, token: &str) -> Vec<String> {
        let request = TokenIntrospectionRequest {
            token: token.into(),
            token_type_hint: None,
            introspecting_client_id: Some(self.api.clone()),
        };
        self.h
            .identity()
            .introspect_token(&self.realm, &request)
            .unwrap()
            .permissions
    }

    async fn own_permissions(&self, token: &str, query: &str) -> Vec<String> {
        self.permissions_at(token, &format!("/v1/me/permissions{query}"))
            .await
    }

    async fn permissions_at(&self, token: &str, path: &str) -> Vec<String> {
        let url = format!("{}{path}", self.h.base_url().unwrap());
        let response = reqwest::Client::new()
            .get(url)
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        serde_json::from_value(body["permissions"].clone()).unwrap()
    }

    async fn calls(&self, token: &str, tool: &str) -> bool {
        let response = self.call(token, tool).await;
        let status = response.status();
        if status == 403 {
            let body: serde_json::Value = response.json().await.unwrap();
            let hint = body["error_description"].as_str().unwrap_or_default();
            assert!(
                body["error"] != "tool_access_denied"
                    || hint.contains(&format!("tool.{tool}.invoke")),
                "{body}"
            );
        }
        assert!(status == 200 || status == 403, "{status}");
        status == 200
    }

    async fn call(&self, token: &str, tool: &str) -> reqwest::Response {
        let url = format!("{}/v1/tools/invoke", self.h.base_url().unwrap());
        reqwest::Client::new()
            .post(url)
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .json(&json!({"tool": tool}))
            .send()
            .await
            .unwrap()
    }

    fn userinfo(&self, token: &str) -> Vec<String> {
        let info = self.h.identity().userinfo(&self.realm, token).unwrap();
        info.custom.texts("user_permissions")
    }

    async fn answers(&self, token: &str) -> [(&'static str, Vec<String>); 5] {
        [
            ("token", self.in_token(token)),
            ("introspection", self.introspected(token)),
            ("userinfo", self.userinfo(token)),
            ("own permissions", self.own_permissions(token, "").await),
            (
                "own permissions of a scope",
                self.own_permissions(token, "?scope=tools").await,
            ),
        ]
    }
}

#[tokio::test]
async fn a_tool_that_nothing_denies_is_allowed_everywhere() {
    let f = fixture().await;
    let token = f.token();
    for (place, permissions) in f.answers(&token).await {
        assert_eq!(permissions, [MAIL, READ], "{place}");
    }
    assert!(f.decides(&token, MAIL));
    assert!(f.calls(&token, "mail").await);
}

#[tokio::test]
async fn a_deny_holds_everywhere_however_the_user_got_it() {
    for way in [
        "role",
        "parent role",
        "group",
        "nested group",
        "extra permission",
        "undeclared permission",
        "organization",
    ] {
        for deny in ["tool.mail.deny", "toolgroup.post.deny"] {
            let f = fixture().await;
            f.deny(way, deny);
            let token = f.token();
            for (place, permissions) in f.answers(&token).await {
                let context = format!("{way}, {deny}, {place}: {permissions:?}");
                assert!(!permissions.iter().any(|p| p == MAIL), "{context}");
                assert!(permissions.iter().any(|p| p == deny), "{context}");
                assert!(permissions.iter().any(|p| p == READ), "{context}");
            }
            assert!(!f.decides(&token, MAIL), "{way}, {deny}");
            assert!(f.decides(&token, READ), "{way}, {deny}");
            assert!(!f.calls(&token, "mail").await, "{way}, {deny}");
            assert!(f.calls(&token, "read").await, "{way}, {deny}");

            let exchanged = f.exchanged(&token);
            for (place, permissions) in [
                ("exchanged token", f.in_token(&exchanged)),
                ("introspection", f.introspected(&exchanged)),
            ] {
                let mut left = permissions;
                left.sort();
                let mut expected = [deny, READ];
                expected.sort_unstable();
                assert_eq!(left, expected, "{way}, {place}");
            }
        }
    }
}

#[tokio::test]
async fn a_deny_of_an_organization_outlives_its_suspension() {
    for deny in ["tool.mail.deny", "toolgroup.post.deny"] {
        let f = fixture().await;
        f.deny("organization", deny);
        let token = f.token();
        let suspend = UpdateOrganizationRequest {
            status: Some(OrganizationStatus::Suspended),
            ..UpdateOrganizationRequest::default()
        };
        f.h.identity()
            .update_organization(&f.realm, &f.org, &suspend)
            .unwrap();
        assert!(!f.decides(&token, MAIL), "{deny}");
        assert!(f.decides(&token, READ), "{deny}");
        assert!(!f.calls(&token, "mail").await, "{deny}");
        assert!(f.calls(&token, "read").await, "{deny}");
        for (place, permissions) in f.answers(&token).await {
            assert!(!permissions.iter().any(|p| p == MAIL), "{deny}, {place}");
            assert!(permissions.iter().any(|p| p == deny), "{deny}, {place}");
        }
    }
}

#[tokio::test]
async fn a_deny_added_later_reaches_the_places_that_answer_live() {
    let f = fixture().await;
    let token = f.token();
    f.deny("role", "toolgroup.post.deny");
    assert!(!f.decides(&token, MAIL));
    assert_eq!(f.introspected(&token), [READ, "toolgroup.post.deny"]);
    assert!(!f.calls(&token, "mail").await);
    assert!(f.calls(&token, "read").await);
}

#[tokio::test]
async fn a_tool_call_needs_the_permission_in_the_token_and_now() {
    let f = fixture().await;
    let old = f.token_for(&TokenIssuanceContext::default());
    let fax = f.role(&["tool.fax.invoke"], &[]);
    f.assign(Subject::User(f.user.clone()), fax, Scope::Realm);
    assert!(!f.calls(&old, "fax").await, "not in the token");
    assert!(f.calls(&old, "mail").await, "control");
    let rbac = f.h.rbac();
    for held in rbac.list_user_assignments(&f.realm, &f.user).unwrap() {
        rbac.unassign_role(&f.realm, &held.id).unwrap();
    }
    assert!(!f.calls(&old, "mail").await, "no longer held");
}

#[tokio::test]
async fn the_admin_view_of_a_user_applies_denies() {
    for deny in ["tool.mail.deny", "toolgroup.post.deny"] {
        let f = fixture().await;
        f.deny("role", deny);
        f.h.rbac().seed_realm(&f.realm).unwrap();
        let role =
            f.h.rbac()
                .get_role_by_name(&f.realm, "realm.admin")
                .unwrap();
        let admin = role.unwrap().id;
        let path = format!("/admin/users/{}/effective-permissions", f.user.as_uuid());
        f.assign(Subject::User(f.user.clone()), admin, Scope::Realm);
        let permissions = f
            .permissions_at(&f.token_for(&TokenIssuanceContext::default()), &path)
            .await;
        assert!(!permissions.iter().any(|p| p == MAIL), "{permissions:?}");
        assert!(permissions.iter().any(|p| p == deny), "{permissions:?}");
        assert!(permissions.iter().any(|p| p == READ), "{permissions:?}");
    }
}

#[tokio::test]
async fn denies_do_not_use_up_the_permissions_of_a_token() {
    let f = fixture().await;
    let denies: Vec<String> = (0..120).map(|i| format!("tool.t{i}.deny")).collect();
    let denies: Vec<&str> = denies.iter().map(String::as_str).collect();
    let role = f.role(&denies, &[]);
    f.assign(Subject::User(f.user.clone()), role, Scope::Realm);
    assert_eq!(f.in_token(&f.token()).len(), 122);
}

#[tokio::test]
async fn an_operator_token_does_not_list_a_denied_tool() {
    let h = common::TestHarness::in_process().await.unwrap();
    let system = RealmId::new(uuid::Uuid::nil());
    h.rbac().seed_realm(&system).unwrap();
    let operator = h
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: "ops@example.com".into(),
            display_name: "Operator".into(),
            ..CreateUserRequest::default()
        })
        .unwrap();
    let assign = |role_id: RoleId| {
        let request = AssignRoleRequest {
            subject: Subject::User(operator.id().clone()),
            role_id,
            scope: Scope::Realm,
            assigned_by: None,
        };
        h.rbac().assign_role(&system, &request).unwrap();
    };
    let role = |permission: &str| {
        let request = CreateRoleRequest {
            name: format!("role-{}", uuid::Uuid::new_v4()),
            permissions: vec![Permission::new(permission).unwrap()],
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        h.rbac().create_role(&system, &request).unwrap().id
    };
    let in_token = || {
        let token = h
            .identity()
            .issue_operator_token(
                operator.id(),
                std::time::Duration::from_secs(900),
                &OperatorTokenIssuer::HostCli,
            )
            .unwrap();
        let claims = h.identity().validate_token(&system, token.access_token());
        claims.unwrap().permissions.contains(&MAIL.to_string())
    };
    let admin = h.rbac().get_role_by_name(&system, "realm.admin").unwrap();
    assign(admin.unwrap().id);
    assign(role(MAIL));
    assert!(in_token(), "control");
    assign(role("tool.mail.deny"));
    assert!(!in_token());
}

#[tokio::test]
async fn the_general_question_and_the_tool_endpoint_give_the_same_answer() {
    for (held, allowed) in [
        (&["tool.fax.invoke"][..], true),
        (&["toolgroup.post.invoke"], true),
        (&["tool.fax.invoke_with_approval"], false),
        (&["toolgroup.post.invoke_with_approval"], false),
        (&["toolgroup.post.invoke", "tool.fax.deny"], false),
        (&["tool.fax.invoke", "toolgroup.post.deny"], false),
        (&["toolgroup.post.invoke", "toolgroup.post.deny"], false),
        (&["toolgroup.other.invoke"], false),
    ] {
        let f = fixture().await;
        for permission in held {
            let role = f.role(&[permission], &[]);
            f.assign(Subject::User(f.user.clone()), role, Scope::Realm);
        }
        let token = f.token_for(&TokenIssuanceContext::default());
        assert_eq!(f.decides(&token, "tool.fax.invoke"), allowed, "{held:?}");
        assert_eq!(f.calls(&token, "fax").await, allowed, "{held:?}");
    }
}
