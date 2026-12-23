use std::collections::BTreeSet;

use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    ClientCredentialsRequest, ClientTrustLevel, CreateRealmRequest, CreateUserRequest,
    DecidePermissionRequest, RealmConfig, RegisterClientRequest, Rfc8693Request, SessionContext,
    TokenIssuanceContext,
};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission, RoleId,
    Scope, ScopeSpec, Subject,
};
use hearth_test_support::common;

const MAIL: &str = "tool.mail.invoke";
const READ: &str = "tool.read.invoke";

struct Fx {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    exchanger: ClientId,
    exchanger_secret: String,
}

async fn fx() -> Fx {
    let h = common::TestHarness::server_with_agent_approval()
        .await
        .unwrap();
    let mut config = RealmConfig::default();
    config
        .tool_groups
        .insert("post".into(), vec!["mail".into(), "fax".into()]);
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("exch-{}", uuid::Uuid::new_v4()),
            config: Some(config),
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
                email: "u@example.com".into(),
                display_name: "U".into(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    let exchanger_secret = "exchanger-secret-0123456789".to_string();
    let exchanger = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "exchanger".into(),
                client_secret: Some(exchanger_secret.clone()),
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:token-exchange".into(),
                    "client_credentials".into(),
                ],
                trust_level: ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .unwrap()
        .client_id()
        .clone();
    let f = Fx {
        h,
        realm,
        user,
        exchanger,
        exchanger_secret,
    };
    let caller = f.role(&[MAIL, READ], &[]);
    f.assign(&f.role_to_user(caller));
    f
}

impl Fx {
    fn role(&self, permissions: &[&str], parents: &[RoleId]) -> RoleId {
        self.h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: format!("r-{}", uuid::Uuid::new_v4()),
                    permissions: permissions
                        .iter()
                        .map(|p| Permission::new(*p).unwrap())
                        .collect(),
                    parent_roles: parents.to_vec(),
                    ..CreateRoleRequest::default()
                },
            )
            .unwrap()
            .id
    }

    fn role_to_user(&self, role: RoleId) -> AssignRoleRequest {
        AssignRoleRequest {
            subject: Subject::User(self.user.clone()),
            role_id: role,
            scope: Scope::Realm,
            assigned_by: None,
        }
    }

    fn assign(&self, req: &AssignRoleRequest) {
        self.h.rbac().assign_role(&self.realm, req).unwrap();
    }

    fn group_deny(&self, deny: &str, nested: bool) {
        let member = GroupMember::User(self.user.clone());
        let mk = |member: &GroupMember| {
            let slug = format!("g-{}", uuid::Uuid::new_v4());
            let g = self
                .h
                .rbac()
                .create_group(
                    &self.realm,
                    &CreateGroupRequest {
                        name: slug.clone(),
                        slug,
                        description: None,
                    },
                )
                .unwrap()
                .id;
            self.h
                .rbac()
                .add_group_member(&self.realm, &g, member)
                .unwrap();
            g
        };
        let target = if nested {
            let inner = mk(&member);
            mk(&GroupMember::Group(inner))
        } else {
            mk(&member)
        };
        self.assign(&AssignRoleRequest {
            subject: Subject::Group(target),
            role_id: self.role(&[deny], &[]),
            scope: Scope::Realm,
            assigned_by: None,
        });
    }

    fn subject_token(&self) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .unwrap();
        self.h
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(self.exchanger.clone()),
                    granted_scopes: BTreeSet::from(["tools".to_string()]),
                    ..TokenIssuanceContext::default()
                },
            )
            .unwrap()
            .access_token()
            .to_string()
    }

    fn actor_token(&self) -> String {
        self.h
            .identity()
            .client_credentials_token(
                &self.realm,
                &ClientCredentialsRequest {
                    client_id: self.exchanger.clone(),
                    client_secret: Some(self.exchanger_secret.clone()),
                    scope: Some("tools".into()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .unwrap()
            .access_token()
            .to_string()
    }

    fn exchange(&self, subject: &str, with_actor: bool) -> String {
        let actor = with_actor.then(|| self.actor_token());
        self.h
            .identity()
            .rfc8693_token_exchange(
                &self.realm,
                &Rfc8693Request {
                    client_id: self.exchanger.clone(),
                    subject_token: subject.into(),
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                    actor_token: actor,
                    actor_token_type: with_actor
                        .then(|| "urn:ietf:params:oauth:token-type:jwt".to_string()),
                    requested_token_type: None,
                    scope: None,
                    resource: None,
                    audience: None,
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .unwrap()
            .access_token
    }

    fn perms(&self, token: &str) -> Vec<String> {
        self.h
            .identity()
            .validate_token(&self.realm, token)
            .unwrap()
            .permissions
            .clone()
    }

    fn decides(&self, token: &str, permission: &str) -> bool {
        self.h
            .identity()
            .decide_token_permission(
                &self.realm,
                &DecidePermissionRequest {
                    token: token.into(),
                    permission: permission.into(),
                    organization_id: None,
                    resource: None,
                },
            )
            .unwrap()
            .allowed
    }
}

#[tokio::test]
async fn a_denied_tool_does_not_survive_a_token_exchange() {
    for nested in [false, true] {
        for deny in ["tool.mail.deny", "toolgroup.post.deny"] {
            for with_actor in [false, true] {
                let f = fx().await;
                f.group_deny(deny, nested);
                let subject = f.subject_token();
                let exchanged = f.exchange(&subject, with_actor);
                let ctx = format!("nested={nested}, {deny}, with_actor={with_actor}");

                let perms = f.perms(&exchanged);
                assert!(
                    !perms.iter().any(|p| p == MAIL),
                    "exchanged token names the denied tool: {ctx}: {perms:?}"
                );
                assert!(
                    perms.iter().any(|p| p == deny),
                    "exchanged token dropped the deny: {ctx}: {perms:?}"
                );
                assert!(
                    !f.decides(&exchanged, MAIL),
                    "exchanged token's decision allows the denied tool: {ctx}"
                );
            }
        }
    }
}
