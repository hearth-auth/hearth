use hearth::core::{AgentId, RealmId, TokenSubject, UserId};
use hearth::identity::{
    ApprovalDecider, ApprovalRequest, CreateApprovalRequestInput, CreateUserRequest,
    IdentityEngine, TokenClaims, ToolCall,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, RbacEngine, Scope, Subject};

pub fn user_with(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm: &RealmId,
    permission: &str,
) -> UserId {
    let user = identity
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("{}@example.com", uuid::Uuid::new_v4()),
                display_name: "User".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    let role = rbac
        .create_role(
            realm,
            &CreateRoleRequest {
                name: format!("role-{}", uuid::Uuid::new_v4()),
                permissions: vec![Permission::new(permission).expect("permission")],
                ..CreateRoleRequest::default()
            },
        )
        .expect("role");
    rbac.assign_role(
        realm,
        &AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assignment");
    user
}

pub fn delegated_claims(
    realm: &RealmId,
    user: &UserId,
    agent: &AgentId,
    permission: &str,
) -> TokenClaims {
    serde_json::from_value(serde_json::json!({
        "sub": user.to_string(),
        "iss": "https://hearth.test",
        "aud": "hearth",
        "exp": i64::MAX / 2_000_000,
        "iat": 1,
        "sid": "none",
        "tid": realm.as_uuid().to_string(),
        "token_type": "access",
        "scope": permission,
        "permissions": [permission],
        "act": {"sub": TokenSubject::Agent(agent.clone()).to_string()},
    }))
    .expect("claims")
}

pub fn call(tool: &str) -> ToolCall {
    ToolCall {
        tool: tool.to_string(),
        action: "invoke".to_string(),
        parameters: serde_json::from_str("{}").expect("parameters"),
    }
}

pub fn ask(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm: &RealmId,
    agent: &AgentId,
    tool: &str,
) -> ApprovalRequest {
    let permission = format!("tool.{tool}.invoke_with_approval");
    let user = user_with(identity, rbac, realm, &permission);
    let claims = delegated_claims(realm, &user, agent, &permission);
    let input = CreateApprovalRequestInput {
        call: call(tool),
        context: None,
        expires_in_secs: None,
    };
    identity
        .create_approval_request(realm, &claims, &input)
        .expect("create approval request")
}

pub fn some_admin() -> ApprovalDecider {
    ApprovalDecider::AgentAdmin(UserId::generate())
}
