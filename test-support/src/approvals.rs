use hearth::core::{AgentId, RealmId, ResourceServerId, TokenSubject, UserId};
use hearth::identity::{
    ApprovalDecider, ApprovalRequest, CreateApprovalRequestInput, CreateUserRequest,
    IdentityEngine, RegisterProtectedResourceRequest, TokenClaims, ToolCall,
};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, ProtectedResource, RbacEngine, Scope,
    ScopeBundle, ScopeSpec, Subject,
};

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

pub fn declare_server(
    identity: &dyn IdentityEngine,
    rbac: &dyn RbacEngine,
    realm: &RealmId,
    (uri, scope): (&str, &str),
    permissions: &[&str],
) -> ResourceServerId {
    let permissions: Vec<_> = permissions
        .iter()
        .map(|p| Permission::new(*p).expect("permission"))
        .collect();
    let mut specs: Vec<_> = rbac
        .export_all_scopes(realm)
        .expect("export scopes")
        .into_iter()
        .map(|s| ScopeSpec {
            name: s.name,
            permissions: s
                .permissions
                .map(|list| list.iter().map(|p| p.as_str().to_string()).collect()),
        })
        .collect();
    specs.push(ScopeSpec {
        name: scope.to_string(),
        permissions: Some(permissions.iter().map(|p| p.as_str().to_string()).collect()),
    });
    rbac.reconcile_scopes(realm, &specs).expect("realm scope");
    let server = ProtectedResource {
        resource_uri: uri.to_string(),
        display_name: uri.to_string(),
        scopes: vec![ScopeBundle {
            name: scope.to_string(),
            display_name: scope.to_string(),
            description: None,
            permissions,
        }],
    };
    rbac.reconcile_protected_resources(realm, &[server])
        .expect("server scopes");
    let request = RegisterProtectedResourceRequest {
        resource_uri: uri.to_string(),
        display_name: uri.to_string(),
        scopes: vec![scope.to_string()],
        required_claims: Vec::new(),
        introspection_client_id: None,
    };
    identity
        .register_protected_resource(realm, &request)
        .expect("server")
        .id
}
