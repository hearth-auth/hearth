use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolPermissionKind {
    Invoke,
    InvokeWithApproval,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolAccessDecision {
    Allow,
    RequireApproval,
    Deny,
}

pub type ToolGroupMap = HashMap<String, Vec<String>>;

pub fn parse_tool_permission(perm: &str) -> Option<(String, ToolPermissionKind)> {
    let rest = perm.strip_prefix("tool.")?;
    let dot = rest.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let tool_name = &rest[..dot];
    let action = &rest[dot + 1..];
    if tool_name.is_empty() || action.is_empty() {
        return None;
    }
    let kind = match action {
        "invoke" => ToolPermissionKind::Invoke,
        "invoke_with_approval" => ToolPermissionKind::InvokeWithApproval,
        "deny" => ToolPermissionKind::Deny,
        _ => return None,
    };
    Some((tool_name.to_string(), kind))
}

pub fn parse_toolgroup_permission(perm: &str) -> Option<(String, ToolPermissionKind)> {
    let rest = perm.strip_prefix("toolgroup.")?;
    let dot = rest.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let group_name = &rest[..dot];
    let action = &rest[dot + 1..];
    if group_name.is_empty() || action.is_empty() {
        return None;
    }
    let kind = match action {
        "invoke" => ToolPermissionKind::Invoke,
        "invoke_with_approval" => ToolPermissionKind::InvokeWithApproval,
        "deny" => ToolPermissionKind::Deny,
        _ => return None,
    };
    Some((group_name.to_string(), kind))
}

pub fn evaluate_tool_access(
    permissions: &[String],
    tool_name: &str,
    groups: &ToolGroupMap,
) -> ToolAccessDecision {
    let mut best = ToolAccessDecision::Deny;
    let mut has_any = false;

    for perm in permissions {
        if let Some((perm_tool, kind)) = parse_tool_permission(perm) {
            if perm_tool != tool_name {
                continue;
            }
            has_any = true;
            match kind {
                ToolPermissionKind::Deny => {
                    return ToolAccessDecision::Deny;
                }
                ToolPermissionKind::Invoke => {
                    best = ToolAccessDecision::Allow;
                }
                ToolPermissionKind::InvokeWithApproval => {
                    if best != ToolAccessDecision::Allow {
                        best = ToolAccessDecision::RequireApproval;
                    }
                }
            }
        }
    }

    for perm in permissions {
        if let Some((group_name, kind)) = parse_toolgroup_permission(perm) {
            let members = match groups.get(&group_name) {
                Some(m) => m,
                None => continue,
            };
            if !members.iter().any(|m| m == tool_name) {
                continue;
            }
            has_any = true;
            match kind {
                ToolPermissionKind::Deny => {
                    return ToolAccessDecision::Deny;
                }
                ToolPermissionKind::Invoke => {
                    best = ToolAccessDecision::Allow;
                }
                ToolPermissionKind::InvokeWithApproval => {
                    if best != ToolAccessDecision::Allow {
                        best = ToolAccessDecision::RequireApproval;
                    }
                }
            }
        }
    }

    if has_any {
        best
    } else {
        ToolAccessDecision::Deny
    }
}

#[allow(dead_code)]
pub fn extract_tool_scopes(scope: &str) -> String {
    scope
        .split_whitespace()
        .filter(|s| s.starts_with("tool.") || s.starts_with("toolgroup."))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_invoke() {
        let (name, kind) = parse_tool_permission("tool.send_email.invoke").expect("should parse");
        assert_eq!(name, "send_email");
        assert_eq!(kind, ToolPermissionKind::Invoke);
    }

    #[test]
    fn parse_invoke_with_approval() {
        let (name, kind) =
            parse_tool_permission("tool.delete_file.invoke_with_approval").expect("should parse");
        assert_eq!(name, "delete_file");
        assert_eq!(kind, ToolPermissionKind::InvokeWithApproval);
    }

    #[test]
    fn parse_deny() {
        let (name, kind) = parse_tool_permission("tool.dangerous.deny").expect("should parse");
        assert_eq!(name, "dangerous");
        assert_eq!(kind, ToolPermissionKind::Deny);
    }

    #[test]
    fn parse_rejects_unknown_action() {
        assert!(parse_tool_permission("tool.foo.read").is_none());
    }

    #[test]
    fn parse_rejects_non_tool_prefix() {
        assert!(parse_tool_permission("openid").is_none());
        assert!(parse_tool_permission("toolgroup.g.invoke").is_none());
    }

    #[test]
    fn parse_toolgroup_invoke() {
        let (g, k) =
            parse_toolgroup_permission("toolgroup.email_suite.invoke").expect("should parse");
        assert_eq!(g, "email_suite");
        assert_eq!(k, ToolPermissionKind::Invoke);
    }

    #[test]
    fn deny_wins_property() {
        let tools = ["send_email", "delete_file", "search_db"];
        for tool in tools {
            let perms = vec![
                format!("tool.{tool}.invoke"),
                format!("tool.{tool}.deny"),
                format!("tool.{tool}.invoke_with_approval"),
            ];
            let d = evaluate_tool_access(&perms, tool, &ToolGroupMap::default());
            assert_eq!(d, ToolAccessDecision::Deny, "deny must win for {tool}");
        }
    }

    #[test]
    fn group_deny_wins() {
        let mut groups = ToolGroupMap::default();
        groups.insert("suite".to_string(), vec!["tool_a".to_string()]);
        let perms = vec![
            "tool.tool_a.invoke".to_string(),
            "toolgroup.suite.deny".to_string(),
        ];
        let d = evaluate_tool_access(&perms, "tool_a", &groups);
        assert_eq!(d, ToolAccessDecision::Deny);
    }
}
