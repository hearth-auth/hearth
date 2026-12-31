use std::collections::{HashMap, HashSet};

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
    let kind = match action {
        "invoke" => ToolPermissionKind::Invoke,
        "invoke_with_approval" => ToolPermissionKind::InvokeWithApproval,
        "deny" => ToolPermissionKind::Deny,
        _ => return None,
    };
    Some((group_name.to_string(), kind))
}

fn tool_permission_kind(permission: &str) -> Option<ToolPermissionKind> {
    parse_tool_permission(permission)
        .or_else(|| parse_toolgroup_permission(permission))
        .map(|(_, kind)| kind)
}

pub fn is_tool_permission(permission: &str) -> bool {
    tool_permission_kind(permission).is_some()
}

pub fn is_tool_deny(permission: &str) -> bool {
    tool_permission_kind(permission) == Some(ToolPermissionKind::Deny)
}

pub fn remove_denied_tools<P: AsRef<str>>(permissions: &mut Vec<P>, groups: &ToolGroupMap) {
    let denied = |parse: fn(&str) -> Option<(String, ToolPermissionKind)>| -> HashSet<String> {
        permissions
            .iter()
            .filter_map(|p| parse(p.as_ref()))
            .filter(|(_, kind)| *kind == ToolPermissionKind::Deny)
            .map(|(name, _)| name)
            .collect()
    };
    let mut denied_tools = denied(parse_tool_permission);
    let denied_groups = denied(parse_toolgroup_permission);
    if denied_tools.is_empty() && denied_groups.is_empty() {
        return;
    }
    for group in &denied_groups {
        denied_tools.extend(groups.get(group).into_iter().flatten().cloned());
    }
    let granted = |parsed: Option<(String, ToolPermissionKind)>, denied: &HashSet<String>| {
        parsed
            .is_none_or(|(name, kind)| kind == ToolPermissionKind::Deny || !denied.contains(&name))
    };
    permissions.retain(|p| {
        granted(parse_tool_permission(p.as_ref()), &denied_tools)
            && granted(parse_toolgroup_permission(p.as_ref()), &denied_groups)
    });
}

pub fn tools_for_outside_app<P: AsRef<str>>(
    permissions: &[P],
    groups: &ToolGroupMap,
) -> Vec<String> {
    let covered = |permission: &str| -> Vec<String> {
        parse_tool_permission(permission).map_or_else(
            || {
                parse_toolgroup_permission(permission)
                    .and_then(|(group, _)| groups.get(&group).cloned())
                    .unwrap_or_default()
            },
            |(tool, _)| vec![tool],
        )
    };
    let tools = || {
        permissions
            .iter()
            .map(AsRef::as_ref)
            .filter(|p| is_tool_permission(p))
    };
    let granted: HashSet<String> = tools()
        .filter(|p| !is_tool_deny(p))
        .flat_map(covered)
        .collect();
    tools()
        .filter(|p| !is_tool_deny(p) || covered(p).iter().any(|tool| granted.contains(tool)))
        .map(ToString::to_string)
        .collect()
}

pub fn permissions_of_both(one: &[String], other: &[String], groups: &ToolGroupMap) -> Vec<String> {
    let mut both: Vec<String> = one
        .iter()
        .filter(|p| is_tool_deny(p) || other.contains(p))
        .cloned()
        .collect();
    for deny in other.iter().filter(|p| is_tool_deny(p)) {
        if !both.contains(deny) {
            both.push(deny.clone());
        }
    }
    remove_denied_tools(&mut both, groups);
    both
}

pub fn allows(permissions: &[String], asked: &str, groups: &ToolGroupMap) -> bool {
    match parse_tool_permission(asked) {
        Some((tool, ToolPermissionKind::Invoke)) => {
            evaluate_tool_access(permissions, &tool, groups) == ToolAccessDecision::Allow
        }
        _ => permissions.iter().any(|held| held == asked),
    }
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
            let Some(members) = groups.get(&group_name) else {
                continue;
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
    fn each_action_has_its_kind_and_a_part_that_is_missing_gives_none() {
        for (action, kind) in [
            ("invoke", Some(ToolPermissionKind::Invoke)),
            (
                "invoke_with_approval",
                Some(ToolPermissionKind::InvokeWithApproval),
            ),
            ("deny", Some(ToolPermissionKind::Deny)),
            ("read", None),
            ("", None),
        ] {
            let named = |name: &str| kind.map(|kind| (name.to_string(), kind));
            assert_eq!(
                parse_tool_permission(&format!("tool.a.b.{action}")),
                named("a.b")
            );
            assert_eq!(
                parse_toolgroup_permission(&format!("toolgroup.g.{action}")),
                named("g")
            );
        }
        for missing in ["", ".invoke", "invoke"] {
            assert_eq!(parse_tool_permission(&format!("tool.{missing}")), None);
            assert_eq!(
                parse_toolgroup_permission(&format!("toolgroup.{missing}")),
                None
            );
        }
    }

    #[test]
    fn a_group_that_asks_for_approval_never_weakens_a_direct_grant() {
        let groups = ToolGroupMap::from([("suite".to_string(), vec!["mail".to_string()])]);
        let decide = |held: &[&str]| {
            let held: Vec<String> = held.iter().map(ToString::to_string).collect();
            evaluate_tool_access(&held, "mail", &groups)
        };
        let ask = "toolgroup.suite.invoke_with_approval";
        assert_eq!(decide(&[ask]), ToolAccessDecision::RequireApproval);
        for direct in ["tool.mail.invoke", "toolgroup.suite.invoke"] {
            assert_eq!(decide(&[direct, ask]), ToolAccessDecision::Allow);
        }
    }

    #[test]
    fn an_invoke_is_allowed_through_a_group_and_not_against_a_deny() {
        let groups = ToolGroupMap::from([("suite".to_string(), vec!["mail".to_string()])]);
        let held = |held: &[&str], asked: &str| {
            let held: Vec<String> = held.iter().map(ToString::to_string).collect();
            allows(&held, asked, &groups)
        };
        assert!(held(&["toolgroup.suite.invoke"], "tool.mail.invoke"));
        assert!(!held(&["toolgroup.suite.invoke"], "tool.disk.invoke"));
        assert!(!held(
            &["tool.mail.invoke", "toolgroup.suite.deny"],
            "tool.mail.invoke"
        ));
        assert!(held(&["docs.read"], "docs.read"));
        assert!(!held(&["docs.read"], "docs.write"));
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
    fn what_both_sides_hold_keeps_the_denies_of_either_side() {
        let groups = ToolGroupMap::from([("post".to_string(), vec!["mail".to_string()])]);
        let list = |items: &[&str]| items.iter().map(ToString::to_string).collect::<Vec<_>>();
        let invoke = list(&["tool.mail.invoke", "tool.read.invoke"]);
        let deny = list(&[
            "tool.mail.invoke",
            "tool.read.invoke",
            "toolgroup.post.deny",
        ]);
        let left = list(&["tool.read.invoke", "toolgroup.post.deny"]);
        assert_eq!(permissions_of_both(&invoke, &deny, &groups), left);
        assert_eq!(permissions_of_both(&deny, &invoke, &groups), left);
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

    #[test]
    fn an_outside_app_sees_its_tools_and_only_the_denies_that_touch_them() {
        let groups = ToolGroupMap::from([
            (
                "post".to_string(),
                vec!["mail".to_string(), "fax".to_string()],
            ),
            ("bank".to_string(), vec!["pay".to_string()]),
            (
                "office".to_string(),
                vec!["fax".to_string(), "print".to_string()],
            ),
        ]);
        let shown = |held: &[&str]| tools_for_outside_app(held, &groups);
        assert_eq!(
            shown(&[
                "tool.read.invoke",
                "tool.pay.deny",
                "toolgroup.bank.deny",
                "docs.view",
                "hearth.admin",
            ]),
            ["tool.read.invoke"]
        );
        for deny in ["tool.fax.deny", "toolgroup.office.deny"] {
            let held = ["toolgroup.post.invoke", deny];
            assert_eq!(shown(&held), held);
            assert_eq!(
                evaluate_tool_access(&shown(&held), "fax", &groups),
                ToolAccessDecision::Deny
            );
        }
    }
}
