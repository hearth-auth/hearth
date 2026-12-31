use crate::core::RealmId;
use crate::core::Timestamp;
use crate::identity::{
    ApprovalRequest, ApprovalRequestStatus, IdentityError, IdentityFacade, ToolCaller,
};

use super::{format_ts, format_ts_iso, format_ts_relative};

const SHOWN_CHARS: usize = 300;

pub struct ParameterRow {
    pub name: String,
    pub value: String,
    pub cut: Option<CutValue>,
}

pub struct CutValue {
    pub start: String,
    pub hidden_chars: usize,
}

pub struct ApprovalDetail {
    pub request_id: String,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub agent_href: Option<String>,
    pub user_id: Option<String>,
    pub user_email: Option<String>,
    pub tool: String,
    pub action: String,
    pub parameters: Vec<ParameterRow>,
    pub context: Option<String>,
    pub delegation_chain: Vec<String>,
    pub status: &'static str,
    pub status_badge_class: &'static str,
    pub requested_display: String,
    pub requested_iso: String,
    pub requested_ago: String,
    pub expires_display: String,
    pub expires_iso: String,
    pub is_pending: bool,
    pub resolved_display: Option<String>,
    pub resolved_iso: Option<String>,
    pub decided_by: Option<String>,
    pub denial_reason: Option<String>,
}

pub fn status_label(s: ApprovalRequestStatus) -> &'static str {
    match s {
        ApprovalRequestStatus::Pending => "pending",
        ApprovalRequestStatus::Approved => "approved",
        ApprovalRequestStatus::Denied => "denied",
        ApprovalRequestStatus::Expired => "expired",
    }
}

pub fn status_badge_class(s: ApprovalRequestStatus) -> &'static str {
    match s {
        ApprovalRequestStatus::Pending => "bg-warning/[0.12] text-warning-fg",
        ApprovalRequestStatus::Approved => "bg-success/[0.12] text-success-fg",
        ApprovalRequestStatus::Denied => "bg-danger/[0.12] text-danger-fg",
        ApprovalRequestStatus::Expired => "ring-1 ring-divider-subtle text-ht-content-muted",
    }
}

fn is_invisible(c: char) -> bool {
    (c.is_whitespace() && c != ' ')
        || c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_invisible(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

fn parameter_row(name: &str, value: String) -> ParameterRow {
    let chars = value.chars().count();
    let cut = (chars > SHOWN_CHARS).then(|| CutValue {
        start: value.chars().take(SHOWN_CHARS).collect(),
        hidden_chars: chars - SHOWN_CHARS,
    });
    ParameterRow {
        name: visible(name),
        value,
        cut,
    }
}

pub async fn caller_name(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    req: &ApprovalRequest,
) -> Result<Option<String>, IdentityError> {
    Ok(match req.asked_by() {
        ToolCaller::Agent(id) => identity
            .get_agent(realm_id, &id)
            .await?
            .map(|agent| visible(agent.display_name())),
        ToolCaller::App(id) => identity
            .get_client(realm_id, &id)
            .await?
            .map(|client| visible(client.client_name())),
    })
}

pub fn caller_id(req: &ApprovalRequest) -> String {
    match req.asked_by() {
        ToolCaller::Agent(id) => id.to_string(),
        ToolCaller::App(id) => id.as_uuid().to_string(),
    }
}

pub fn detail(req: &ApprovalRequest, agent_name: Option<String>, now: Timestamp) -> ApprovalDetail {
    ApprovalDetail {
        request_id: req.request_id.clone(),
        agent_id: caller_id(req),
        agent_name,
        agent_href: None,
        user_id: req.user_id.as_ref().map(ToString::to_string),
        user_email: None,
        tool: visible(&req.tool),
        action: visible(&req.action),
        parameters: req
            .parameters
            .iter()
            .map(|(name, value)| parameter_row(name, visible(&value.to_string())))
            .collect(),
        context: req.context.as_deref().map(visible),
        delegation_chain: req.delegation_chain.clone(),
        status: status_label(req.status),
        status_badge_class: status_badge_class(req.status),
        requested_display: format_ts(req.requested_at),
        requested_iso: format_ts_iso(req.requested_at),
        requested_ago: format_ts_relative(req.requested_at, now),
        expires_display: format_ts(req.expires_at),
        expires_iso: format_ts_iso(req.expires_at),
        is_pending: req.status == ApprovalRequestStatus::Pending,
        resolved_display: req.resolved_at.map(format_ts),
        resolved_iso: req.resolved_at.map(format_ts_iso),
        decided_by: req.decided_by.as_ref().map(ToString::to_string),
        denial_reason: req.denial_reason.as_deref().map(visible),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hidden_character_is_shown_as_an_escape() {
        assert_eq!(
            visible("a\u{202e}b\u{200b}c\u{a0}\n"),
            "a\\u{202e}b\\u{200b}c\\u{a0}\\u{a}"
        );
        assert_eq!(visible("Grüße, 東京 1"), "Grüße, 東京 1");
    }

    #[test]
    fn a_long_value_says_how_much_is_hidden() {
        assert!(parameter_row("a", "x".repeat(SHOWN_CHARS)).cut.is_none());
        let row = parameter_row("a", "é".repeat(SHOWN_CHARS + 7));
        let cut = row.cut.unwrap();
        assert_eq!(cut.hidden_chars, 7);
        assert_eq!(cut.start.chars().count(), SHOWN_CHARS);
        assert_eq!(row.value.chars().count(), SHOWN_CHARS + 7);
    }
}
