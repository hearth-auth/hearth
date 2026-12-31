use std::collections::BTreeSet;

use hearth::audit::AuditAction;

const GUIDE: &str = include_str!("../docs/guides/auditing.md");
const WEBHOOKS: &str = include_str!("../docs/guides/webhooks.mdx");

const NEVER_WRITTEN: [&str; 14] = [
    "saml_idp_authn_request_received",
    "saml_idp_response_issued",
    "saml_idp_initiated_sso",
    "saml_slo_requested",
    "saml_slo_completed",
    "tuple_written",
    "tuple_deleted",
    "consent_revoked",
    "authz_code_issued",
    "client_consent_granted",
    "agent_credential_created",
    "agent_credential_revoked",
    "spiffe_id_mapped",
    "spiffe_auth_success",
];

#[test]
fn the_guides_name_the_audit_events_that_exist() {
    let known: BTreeSet<&str> = AuditAction::all().iter().map(AuditAction::as_str).collect();

    let used: BTreeSet<&str> = ["\"action\": \"", "action=", ".action == \"", "(e.g., `"]
        .iter()
        .flat_map(|before| GUIDE.split(before).skip(1))
        .filter_map(|rest| rest.split(['"', '`', '&']).next())
        .collect();
    assert!(
        used.len() >= 2,
        "the guide's examples were not found: {used:?}"
    );
    let wrong: Vec<_> = used
        .iter()
        .filter(|name| name.parse::<AuditAction>().is_err())
        .collect();
    assert!(
        wrong.is_empty(),
        "auditing.md uses unknown events: {wrong:?}"
    );

    let (_, table) = WEBHOOKS
        .split_once("| Category | Event types |")
        .expect("the table of event types");
    let (table, _) = table.split_once("\n---").expect("the end of the table");
    let listed: BTreeSet<&str> = table.split('`').skip(1).step_by(2).collect();
    let mut written = known;
    written.retain(|name| !NEVER_WRITTEN.contains(name));
    assert_eq!(
        listed, written,
        "webhooks.mdx lists other events than the code"
    );
}
