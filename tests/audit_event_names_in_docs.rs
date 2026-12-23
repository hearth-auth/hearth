use std::collections::BTreeSet;

use hearth::audit::AuditAction;

const GUIDE: &str = include_str!("../docs/guides/auditing.md");
const WEBHOOKS: &str = include_str!("../docs/guides/webhooks.mdx");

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
    let wrong: Vec<_> = used.difference(&known).collect();
    assert!(
        wrong.is_empty(),
        "auditing.md uses unknown events: {wrong:?}"
    );

    let (_, table) = WEBHOOKS
        .split_once("| Category | Event types |")
        .expect("the table of event types");
    let (table, _) = table.split_once("\n---").expect("the end of the table");
    let listed: BTreeSet<&str> = table.split('`').skip(1).step_by(2).collect();
    assert_eq!(
        listed, known,
        "webhooks.mdx lists other events than the code"
    );
}
