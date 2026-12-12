#[path = "../benches/support/rbac_typical_user.rs"]
mod typical_user;

use typical_user::{TypicalUser, GROUPS, PERMISSIONS, ROLES};

#[test]
fn the_gate_times_the_engine_resolution_of_the_typical_user() {
    let mut fixture = TypicalUser::build();
    let resolved = fixture.resolve();
    assert_eq!(resolved.roles.len(), ROLES, "roles: {:?}", resolved.roles);
    assert_eq!(
        resolved.groups.len(),
        GROUPS,
        "groups: {:?}",
        resolved.groups
    );
    assert_eq!(
        resolved.permissions.len(),
        PERMISSIONS,
        "permissions: {:?}",
        resolved.permissions
    );
    assert_eq!(
        (ROLES, GROUPS, PERMISSIONS),
        (5, 10, 30),
        "the spec's typical user"
    );

    fixture.invalidate();
    assert_eq!(fixture.resolve(), resolved);
}

#[test]
fn the_resolve_permissions_gate_times_the_typical_user() {
    let bench = include_str!("../benches/rbac_check.rs");
    let gate = bench
        .split("fn gate_resolve_permissions_p99()")
        .nth(1)
        .expect("benches/rbac_check.rs has gate_resolve_permissions_p99")
        .split("\nfn ")
        .next()
        .expect("the gate body");
    assert!(
        gate.contains("TypicalUser::build()") && gate.contains(".resolve()"),
        "the gate must time TypicalUser::resolve:\n{gate}"
    );
    assert!(
        !gate.contains("do_jwt_lookup"),
        "the gate must not time the bench-local JWT decode:\n{gate}"
    );
}
