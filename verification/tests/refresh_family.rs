use std::num::NonZeroUsize;

use hearth_verification::refresh_family::{Defence, Guarantee, RefreshFamily, RevocationPath};
use stateright::{Checker, Model};

fn check(model: RefreshFamily) -> impl Checker<RefreshFamily> {
    let threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    model.checker().threads(threads).spawn_bfs().join()
}

fn assert_broken(model: RefreshFamily, broken: &[Guarantee]) {
    let checker = check(model);
    for guarantee in broken {
        checker.assert_any_discovery(guarantee.name());
    }
}

#[test]
fn the_current_design_keeps_every_guarantee_and_reaches_every_race() {
    let checker = check(RefreshFamily::current_design(3, 3));
    checker.assert_properties();
    assert_eq!(checker.unique_state_count(), 1_690_015);
}

#[test]
fn task_18_10_a_rotation_write_un_revokes_a_family_that_revoke_session_revoked() {
    let model = RefreshFamily::current_design(2, 2)
        .revoked_only_through(RevocationPath::Session)
        .without(&[
            Defence::CommitRechecksSession,
            Defence::SessionCascadeLocksFamily,
            Defence::RevocationWritesTombstoneAndClaim,
        ]);
    assert_broken(
        model,
        &[
            Guarantee::AcknowledgedRevocationHolds,
            Guarantee::RevocationIsPermanent,
            Guarantee::NoRotationOfRevokedFamily,
        ],
    );
}

#[test]
fn task_18_12_a_rotation_write_un_revokes_a_family_that_the_revoke_endpoint_revoked() {
    let model = RefreshFamily::current_design(2, 2)
        .revoked_only_through(RevocationPath::RevokeEndpoint)
        .without(&[
            Defence::RevokeEndpointLocksFamily,
            Defence::RevocationWritesTombstoneAndClaim,
        ]);
    assert_broken(
        model,
        &[
            Guarantee::RevocationIsPermanent,
            Guarantee::NoRotationOfRevokedFamily,
        ],
    );
}

#[test]
fn task_18_16_consent_revocation_returns_with_the_family_still_live() {
    let model = RefreshFamily::current_design(2, 2)
        .revoked_only_through(RevocationPath::Consent)
        .without(&[
            Defence::ConsentRevocationRevokesFamilies,
            Defence::RefreshRequiresConsentRow,
        ]);
    assert_broken(model, &[Guarantee::AcknowledgedRevocationHolds]);
}

#[test]
fn task_8_5_two_presentations_of_one_token_both_rotate() {
    let model = RefreshFamily::current_design(2, 2)
        .never_revoked()
        .without(&[
            Defence::RotationLocksFamily,
            Defence::RotationClaimsPresentedToken,
        ]);
    assert_broken(
        model,
        &[Guarantee::SingleUse, Guarantee::AtMostOneLiveToken],
    );
}
