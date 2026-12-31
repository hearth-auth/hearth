use std::num::NonZeroUsize;

use hearth_verification::refresh_family::RevocationPath;
use hearth_verification::refresh_family_cluster::{Defence, Guarantee, RefreshFamilyCluster};
use stateright::{Checker, Model};

fn check(model: RefreshFamilyCluster) -> impl Checker<RefreshFamilyCluster> {
    let threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    model.checker().threads(threads).spawn_bfs().join()
}

fn assert_broken(model: RefreshFamilyCluster, broken: &[Guarantee]) {
    let checker = check(model);
    for guarantee in broken {
        checker.assert_any_discovery(guarantee.name());
    }
}

fn two_clients() -> RefreshFamilyCluster {
    RefreshFamilyCluster::current_design(&[1, 1])
}

fn one_client() -> RefreshFamilyCluster {
    RefreshFamilyCluster::current_design(&[2])
}

#[test]
fn the_current_design_keeps_every_guarantee_on_two_nodes_and_reaches_every_race() {
    let checker = check(RefreshFamilyCluster::current_design(&[2, 1]));
    checker.assert_properties();
    assert_eq!(checker.unique_state_count(), 849_878);
}

#[test]
fn a_condition_that_each_node_decides_on_its_own_rows_lets_one_token_rotate_twice() {
    assert_broken(
        two_clients()
            .never_revoked()
            .without(Defence::ConditionsDecidedInLogOrder),
        &[Guarantee::SingleUse, Guarantee::AtMostOneLiveToken],
    );
}

#[test]
fn a_rotation_without_a_claim_lets_one_token_rotate_on_both_nodes() {
    assert_broken(
        two_clients()
            .never_revoked()
            .without(Defence::RotationClaimsPresentedToken),
        &[Guarantee::SingleUse, Guarantee::AtMostOneLiveToken],
    );
}

#[test]
fn a_rotation_that_does_not_name_the_session_row_revives_a_session_of_the_other_node() {
    assert_broken(
        two_clients()
            .revoked_only_through(RevocationPath::Session)
            .without(Defence::RotationNamesSessionRow),
        &[
            Guarantee::NoRotationOfRevokedSession,
            Guarantee::AcknowledgedRevocationHolds,
        ],
    );
}

#[test]
fn a_node_that_is_behind_misses_reuse_when_a_lost_claim_is_only_refused() {
    assert_broken(
        one_client()
            .never_revoked()
            .without(Defence::LostClaimCountsAsReuse),
        &[Guarantee::ReuseRevokesFamilyAndSession],
    );
}

#[test]
fn a_node_that_is_behind_takes_the_newest_token_for_a_reused_one() {
    assert_broken(
        one_client()
            .never_revoked()
            .without(Defence::RevocationNamesFamilyRow),
        &[Guarantee::NewestTokenIsNotReuse],
    );
}

#[test]
fn a_revocation_without_a_claim_loses_to_a_rotation_of_the_other_node() {
    assert_broken(
        two_clients()
            .revoked_only_through(RevocationPath::RevokeEndpoint)
            .without(Defence::RevocationClaimsCurrentToken),
        &[Guarantee::NoRotationOfRevokedFamily],
    );
}

#[test]
fn a_revocation_without_a_tombstone_makes_a_rotation_under_way_look_like_reuse() {
    assert_broken(
        one_client()
            .revoked_only_through(RevocationPath::Consent)
            .without(Defence::RevocationWritesTombstone),
        &[Guarantee::NewestTokenIsNotReuse],
    );
}

#[test]
fn a_writer_that_reads_before_its_own_node_applied_the_write_reports_reuse_that_did_not_happen() {
    assert_broken(
        one_client()
            .revoked_only_through(RevocationPath::Consent)
            .without(Defence::WriterAwaitsItsOwnApply),
        &[Guarantee::NewestTokenIsNotReuse],
    );
}

#[test]
fn a_session_that_ends_alone_leaves_its_family_live() {
    assert_broken(
        one_client()
            .revoked_only_through(RevocationPath::Session)
            .without(Defence::SessionEndRevokesFamily),
        &[Guarantee::AcknowledgedRevocationHolds],
    );
}

#[test]
fn a_consent_revocation_that_only_deletes_the_row_leaves_the_family_live() {
    assert_broken(
        one_client()
            .revoked_only_through(RevocationPath::Consent)
            .without(Defence::ConsentRevocationRevokesFamily),
        &[Guarantee::AcknowledgedRevocationHolds],
    );
}
