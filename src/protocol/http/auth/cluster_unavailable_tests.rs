use super::{identity_error_to_response, rbac_error_to_response};
use crate::identity::IdentityError;
use crate::protocol::error_codes::{CLUSTER_UNAVAILABLE, CLUSTER_WRITE_OUTCOME_UNKNOWN};
use crate::rbac::RbacError;
use crate::storage::{ClusterUnavailableCause, StorageError};
use axum::http::StatusCode;

fn outage(unknown: bool) -> StorageError {
    if unknown {
        StorageError::ClusterWriteOutcomeUnknown {
            reason: "10.1.1.1".to_string(),
        }
    } else {
        StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::LeaderBusy,
            reason: "10.1.1.1".to_string(),
        }
    }
}

#[test]
fn rbac_and_identity_cluster_outages_are_503_with_stable_codes() {
    for (unknown, code) in [
        (false, CLUSTER_UNAVAILABLE),
        (true, CLUSTER_WRITE_OUTCOME_UNKNOWN),
    ] {
        let (status, body) = rbac_error_to_response(&RbacError::Storage(Box::new(outage(unknown))));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0["error_code"], code, "{}", body.0);
        assert!(!body.0.to_string().contains("10.1.1.1"), "{}", body.0);

        let (status, body) =
            identity_error_to_response(&IdentityError::Storage(Box::new(outage(unknown))));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0["error_code"], code, "{}", body.0);
        assert!(!body.0.to_string().contains("10.1.1.1"), "{}", body.0);
    }
}

#[test]
fn the_unavailable_description_does_not_name_a_cluster() {
    let (status, body) = crate::protocol::http::auth::cluster_unavailable_response(
        crate::storage::RetryClass::Unavailable,
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.0["error_code"], CLUSTER_UNAVAILABLE, "{}", body.0);
    let description = body.0["error_description"].as_str().unwrap_or_default();
    assert!(!description.contains("cluster"), "{description}");
    assert!(description.contains("nothing was written"), "{description}");
}

#[test]
fn a_refresh_that_needs_consent_again_is_invalid_grant_with_consent_required() {
    let (status, body) = identity_error_to_response(&IdentityError::RefreshConsentRequired);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body.0["error"], "invalid_grant", "{}", body.0);
    assert_eq!(
        body.0["error_description"], "consent_required",
        "{}",
        body.0
    );
}

#[test]
fn an_organization_the_user_cannot_use_is_access_denied() {
    let (status, body) = identity_error_to_response(&IdentityError::OrganizationAccessDenied);
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.0["error"], "access_denied", "{}", body.0);
}

#[test]
fn a_write_that_the_full_disk_refused_is_503_disk_full() {
    let refused = || Box::new(StorageError::DiskFull);
    for (status, body) in [
        identity_error_to_response(&IdentityError::Storage(refused())),
        rbac_error_to_response(&RbacError::Storage(refused())),
    ] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.0["error"], "disk_full", "{}", body.0);
        assert_eq!(body.0["error_code"], "HEARTH_DISK_FULL", "{}", body.0);
    }
}
