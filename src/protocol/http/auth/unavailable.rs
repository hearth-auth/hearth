use axum::http::StatusCode;

use crate::protocol::error_codes::{
    CLUSTER_UNAVAILABLE, CLUSTER_WRITE_OUTCOME_UNKNOWN, DISK_FULL, REQUEST_REPEATED,
};
use crate::storage::RetryClass;

type Words = (StatusCode, &'static str, &'static str, &'static str);

pub(super) fn words_for(class: RetryClass) -> Words {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    match class {
        RetryClass::Repeated => (
            StatusCode::CONFLICT,
            "request_repeated",
            "An earlier request with this Idempotency-Key has begun its change, so this \
             one changed nothing. Read the current state; if a part is missing, send it \
             with a new key.",
            REQUEST_REPEATED,
        ),
        RetryClass::OutcomeUnknown => (
            unavailable,
            "write_outcome_unknown",
            "The write may or may not have been applied. Re-read before retrying.",
            CLUSTER_WRITE_OUTCOME_UNKNOWN,
        ),
        RetryClass::DiskFull => (
            unavailable,
            "disk_full",
            "The server is almost out of disk space, so nothing was written. \
             Retry after an operator has freed space.",
            DISK_FULL,
        ),
        _ => (
            unavailable,
            "cluster_unavailable",
            "The server cannot serve this request right now and nothing was written. \
             Retry shortly.",
            CLUSTER_UNAVAILABLE,
        ),
    }
}
