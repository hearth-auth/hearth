use tokio::sync::Semaphore;

use crate::identity::{kdf_gate, AuditContext, IdentityError};
use crate::storage::{ClusterUnavailableCause, WriteTrace};

pub const MAX_IDENTITY_CALLS: usize = 512;

pub(super) const MAX_WAITING_IDENTITY_CALLS: usize = 1024;

pub(super) static RUNNING_CALLS: Semaphore = Semaphore::const_new(MAX_IDENTITY_CALLS);
pub(super) static ADMITTED_CALLS: Semaphore =
    Semaphore::const_new(MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS);

fn too_many_calls() -> IdentityError {
    IdentityError::Storage(Box::new(WriteTrace::unavailable(
        ClusterUnavailableCause::WriteLimit,
        format!("{MAX_IDENTITY_CALLS} identity calls run and {MAX_WAITING_IDENTITY_CALLS} wait"),
    )))
}

pub(in crate::identity) async fn off_thread<T: Send + 'static>(
    method: &'static str,
    acting: Option<AuditContext>,
    call: impl FnOnce() -> Result<T, IdentityError> + Send + 'static,
) -> Result<T, IdentityError> {
    let trace = WriteTrace::of_request();
    let Ok(admitted) = ADMITTED_CALLS.try_acquire() else {
        return Err(trace.during(too_many_calls));
    };
    let running = RUNNING_CALLS.acquire().await;
    let permit = kdf_gate::shared_permit();
    let call = move || trace.during(|| crate::audit::acting_as(acting, call));
    tokio::task::spawn_blocking(move || {
        let _until_the_call_ends = (admitted, running);
        kdf_gate::with_shared_permit(permit, call)
    })
    .await
    .unwrap_or_else(|error| {
        tracing::error!(method, error = %error, "identity engine call panicked");
        Err(IdentityError::Internal {
            reason: format!("identity engine call {method} did not finish: {error}"),
        })
    })
}
