use std::time::Duration;

use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

use crate::identity::{kdf_gate, AuditContext, IdentityError};
use crate::storage::{ClusterUnavailableCause, WriteTrace};

pub const MAX_IDENTITY_CALLS: usize = 512;

pub(super) const MAX_WAITING_IDENTITY_CALLS: usize = 1024;

pub(super) static RUNNING_CALLS: Semaphore = Semaphore::const_new(MAX_IDENTITY_CALLS);
pub(super) static ADMITTED_CALLS: Semaphore =
    Semaphore::const_new(MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS);

pub(super) const USUAL_CALLS: usize = 64;
const NO_CALL_ENDED: Duration = Duration::from_millis(5);
const MORE_CALLS: usize = 32;

static PLACES: Semaphore = Semaphore::const_new(USUAL_CALLS);
static NEXT_IN_LINE: Mutex<()> = Mutex::const_new(());

async fn place() -> Option<SemaphorePermit<'static>> {
    let place = if let Ok(place) = PLACES.try_acquire() {
        place
    } else {
        let _next = NEXT_IN_LINE.lock().await;
        loop {
            match tokio::time::timeout(NO_CALL_ENDED, PLACES.acquire()).await {
                Ok(place) => break place.ok()?,
                Err(_) => PLACES.add_permits(MORE_CALLS),
            }
        }
    };
    if PLACES.available_permits() >= USUAL_CALLS {
        place.forget();
        return None;
    }
    Some(place)
}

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
    let place = place().await;
    let permit = kdf_gate::shared_permit();
    let call = move || trace.during(|| crate::audit::acting_as(acting, call));
    tokio::task::spawn_blocking(move || {
        let _until_the_call_ends = (admitted, running, place);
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
