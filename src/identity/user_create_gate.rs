use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

pub const DEFAULT_USER_CREATE_MAX_IN_FLIGHT: usize = 64;

pub const DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS: u64 = 250;

#[derive(Debug, Clone, Copy)]
pub struct UserCreateGateConfig {
    pub max_in_flight: usize,
    pub max_queue_wait: Duration,
    pub retry_after: Duration,
}

impl Default for UserCreateGateConfig {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_USER_CREATE_MAX_IN_FLIGHT,
            max_queue_wait: Duration::from_millis(DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS),
            retry_after: Duration::from_secs(1),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum UserCreateGateError {
    Overloaded { retry_after: Duration },
    Join(tokio::task::JoinError),
}

impl std::fmt::Display for UserCreateGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overloaded { .. } => f.write_str("user-create admission limit full — shed"),
            Self::Join(e) => write!(f, "user-create blocking task failed: {e}"),
        }
    }
}

impl std::error::Error for UserCreateGateError {}

pub struct UserCreateGate {
    semaphore: Arc<Semaphore>,
    max_queue_wait: Duration,
    retry_after: Duration,
    permits: usize,
}

impl UserCreateGate {
    #[must_use]
    pub fn new(config: UserCreateGateConfig) -> Self {
        let permits = config.max_in_flight.max(1);
        #[allow(clippy::cast_precision_loss)]
        crate::metrics::metrics()
            .user_create_permits
            .set(permits as f64);
        Self {
            semaphore: Arc::new(Semaphore::new(permits)),
            max_queue_wait: config.max_queue_wait,
            retry_after: config.retry_after,
            permits,
        }
    }

    #[must_use]
    pub fn permits(&self) -> usize {
        self.permits
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub async fn admit(&self) -> Result<UserCreatePermit, UserCreateGateError> {
        let wait_start = Instant::now();
        let permit = match tokio::time::timeout(
            self.max_queue_wait,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(self.shed()),
        };
        let metrics = crate::metrics::metrics();
        metrics
            .user_create_queue_wait_seconds
            .observe(wait_start.elapsed().as_secs_f64());
        metrics.user_create_in_flight.inc();
        Ok(UserCreatePermit { _permit: permit })
    }

    pub fn try_admit(&self) -> Result<UserCreatePermit, UserCreateGateError> {
        let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() else {
            return Err(self.shed());
        };
        let metrics = crate::metrics::metrics();
        metrics.user_create_queue_wait_seconds.observe(0.0);
        metrics.user_create_in_flight.inc();
        Ok(UserCreatePermit { _permit: permit })
    }

    pub async fn admitted<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, UserCreateGateError> {
        let _permit = self.admit().await?;
        Ok(work.await)
    }

    pub async fn run<F, T>(&self, f: F) -> Result<T, UserCreateGateError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.admit().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(UserCreateGateError::Join)
    }

    fn shed(&self) -> UserCreateGateError {
        crate::metrics::metrics().user_create_shed_total.inc();
        UserCreateGateError::Overloaded {
            retry_after: self.retry_after,
        }
    }
}

pub struct UserCreatePermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for UserCreatePermit {
    fn drop(&mut self) {
        crate::metrics::metrics().user_create_in_flight.dec();
    }
}

static GATE: OnceLock<UserCreateGate> = OnceLock::new();

pub fn init_user_create_gate(config: UserCreateGateConfig) -> bool {
    GATE.set(UserCreateGate::new(config)).is_ok()
}

pub fn user_create_gate() -> &'static UserCreateGate {
    GATE.get_or_init(|| UserCreateGate::new(UserCreateGateConfig::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(max_in_flight: usize, wait_ms: u64, retry_secs: u64) -> Arc<UserCreateGate> {
        Arc::new(UserCreateGate::new(UserCreateGateConfig {
            max_in_flight,
            max_queue_wait: Duration::from_millis(wait_ms),
            retry_after: Duration::from_secs(retry_secs),
        }))
    }

    #[tokio::test]
    async fn admitted_work_holds_a_permit_and_is_shed_when_the_gate_is_full() {
        let g = gate(1, 10, 4);
        let held = g
            .admitted(async { g.available_permits() })
            .await
            .expect("a free permit is admitted");
        assert_eq!(held, 0);
        let _permit = g.admit().await.expect("the permit came back");
        let mut ran = false;
        let shed = g.admitted(async { ran = true }).await;
        assert!(matches!(shed, Err(UserCreateGateError::Overloaded { .. })));
        assert!(!ran);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_gate_sheds_the_next_create_within_the_queue_wait() {
        let gate = gate(1, 50, 3);
        let held = gate.admit().await.expect("the first create is admitted");

        let start = Instant::now();
        let outcome = gate.run(|| 7_u32).await;
        let elapsed = start.elapsed();

        assert!(
            matches!(
                outcome,
                Err(UserCreateGateError::Overloaded { retry_after })
                    if retry_after == Duration::from_secs(3)
            ),
            "a create past the limit must be shed with Retry-After, got {outcome:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(50),
            "the create waited the queue wait before it was shed, took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "the shed is bounded by the queue wait, took {elapsed:?}"
        );
        drop(held);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn try_admit_sheds_at_once_when_full_and_admits_when_free() {
        let gate = gate(1, 60_000, 3);
        let held = gate.try_admit().expect("a free permit is admitted");
        assert_eq!(gate.available_permits(), 0);

        let start = Instant::now();
        let outcome = gate.try_admit();
        let elapsed = start.elapsed();
        assert!(
            matches!(
                outcome,
                Err(UserCreateGateError::Overloaded { retry_after })
                    if retry_after == Duration::from_secs(3)
            ),
            "a full gate must shed try_admit with Retry-After"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "try_admit must not wait for the 60 s queue wait, took {elapsed:?}"
        );

        drop(held);
        assert_eq!(gate.available_permits(), 1);
        let again = gate.try_admit().expect("the freed permit is admitted");
        drop(again);
        assert_eq!(gate.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_permit_freed_inside_the_queue_wait_admits_the_waiter() {
        let gate = gate(1, 2_000, 1);
        let held = gate.admit().await.expect("the first create is admitted");
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(held);
        });

        assert_eq!(gate.run(|| 7_u32).await.expect("admitted"), 7);
        releaser.await.expect("releaser joins");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_releases_its_permit_on_return_and_on_panic() {
        let gate = gate(1, 50, 1);
        assert_eq!(gate.run(|| 1_u32).await.expect("admitted"), 1);
        assert_eq!(gate.available_permits(), 1);

        let outcome = gate.run(|| -> u32 { panic!("create failed") }).await;
        assert!(matches!(outcome, Err(UserCreateGateError::Join(_))));
        assert_eq!(
            gate.available_permits(),
            1,
            "a panic must not leak the permit"
        );
    }

    #[test]
    fn zero_permits_clamp_to_one() {
        assert_eq!(gate(0, 50, 1).permits(), 1);
    }

    #[test]
    fn the_default_bound_does_not_depend_on_the_core_count() {
        let config = UserCreateGateConfig::default();
        assert_eq!(config.max_in_flight, DEFAULT_USER_CREATE_MAX_IN_FLIGHT);
        assert_eq!(
            config.max_queue_wait,
            Duration::from_millis(DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS)
        );
    }
}
