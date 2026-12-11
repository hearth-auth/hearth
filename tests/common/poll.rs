#![allow(dead_code)]

use std::fmt::Debug;
use std::future::Future;
use std::panic::Location;
use std::time::{Duration, Instant};

const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_millis(100);

fn longer(pause: Duration) -> Duration {
    (pause * 2).min(LONGEST_PAUSE)
}

#[track_caller]
pub fn eventually<T, E: Debug, Probe: Future<Output = Result<T, E>>>(
    within: Duration,
    mut probe: impl FnMut() -> Probe,
) -> impl Future<Output = T> {
    let caller = Location::caller();
    async move {
        let deadline = Instant::now() + within;
        let mut pause = FIRST_PAUSE;
        loop {
            match probe().await {
                Ok(reached) => return reached,
                Err(last) => {
                    assert!(
                        Instant::now() < deadline,
                        "{caller}: not reached within {within:?}; last probe: {last:?}"
                    );
                    tokio::time::sleep(pause).await;
                    pause = longer(pause);
                }
            }
        }
    }
}

#[track_caller]
pub fn throughout<E: Debug, Probe: Future<Output = Result<(), E>>>(
    window: Duration,
    mut probe: impl FnMut() -> Probe,
) -> impl Future<Output = ()> {
    let caller = Location::caller();
    async move {
        let end = Instant::now() + window;
        let mut pause = FIRST_PAUSE;
        loop {
            if let Err(broken) = probe().await {
                panic!("{caller}: broken within {window:?}: {broken:?}");
            }
            if Instant::now() >= end {
                return;
            }
            tokio::time::sleep(pause).await;
            pause = longer(pause);
        }
    }
}

pub mod blocking {
    use std::fmt::Debug;
    use std::panic::Location;
    use std::time::{Duration, Instant};

    use super::{longer, FIRST_PAUSE};

    #[track_caller]
    pub fn eventually<T, E: Debug>(within: Duration, mut probe: impl FnMut() -> Result<T, E>) -> T {
        let caller = Location::caller();
        let deadline = Instant::now() + within;
        let mut pause = FIRST_PAUSE;
        loop {
            match probe() {
                Ok(reached) => return reached,
                Err(last) => {
                    assert!(
                        Instant::now() < deadline,
                        "{caller}: not reached within {within:?}; last probe: {last:?}"
                    );
                    std::thread::sleep(pause);
                    pause = longer(pause);
                }
            }
        }
    }
}
