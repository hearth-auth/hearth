use super::*;

#[tokio::test]
async fn an_admitted_permit_holds_its_slot_until_dropped() {
    let gate = KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(10),
        retry_after: Duration::from_secs(2),
        ..KdfGateConfig::default()
    });
    let permit = gate.admit().await.expect("a free permit is admitted");
    assert_eq!(gate.available_permits(), 0);
    match gate.admit().await {
        Err(KdfGateError::Overloaded { retry_after }) => {
            assert_eq!(retry_after, Duration::from_secs(2));
        }
        Err(other) => panic!("expected a shed, got {other}"),
        Ok(_) => panic!("a second permit was admitted past the bound"),
    }
    drop(permit);
    assert_eq!(gate.available_permits(), 1);
    assert!(gate.admit().await.is_ok_and(|_| true));
}

#[tokio::test]
async fn admitted_work_runs_under_a_permit_and_is_shed_past_the_bound() {
    let gate = KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(10),
        retry_after: Duration::from_secs(2),
        ..KdfGateConfig::default()
    });
    let held = gate
        .admitted(async { gate.available_permits() })
        .await
        .expect("a free permit is admitted");
    assert_eq!(held, 0);
    assert_eq!(gate.available_permits(), 1);
    let _permit = gate.admit().await.expect("the permit came back");
    let mut ran = false;
    let shed = gate.admitted(async { ran = true }).await;
    assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
    assert!(!ran);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offered_concurrency_past_bound_is_shed_not_queued() {
    let gate = Arc::new(KdfGate::new(KdfGateConfig {
        max_in_flight: 2,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(3),
        ..KdfGateConfig::default()
    }));

    let mut holders = Vec::new();
    for _ in 0..2 {
        let g = gate.clone();
        holders.push(tokio::spawn(async move {
            g.run(|| std::thread::sleep(Duration::from_millis(300)))
                .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gate.available_permits(),
        0,
        "both permits should be held by the saturating ops"
    );

    let probe_start = Instant::now();
    let outcome = gate.run(|| 42_u32).await;
    let elapsed = probe_start.elapsed();

    assert!(
        matches!(outcome, Err(KdfGateError::Overloaded { retry_after }) if retry_after == Duration::from_secs(3)),
        "past-bound op must shed with Overloaded + Retry-After, got {outcome:?}"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "shed must be fast (bounded by max_queue_wait), took {elapsed:?}"
    );

    for h in holders {
        assert!(h.await.expect("task joins").is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_op_runs_and_releases_permit() {
    let gate = KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(500),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    });

    let first = gate.run(|| 7_u32 * 6).await.expect("admitted");
    assert_eq!(first, 42);
    assert_eq!(
        gate.available_permits(),
        1,
        "permit must be returned after the op completes"
    );
    assert_eq!(gate.run(|| 1_u32 + 1).await.expect("admitted"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_run_sheds_at_once_when_no_permit_is_free() {
    let gate = Arc::new(KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_secs(30),
        retry_after: Duration::from_secs(4),
        ..KdfGateConfig::default()
    }));
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let g = gate.clone();
        tokio::spawn(async move {
            g.run(move || {
                let _ = held_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
            })
            .await
        })
    };
    held_rx.await.expect("holder admitted");

    let started = Instant::now();
    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runs = Arc::clone(&ran);
    let outcome = gate.try_run(move || runs.store(true, Ordering::SeqCst));
    assert!(
        matches!(outcome, Err(KdfGateError::Overloaded { retry_after }) if retry_after == Duration::from_secs(4)),
        "no free permit must shed, got {outcome:?}"
    );
    assert!(!ran.load(Ordering::SeqCst), "a shed op must not run");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the synchronous path must not wait out the 30 s queue budget"
    );

    release_tx.send(()).expect("release");
    assert!(holder.await.expect("joins").is_ok());
    assert_eq!(gate.try_run(|| 9_u8).expect("admitted"), 9);
    assert_eq!(gate.available_permits(), 1, "the inline permit is returned");
}

#[test]
fn a_panicking_inline_op_releases_its_permit_and_gauge() {
    let gate = KdfGate::new_admin(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(10),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    });
    let before = crate::metrics::metrics().kdf_admin_in_flight.get();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = gate.try_run(|| panic!("argon2 blew up"));
    }));
    assert!(panicked.is_err(), "the op's panic propagates");
    assert_eq!(gate.available_permits(), 1, "permit returned after a panic");
    assert_eq!(
        crate::metrics::metrics().kdf_admin_in_flight.get(),
        before,
        "in-flight gauge restored after a panic"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_run_holds_its_permit_until_the_op_ends() {
    let gate = Arc::new(KdfGate::new_admin(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(10),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    }));
    let before = crate::metrics::metrics().kdf_admin_in_flight.get();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let caller = {
        let g = gate.clone();
        tokio::spawn(async move {
            g.run(move || {
                let _ = held_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
                let _ = done_tx.send(());
            })
            .await
        })
    };
    held_rx.await.expect("admitted");
    caller.abort();
    let _ = caller.await;
    assert_eq!(
        gate.available_permits(),
        0,
        "the op still runs, so its permit is still held"
    );
    release_tx.send(()).expect("release");
    done_rx.await.expect("op finished");
    let permit = tokio::time::timeout(
        Duration::from_secs(5),
        gate.slots.wait_as_task(KdfClass::Untrusted),
    )
    .await
    .expect("permit released once the op ended")
    .expect("open");
    drop(permit);
    assert_eq!(
        crate::metrics::metrics().kdf_admin_in_flight.get(),
        before,
        "in-flight gauge restored after a cancelled caller"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_permits_is_clamped_to_one() {
    let gate = KdfGate::new(KdfGateConfig {
        max_in_flight: 0,
        max_queue_wait: Duration::from_millis(500),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    });
    assert_eq!(gate.permits(), 1);
    assert_eq!(gate.run(|| 5_u32).await.expect("admitted"), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_gate_is_isolated_from_saturated_shared_gate() {
    let shared = Arc::new(KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    }));
    let admin = KdfGate::new_admin(KdfGateConfig {
        max_in_flight: 2,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    });

    let holder = {
        let g = shared.clone();
        tokio::spawn(async move {
            g.run(|| std::thread::sleep(Duration::from_millis(300)))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        shared.available_permits(),
        0,
        "shared gate should be fully saturated"
    );
    assert!(
        matches!(
            shared.run(|| 0_u32).await,
            Err(KdfGateError::Overloaded { .. })
        ),
        "a second shared-gate op must shed while the flood holds the permit"
    );

    assert_eq!(admin.available_permits(), 2);
    assert_eq!(admin.run(|| 42_u32).await.expect("admin admitted"), 42);
    assert_eq!(
        admin.available_permits(),
        2,
        "admin permit returned after the op"
    );

    assert!(holder.await.expect("holder joins").is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_default_config_is_small_and_nonzero() {
    let cfg = admin_default_config();
    let admin = KdfGate::new_admin(cfg);
    assert_eq!(admin.permits(), DEFAULT_ADMIN_MAX_IN_FLIGHT);
    assert!(admin.permits() >= 1);
    assert_eq!(
        cfg.max_queue_wait,
        Duration::from_millis(DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS)
    );
    assert!(cfg.max_queue_wait > KdfGateConfig::default().max_queue_wait);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_shed_increments_admin_counter_not_shared() {
    let metrics = crate::metrics::metrics();
    let shared_before = metrics.kdf_shed_total.get();
    let admin_before = metrics.kdf_admin_shed_total.get();
    let admin_in_flight_before = metrics.kdf_admin_in_flight.get();

    let admin = Arc::new(KdfGate::new_admin(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    }));

    let holder = {
        let g = admin.clone();
        tokio::spawn(async move {
            g.run(|| std::thread::sleep(Duration::from_millis(300)))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        admin.available_permits(),
        0,
        "admin gate should be saturated by the holder"
    );

    assert!(
        matches!(
            admin.run(|| 0_u32).await,
            Err(KdfGateError::Overloaded { .. })
        ),
        "the offered admin op must shed while the permit is held"
    );

    assert_eq!(
        metrics.kdf_admin_shed_total.get() - admin_before,
        1.0,
        "admin shed must increment hearth_kdf_admin_shed_total"
    );
    assert_eq!(
        metrics.kdf_shed_total.get(),
        shared_before,
        "admin shed must NOT touch the shared hearth_kdf_shed_total"
    );

    assert!(holder.await.expect("holder joins").is_ok());
    assert_eq!(
        metrics.kdf_admin_in_flight.get(),
        admin_in_flight_before,
        "admin in-flight gauge must settle back after the op completes"
    );
}

mod classes {
    use super::*;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tokio::task::JoinHandle;

    fn one_permit(max_queue_wait: Duration, trusted_max_queue_wait: Duration) -> KdfGate {
        KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait,
            trusted_max_queue_wait,
            ..KdfGateConfig::default()
        })
    }

    async fn queued(gate: &KdfGate, trusted: usize, untrusted: usize) {
        hearth_test_support::poll::eventually(Duration::from_secs(10), async || {
            match gate.slots.queued() {
                found if found == (trusted, untrusted) => Ok(()),
                found => Err(found),
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_trusted_attempt_gets_the_next_permit_ahead_of_a_queue_of_untrusted_ones() {
        let long = Duration::from_secs(30);
        let gate = one_permit(long, long);
        let held = gate.admit().await.expect("a free permit");
        let (order, mut admitted) = unbounded_channel();
        let mut waiting: Vec<JoinHandle<()>> = Vec::new();
        let mut join = |class: KdfClass, name: &'static str| {
            let (gate, order) = (gate.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                gate.admitted_to_sign_in(class, async { order.send(name).expect("send") })
                    .await
                    .expect("admitted");
            }));
        };
        join(KdfClass::Untrusted, "untrusted 1");
        queued(&gate, 0, 1).await;
        join(KdfClass::Untrusted, "untrusted 2");
        queued(&gate, 0, 2).await;
        join(KdfClass::Trusted, "trusted 1");
        queued(&gate, 1, 2).await;
        join(KdfClass::Trusted, "trusted 2");
        queued(&gate, 2, 2).await;

        drop(held);
        for waiter in waiting {
            waiter.await.expect("join");
        }

        assert_eq!(
            drain(&mut admitted),
            ["trusted 1", "trusted 2", "untrusted 1", "untrusted 2"]
        );
        assert_eq!(gate.available_permits(), 1);
    }

    fn drain(order: &mut UnboundedReceiver<&'static str>) -> Vec<&'static str> {
        std::iter::from_fn(|| order.try_recv().ok()).collect()
    }

    #[tokio::test]
    async fn a_trusted_attempt_waits_longer_before_it_is_shed() {
        let gate = one_permit(Duration::from_millis(20), Duration::from_secs(30));
        let trusted_before = crate::metrics::metrics().kdf_trusted_admitted_total.get();
        let held = gate.admit().await.expect("a free permit");
        let trusted = tokio::spawn({
            let gate = gate.clone();
            async move {
                gate.admitted_to_sign_in(KdfClass::Trusted, async {})
                    .await
                    .is_ok()
            }
        });
        queued(&gate, 1, 0).await;
        for _ in 0..3 {
            let untrusted = gate.admitted(async {}).await;
            assert!(matches!(untrusted, Err(KdfGateError::Overloaded { .. })));
        }
        assert!(!trusted.is_finished(), "the trusted attempt still waits");
        drop(held);
        assert!(trusted.await.expect("join"), "the trusted attempt runs");
        let trusted_after = crate::metrics::metrics().kdf_trusted_admitted_total.get();
        assert!((trusted_after - trusted_before - 1.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn attempts_that_gave_up_neither_take_nor_lose_a_permit() {
        let gate = one_permit(Duration::from_millis(1), Duration::from_millis(1));
        let held = gate.admit().await.expect("a free permit");
        for class in [KdfClass::Untrusted, KdfClass::Trusted] {
            for _ in 0..20 {
                let shed = gate.admitted_to_sign_in(class, async {}).await;
                assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
            }
        }
        drop(held);
        assert_eq!(gate.available_permits(), 1);
        assert_eq!(gate.slots.queued(), (0, 0));
    }

    #[tokio::test]
    async fn a_flood_that_gives_up_does_not_fill_the_queue() {
        let gate = one_permit(Duration::from_millis(1), Duration::from_secs(30));
        let held = gate.admit().await.expect("a free permit");
        let trusted = tokio::spawn({
            let gate = gate.clone();
            async move {
                gate.admitted_to_sign_in(KdfClass::Trusted, async {})
                    .await
                    .is_ok()
            }
        });
        queued(&gate, 1, 0).await;
        for _ in 0..50 {
            assert!(gate.admit().await.is_err());
        }
        assert_eq!(gate.slots.queued(), (1, 1));
        drop(held);
        assert!(trusted.await.expect("join"));
    }
}

mod pressure {
    use super::*;

    #[test]
    fn an_untrusted_shed_starts_the_window_and_the_window_ends() {
        let pressure = Pressure::new(Duration::from_secs(10));
        let start = pressure.started;
        let at = |secs| start + Duration::from_secs(secs);
        assert!(!pressure.is_on(start), "no shed yet");
        pressure.starts(start);
        assert!(pressure.is_on(at(0)));
        assert!(pressure.is_on(at(9)));
        assert!(!pressure.is_on(at(10)));
        pressure.starts(at(20));
        pressure.starts(at(15));
        assert!(pressure.is_on(at(29)), "the last shed counts");
        assert!(!pressure.is_on(at(30)));
    }

    #[tokio::test]
    async fn only_an_untrusted_shed_sign_in_puts_the_gate_under_pressure() {
        let gate = KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(5),
            trusted_max_queue_wait: Duration::from_millis(5),
            ..KdfGateConfig::default()
        });
        let _held = gate.admit().await.expect("a free permit");
        let shed = gate.admitted_to_sign_in(KdfClass::Trusted, async {}).await;
        assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
        assert!(!gate.under_pressure());
        let shed = gate.admitted(async {}).await;
        assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
        assert!(!gate.under_pressure());
        let shed = gate
            .admitted_to_sign_in(KdfClass::Untrusted, async {})
            .await;
        assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
        assert!(gate.under_pressure());
    }

    #[test]
    fn the_shared_gate_exports_its_pressure() {
        let gate = gate();
        let line = || {
            crate::metrics::metrics()
                .render()
                .lines()
                .find(|line| line.starts_with("hearth_kdf_pressure "))
                .map(str::to_string)
        };
        assert_eq!(line().as_deref(), Some("hearth_kdf_pressure 0"));
        gate.pressure.starts(Instant::now());
        assert_eq!(line().as_deref(), Some("hearth_kdf_pressure 1"));
    }
}

mod workers_of_a_gate {
    use super::*;
    use std::collections::HashSet;

    fn gate_of(threads: usize, nice: u8) -> KdfGate {
        KdfGate::new(KdfGateConfig {
            max_in_flight: threads,
            max_queue_wait: Duration::from_secs(30),
            nice,
            ..KdfGateConfig::default()
        })
    }

    fn this_thread() -> (std::thread::ThreadId, Option<String>) {
        let thread = std::thread::current();
        (thread.id(), thread.name().map(str::to_string))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_gate_hashes_on_as_many_threads_of_its_own_as_it_has_permits() {
        let gate = gate_of(3, 0);
        let together = Arc::new(std::sync::Barrier::new(3));
        let mut threads = HashSet::new();
        for _ in 0..4 {
            let batch: Vec<_> = (0..3)
                .map(|_| {
                    let (gate, together) = (gate.clone(), Arc::clone(&together));
                    tokio::spawn(async move {
                        gate.run(move || {
                            together.wait();
                            this_thread()
                        })
                        .await
                    })
                })
                .collect();
            for done in batch {
                threads.insert(done.await.expect("join").expect("admitted"));
            }
        }
        assert_eq!(threads.len(), 3, "{threads:?}");
        assert!(
            threads
                .iter()
                .all(|(_, name)| name.as_deref() == Some("hearth-kdf")),
            "{threads:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_engine_call_hashes_on_a_thread_of_the_gate() {
        let gate = gate_of(1, 0);
        let hashed_on = gate
            .admitted(async {
                let permit = shared_permit();
                tokio::task::spawn_blocking(|| with_shared_permit(permit, || compute(this_thread)))
                    .await
                    .expect("join")
            })
            .await
            .expect("admitted")
            .expect("hashed");
        assert_eq!(hashed_on.1.as_deref(), Some("hearth-kdf"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hashing_threads_run_below_the_priority_of_the_others() {
        let nice = || rustix::process::getpriority_process(None).expect("priority");
        let ours = nice();
        for (configured, expected) in [(5, ours + 5), (0, ours)] {
            let found = gate_of(1, configured).run(nice).await.expect("admitted");
            assert_eq!(found, expected, "nice {configured}");
        }
        assert_eq!(nice(), ours, "this thread keeps its priority");
    }
}

mod permit_of_a_call {
    use super::*;

    fn gate_with_one() -> KdfGate {
        KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(20),
            ..KdfGateConfig::default()
        })
    }

    async fn in_a_call<T: Send + 'static>(
        gate: &KdfGate,
        call: impl FnOnce(KdfGate) -> T + Send + 'static,
    ) -> T {
        let inner = gate.clone();
        gate.admitted(async move {
            let permit = shared_permit();
            tokio::task::spawn_blocking(move || with_shared_permit(permit, || call(inner)))
                .await
                .expect("join")
        })
        .await
        .expect("admitted")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_permit_is_free_again_when_the_hash_ends_not_when_the_request_ends() {
        let gate = gate_with_one();
        let free = in_a_call(&gate, |gate| {
            let before = gate.available_permits();
            let watched = gate.clone();
            let during = compute(move || watched.available_permits()).expect("hashed");
            (before, during, gate.available_permits())
        })
        .await;
        assert_eq!(free, (0, 0, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hashes_that_belong_together_keep_one_permit() {
        let gate = gate_with_one();
        let free = in_a_call(&gate, |gate| {
            let between = under_one_permit(|| {
                compute(|| ()).expect("first");
                let between = gate.available_permits();
                compute(|| ()).expect("second");
                between
            });
            (between, gate.available_permits())
        })
        .await;
        assert_eq!(free, (0, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_hash_of_the_request_waits_for_a_permit_again() {
        let gate = gate_with_one();
        let (held, is_held) = std::sync::mpsc::channel();
        let request = tokio::spawn({
            let gate = gate.clone();
            async move {
                in_a_call(&gate, move |gate| {
                    compute(|| ()).expect("first");
                    let other = gate.slots.try_take().expect("free between the hashes");
                    held.send(other).expect("send");
                    compute(|| 7).expect("second")
                })
                .await
            }
        });
        let other = tokio::task::spawn_blocking(move || is_held.recv())
            .await
            .expect("join")
            .expect("the first hash ended");
        hearth_test_support::poll::eventually(Duration::from_secs(10), async || {
            match gate.slots.queued() {
                (0, 1) => Ok(()),
                found => Err(found),
            }
        })
        .await;
        drop(other);
        assert_eq!(request.await.expect("join"), 7);
        assert_eq!(gate.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hash_that_panics_gives_its_permit_and_its_thread_back() {
        let gate = gate_with_one();
        let failed = gate.run(|| panic!("argon2 blew up")).await;
        assert!(matches!(failed, Err(KdfGateError::Join(_))), "{failed:?}");
        assert_eq!(gate.available_permits(), 1);
        assert_eq!(gate.run(|| 3).await.expect("the thread lives"), 3);
    }

    #[test]
    fn a_hash_that_nobody_asked_a_permit_for_takes_one() {
        assert!(super::super::init_gate(KdfGateConfig {
            max_in_flight: 1,
            ..KdfGateConfig::default()
        }));
        let free = || super::super::gate().available_permits();
        assert_eq!((compute(free).expect("hashed"), free()), (0, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn work_admitted_as_one_keeps_its_permit_between_two_calls() {
        let gate = gate_with_one();
        let hash = async || {
            let permit = shared_permit();
            let call = move || with_shared_permit(permit, || compute(|| 7).expect("hashed"));
            tokio::task::spawn_blocking(call).await.expect("join")
        };
        let between = gate.admitted_as_one(async {
            hash().await;
            let between = gate.available_permits();
            hash().await;
            between
        });
        assert_eq!(between.await.expect("admitted"), 0);
        assert_eq!(gate.available_permits(), 1);
    }

    #[test]
    fn a_call_without_a_request_waits_for_its_own_permit() {
        let gate = gate_with_one();
        let during = with_a_permit(&gate, || {
            let watched = gate.clone();
            compute(move || watched.available_permits()).expect("hashed")
        });
        assert_eq!((during, gate.available_permits()), (0, 1));
    }
}
