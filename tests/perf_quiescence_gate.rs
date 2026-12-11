#[path = "../examples/support/hostenv.rs"]
mod hostenv;

use hostenv::{ClockProbe, HostProfile, LoadSnapshot, ProcSample, ProcessCensus};

fn stable_probe() -> ClockProbe {
    ClockProbe {
        samples: vec![1.000, 1.008, 0.995, 1.005, 0.992],
        mean_ns_per_unit: 1.0,
        max_drift_pct: 1.0,
    }
}

fn unstable_probe() -> ClockProbe {
    ClockProbe {
        samples: vec![1.0, 1.5, 0.8, 1.4, 0.9],
        mean_ns_per_unit: 1.12,
        max_drift_pct: 33.9,
    }
}

fn server_class_host() -> HostProfile {
    HostProfile {
        cpu_model: "AMD EPYC 9454P 48-Core Processor".into(),
        cpus: 16,
        governor: Some("performance".into()),
        boost: Some(false),
        isolated_cpus: "8-15".into(),
        has_battery: false,
        temp_c: Some(41.0),
        clock_probe: Some(stable_probe()),
    }
}

fn quiet_load() -> LoadSnapshot {
    LoadSnapshot {
        load1: 0.11,
        load5: 0.09,
        load15: 0.08,
        running: 1,
    }
}

fn quiet_census() -> ProcessCensus {
    ProcessCensus {
        procs: vec![ProcSample {
            pid: 42,
            comm: "sshd".into(),
            cpu_pct: 1.2,
            rss_kib: 4096,
        }],
        total_busy_pct: 2.0,
        steal_pct: 0.0,
    }
}

#[test]
fn quiesced_server_class_host_is_publishable() {
    let v = hostenv::evaluate(&server_class_host(), &quiet_load(), &quiet_census());

    assert!(
        v.publishable,
        "a quiesced server-class host must be admitted; objections were host_class={:?} \
         contention={:?}",
        v.host_class, v.contention
    );
    assert!(v.host_class.is_empty(), "unexpected: {:?}", v.host_class);
    assert!(v.contention.is_empty(), "unexpected: {:?}", v.contention);
}

#[test]
fn load_average_over_the_bar_is_a_contention_objection_only() {
    let load = LoadSnapshot {
        load1: 0.81,
        ..quiet_load()
    };
    let v = hostenv::evaluate(&server_class_host(), &load, &quiet_census());

    assert!(!v.publishable, "load over the bar must block publication");
    assert!(
        v.only_contention(),
        "load is transient, so it must NOT be classed as a host-class objection: {:?}",
        v.host_class
    );
    assert_eq!(v.contention.len(), 1, "got: {:?}", v.contention);
    assert!(
        v.contention[0].contains("0.81") && v.contention[0].contains("0.80"),
        "the objection must state the measured value and the bar: {}",
        v.contention[0]
    );
}

#[test]
fn load_average_exactly_at_the_bar_is_admitted() {
    let load = LoadSnapshot {
        load1: 0.80,
        ..quiet_load()
    };
    let v = hostenv::evaluate(&server_class_host(), &load, &quiet_census());

    assert!(v.publishable, "objections: {:?}", v.contention);
}

#[test]
fn a_single_busy_neighbour_is_caught_even_when_load_average_is_low() {
    let census = ProcessCensus {
        procs: vec![ProcSample {
            pid: 3_587_043,
            comm: "brave".into(),
            cpu_pct: 81.5,
            rss_kib: 353_280,
        }],
        total_busy_pct: 84.0,
        steal_pct: 0.0,
    };
    let v = hostenv::evaluate(&server_class_host(), &quiet_load(), &census);

    assert!(!v.publishable);
    assert!(v.only_contention(), "host_class: {:?}", v.host_class);
    assert_eq!(v.contention.len(), 1, "got: {:?}", v.contention);
    assert!(
        v.contention[0].contains("brave") && v.contention[0].contains("81.5"),
        "the objection must name the process and its cost: {}",
        v.contention[0]
    );
}

#[test]
fn a_process_exactly_at_the_bar_is_admitted() {
    let census = ProcessCensus {
        procs: vec![ProcSample {
            pid: 7,
            comm: "cron".into(),
            cpu_pct: 5.0,
            rss_kib: 2048,
        }],
        total_busy_pct: 6.0,
        steal_pct: 0.0,
    };
    let v = hostenv::evaluate(&server_class_host(), &quiet_load(), &census);

    assert!(v.publishable, "objections: {:?}", v.contention);
}

#[test]
fn battery_presence_is_a_host_class_objection_that_quiescing_cannot_clear() {
    let host = HostProfile {
        has_battery: true,
        cpu_model: "AMD Ryzen 7 7840HS w/ Radeon 780M Graphics".into(),
        ..server_class_host()
    };
    let v = hostenv::evaluate(&host, &quiet_load(), &quiet_census());

    assert!(
        !v.publishable,
        "a laptop must not yield publishable figures"
    );
    assert!(
        v.contention.is_empty(),
        "the host is quiet; nothing should be blamed on contention: {:?}",
        v.contention
    );
    assert_eq!(v.host_class.len(), 1, "got: {:?}", v.host_class);
    assert!(
        v.host_class[0].contains("mobile chassis"),
        "got: {}",
        v.host_class[0]
    );
    assert!(
        !v.only_contention(),
        "quiescing this host would not fix it, so it must not read as contention-only"
    );
}

#[test]
fn governor_is_informational_and_does_not_gate_publication() {
    for governor in [
        Some("powersave"),
        Some("schedutil"),
        Some("ondemand"),
        Some("performance"),
        None,
    ] {
        let host = HostProfile {
            governor: governor.map(Into::into),
            ..server_class_host()
        };
        let reasons = host.non_server_class_reasons();
        assert!(
            !reasons.iter().any(|r| r.contains("governor")),
            "governor {governor:?} must NOT raise a host-class objection (it is now \
             informational); got {reasons:?}",
        );
    }
}

#[test]
fn isolated_cpus_is_informational_and_does_not_gate_publication() {
    for isolated in ["", "   ", "8-15"] {
        let host = HostProfile {
            isolated_cpus: isolated.into(),
            ..server_class_host()
        };
        assert!(
            !host
                .non_server_class_reasons()
                .iter()
                .any(|r| r.contains("isolated")),
            "isolated_cpus {isolated:?} must NOT raise a host-class objection (it is now \
             informational)",
        );
    }
}

#[test]
fn governor_none_with_stable_probe_and_zero_steal_is_publishable() {
    let host = HostProfile {
        governor: None,
        isolated_cpus: String::new(),
        ..server_class_host()
    };
    let v = hostenv::evaluate(&host, &quiet_load(), &quiet_census());

    assert!(
        v.publishable,
        "a cloud guest with no cpufreq, no isolcpus, stable clock, and zero steal \
         must be publishable; objections: host_class={:?} contention={:?}",
        v.host_class, v.contention,
    );
}

#[test]
fn non_zero_steal_is_a_host_class_objection() {
    let census = ProcessCensus {
        steal_pct: 2.5,
        ..quiet_census()
    };
    let v = hostenv::evaluate(&server_class_host(), &quiet_load(), &census);

    assert!(!v.publishable, "non-zero steal must block publication");
    assert!(
        !v.only_contention(),
        "steal is not fixable by quiescing; must be a host-class objection"
    );
    assert_eq!(v.host_class.len(), 1, "got: {:?}", v.host_class);
    assert!(
        v.host_class[0].contains("steal") && v.host_class[0].contains("2.5"),
        "the objection must mention steal and the measured value: {}",
        v.host_class[0]
    );
    assert!(
        v.contention.is_empty(),
        "the host is otherwise quiet; no contention objections expected: {:?}",
        v.contention
    );
}

#[test]
fn clock_drift_over_threshold_is_a_host_class_objection() {
    let host = HostProfile {
        clock_probe: Some(unstable_probe()),
        ..server_class_host()
    };
    let v = hostenv::evaluate(&host, &quiet_load(), &quiet_census());

    assert!(!v.publishable, "probe drift > 2% must block publication");
    assert!(
        !v.only_contention(),
        "clock drift is a host-class objection, not a contention one"
    );
    assert_eq!(v.host_class.len(), 1, "got: {:?}", v.host_class);
    assert!(
        v.host_class[0].contains("drift"),
        "the objection must mention drift: {}",
        v.host_class[0]
    );
    assert!(
        v.contention.is_empty(),
        "the host is otherwise quiet; no contention objections expected: {:?}",
        v.contention
    );
}

#[test]
fn stable_probe_just_under_threshold_is_admitted() {
    let host = HostProfile {
        clock_probe: Some(ClockProbe {
            samples: vec![1.0, 1.02, 0.98],
            mean_ns_per_unit: 1.0,
            max_drift_pct: 2.0,
        }),
        ..server_class_host()
    };
    let v = hostenv::evaluate(&host, &quiet_load(), &quiet_census());

    assert!(
        v.publishable,
        "drift exactly at the threshold must be admitted; objections: {:?}",
        v.host_class
    );
}

#[test]
fn objections_accumulate_rather_than_short_circuiting() {
    let host = HostProfile {
        cpu_model: "AMD Ryzen 7 7840HS w/ Radeon 780M Graphics".into(),
        cpus: 16,
        governor: Some("powersave".into()),
        boost: Some(true),
        isolated_cpus: String::new(),
        has_battery: true,
        temp_c: Some(69.8),
        clock_probe: Some(unstable_probe()),
    };
    let load = LoadSnapshot {
        load1: 17.24,
        load5: 13.26,
        load15: 10.25,
        running: 4,
    };
    let census = ProcessCensus {
        procs: vec![
            ProcSample {
                pid: 1,
                comm: "brave".into(),
                cpu_pct: 81.5,
                rss_kib: 353_280,
            },
            ProcSample {
                pid: 2,
                comm: "mysqld".into(),
                cpu_pct: 31.6,
                rss_kib: 2_521_088,
            },
        ],
        total_busy_pct: 247.0,
        steal_pct: 5.2,
    };
    let v = hostenv::evaluate(&host, &load, &census);

    assert!(!v.publishable);
    assert_eq!(v.host_class.len(), 3, "got: {:?}", v.host_class);
    assert_eq!(v.contention.len(), 3, "got: {:?}", v.contention);
}

#[test]
fn an_unparseable_load_average_fails_closed() {
    let load = LoadSnapshot {
        load1: f64::NAN,
        ..quiet_load()
    };
    let v = hostenv::evaluate(&server_class_host(), &load, &quiet_census());

    assert!(
        !v.publishable,
        "an unknown load average must fail closed, not be admitted"
    );
    assert_eq!(v.contention.len(), 1, "got: {:?}", v.contention);
}

#[test]
fn load_per_cpu_is_scale_free() {
    let load = LoadSnapshot {
        load1: 8.0,
        ..quiet_load()
    };
    assert!((load.per_cpu(16) - 0.5).abs() < f64::EPSILON);
    assert!((load.per_cpu(8) - 1.0).abs() < f64::EPSILON);
    assert!(
        load.per_cpu(0).is_nan(),
        "zero CPUs must not divide by zero"
    );
}

#[test]
fn verdict_json_carries_the_publishable_stamp_and_both_objection_classes() {
    let host = HostProfile {
        has_battery: true,
        ..server_class_host()
    };
    let load = LoadSnapshot {
        load1: 9.0,
        ..quiet_load()
    };
    let v = hostenv::evaluate(&host, &load, &quiet_census());
    let j = v.to_json();

    assert_eq!(j["publishable"], serde_json::json!(false));
    assert_eq!(j["host_class_objections"].as_array().map(Vec::len), Some(1));
    assert_eq!(j["contention_objections"].as_array().map(Vec::len), Some(1));
    assert_eq!(j["thresholds"]["max_prerun_load_per_cpu"], 0.05);
    assert!(j["thresholds"]["max_clock_drift_pct"].is_number());
    assert!(j["thresholds"]["min_steal_pct_objection"].is_number());
}

#[test]
fn live_capture_reports_a_coherent_host() {
    let host = HostProfile::capture();
    assert!(host.cpus > 0, "must see at least one CPU");
    assert!(
        !host.cpu_model.is_empty(),
        "cpu model must be populated (or explicitly 'unknown')"
    );

    let probe = host
        .clock_probe
        .as_ref()
        .expect("capture() must always run the clock probe");
    assert!(
        probe.mean_ns_per_unit > 0.0 && probe.mean_ns_per_unit.is_finite(),
        "probe mean must be positive and finite, got {}",
        probe.mean_ns_per_unit
    );
    assert!(
        probe.max_drift_pct.is_finite(),
        "probe max_drift_pct must be finite, got {}",
        probe.max_drift_pct
    );

    let load = LoadSnapshot::capture();
    assert!(
        load.load1 >= 0.0 && load.load1.is_finite(),
        "load1 must parse to a finite non-negative number, got {}",
        load.load1
    );
    assert!(load.per_cpu(host.cpus).is_finite());

    let census = ProcessCensus::capture(std::process::id());
    assert!(
        census.total_busy_pct >= 0.0 && census.total_busy_pct.is_finite(),
        "busy pct must be finite, got {}",
        census.total_busy_pct
    );
    assert!(
        census.steal_pct >= 0.0 && census.steal_pct.is_finite(),
        "steal_pct must be finite and non-negative, got {}",
        census.steal_pct
    );
    for w in census.procs.windows(2) {
        assert!(
            w[0].cpu_pct >= w[1].cpu_pct,
            "census must be sorted by CPU descending"
        );
    }
}
