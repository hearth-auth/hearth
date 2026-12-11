//! GA audit 2026-09-28 OPS-13 — `serve --dev -c prod.yaml` opened the
//! production data directory.
//!
//! `--dev` honours a non-default `storage.data_dir` from the config file
//! (HEA-1805), and it runs with fsync off and the `fast_for_testing` Argon2
//! costs. Pointed at a production config it wrote unsynced records and weakly
//! hashed passwords into the production store.
//!
//! A production start now marks its data directory, and `--dev` refuses a
//! marked directory.

#![cfg(unix)]

#[path = "common/poll.rs"]
mod poll;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The marker a production start leaves in its data directory.
const MARKER: &str = ".hearth-production";

fn hearth_bin() -> PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// A production config that passes every start-up gate, storing in `data_dir`.
fn production_config(dir: &Path, data_dir: &Path, port: u16) -> PathBuf {
    let path = dir.join("prod.yaml");
    std::fs::write(
        &path,
        format!(
            "server:\n  bind_address: \"127.0.0.1\"\n  port: {port}\n  trust_forwarded_proto: true\n  \
             trusted_proxies: [\"127.0.0.1\"]\nstorage:\n  data_dir: \"{}\"\noidc:\n  \
             issuer: \"https://auth.example.com\"\nemail:\n  transport: smtp\n  from: \
             \"auth@example.com\"\n  smtp:\n    host: \"mail.example.com\"\n    port: 587\n\
             onboarding:\n  enabled: false\n",
            data_dir.display()
        ),
    )
    .expect("write config");
    path
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    fn output(&mut self) -> String {
        use std::io::Read as _;

        let mut stdout = Vec::new();
        if let Some(mut pipe) = self.0.stdout.take() {
            pipe.read_to_end(&mut stdout).expect("collect stdout");
        }
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.0.stderr.take() {
            pipe.read_to_end(&mut stderr).expect("collect stderr");
        }
        format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    }
}

#[track_caller]
fn wait_for_port(port: u16, timeout: Duration) {
    poll::blocking::eventually(timeout, || {
        std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
    });
}

/// A production start marks its data directory.
#[test]
fn a_production_start_marks_its_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let port = free_port();
    let config = production_config(dir.path(), &data_dir, port);

    let server = Server(
        Command::new(hearth_bin())
            .args(["serve", "-c"])
            .arg(&config)
            .env("HEARTH_MASTER_KEY", "22".repeat(32))
            .env("HEARTH_KEK", "33".repeat(32))
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn production server"),
    );
    wait_for_port(port, Duration::from_secs(30));
    drop(server);

    assert!(
        data_dir.join(MARKER).exists(),
        "a production start must leave {MARKER} in its data directory"
    );
}

/// `--dev` pointed at a marked directory refuses to start, before it writes.
#[test]
fn dev_mode_refuses_a_production_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("mkdir");
    std::fs::write(data_dir.join(MARKER), "").expect("mark");
    let port = free_port();
    let config = production_config(dir.path(), &data_dir, port);

    let mut server = Server(
        Command::new(hearth_bin())
            .args(["serve", "--dev", "--port", &port.to_string(), "-c"])
            .arg(&config)
            .env_remove("HEARTH_DEV_DATA_DIR")
            .env("RUST_LOG", "warn")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run hearth"),
    );
    let status = poll::blocking::eventually(Duration::from_secs(20), || {
        server.0.try_wait().expect("try_wait").ok_or(
            "--dev must refuse a data directory a production server has used; it is still running",
        )
    });
    let text = server.output();

    assert!(
        !status.success(),
        "--dev must refuse (exit non-zero) a data directory a production server has used"
    );
    assert!(
        text.contains(MARKER),
        "the refusal must name the marker file so the operator knows why; got:\n{text}"
    );
    let wal_written = std::fs::read_dir(&data_dir)
        .expect("read data dir")
        .filter_map(Result::ok)
        .any(|e| e.file_name() != MARKER);
    assert!(
        !wal_written,
        "--dev must refuse before writing anything into the production data directory"
    );
}

/// The control: an unmarked directory from a dev config still works (HEA-1805).
#[test]
fn dev_mode_still_uses_an_unmarked_config_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("dev-data");
    let port = free_port();
    let config = dir.path().join("dev.yaml");
    std::fs::write(
        &config,
        format!("storage:\n  data_dir: \"{}\"\n", data_dir.display()),
    )
    .expect("write config");

    let server = Server(
        Command::new(hearth_bin())
            .args(["serve", "--dev", "--port", &port.to_string(), "-c"])
            .arg(&config)
            .env_remove("HEARTH_DEV_DATA_DIR")
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dev server"),
    );
    wait_for_port(port, Duration::from_secs(30));
    drop(server);
    assert!(
        !data_dir.join(MARKER).exists(),
        "a dev start must not mark its data directory as production"
    );
}
