#![cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]

#[path = "common/poll.rs"]
mod poll;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn heap_profiles(dir: &Path) -> Vec<PathBuf> {
    let mut profiles: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read the profile directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "heap"))
        .collect();
    profiles.sort();
    profiles
}

#[test]
fn a_profiling_server_writes_a_heap_profile_each_interval() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("bind to port 0")
        .local_addr()
        .expect("local addr")
        .port();
    let config = dir.path().join("hearth.yaml");
    std::fs::write(
        &config,
        format!(
            "storage:\n  data_dir: \"{}\"\n",
            dir.path().join("data").display()
        ),
    )
    .expect("write config");
    let conf = format!(
        "prof:true,lg_prof_sample:16,prof_prefix:{}",
        dir.path().join("hearth").display()
    );
    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["serve", "--dev", "--port", &port.to_string(), "--config"])
            .arg(&config)
            .env("_RJEM_MALLOC_CONF", conf)
            .env("HEARTH_HEAP_PROFILE_INTERVAL_SECS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hearth serve"),
    );

    let profiles = poll::blocking::eventually(Duration::from_secs(20), || {
        let profiles = heap_profiles(dir.path());
        if profiles.len() >= 2 {
            Ok(profiles)
        } else {
            Err(format!(
                "{} heap profiles at a 1 s interval: {profiles:?}",
                profiles.len()
            ))
        }
    });
    let first = std::fs::read_to_string(&profiles[0]).expect("read the first profile");
    assert!(
        first.starts_with("heap_v2/"),
        "{} is not a jemalloc heap profile: {:?}",
        profiles[0].display(),
        first.lines().next()
    );
}
