use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hearth_test_support::poll;

const OLD_KEY: &str = "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e";

const LOG: &str = "server.log";

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn commands_of_the_guide() -> Vec<String> {
    let guide = std::fs::read_to_string("docs/guides/config-migration.md").expect("guide");
    let (_, section) = guide
        .split_once("## Host-Key (Master-Key) Rotation")
        .expect("the section");
    let (section, _) = section.split_once("\n## ").expect("the next section");
    let blocks = section.split("```bash\n").skip(1);
    blocks
        .map(|block| block.split("```").next().expect("a block").to_string())
        .collect()
}

fn shell(dir: &Path, script: &str) -> Command {
    let mut bash = Command::new("bash");
    bash.arg("-ec")
        .arg(script)
        .env("HEARTH_BIN", env!("CARGO_BIN_EXE_hearth"))
        .env("HEARTH_DEV_DATA_DIR", dir.join("data"))
        .env("no_proxy", "127.0.0.1")
        .current_dir(dir);
    bash
}

fn serve(dir: &Path, port: u16, setup: &str, master_key: &str) -> Server {
    let script = format!(
        "{setup}\nprintenv HEARTH_MASTER_KEY > key\nexec \"$HEARTH_BIN\" serve --dev --port {port} --config hearth.yaml"
    );
    let log = std::fs::File::create(dir.join(LOG)).expect("log file");
    let child = shell(dir, &script)
        .env("HEARTH_MASTER_KEY", master_key)
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(log.try_clone().expect("log file")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn hearth");
    poll::blocking::eventually(Duration::from_secs(60), || {
        std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
    });
    Server(child)
}

fn output(dir: &Path, command: &str) -> String {
    let done = shell(dir, command).output().expect("run");
    String::from_utf8(done.stdout).expect("text")
}

#[test]
fn the_commands_of_the_guide_rotate_the_master_key() {
    let [new_key, check, clean_up] =
        <[String; 3]>::try_from(commands_of_the_guide()).expect("the guide has three commands");
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("hearth.yaml"),
        "metrics:\n  enabled: true\n",
    )
    .expect("write config");
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };
    let check = check.replace(":8420/", &format!(":{port}/"));
    let keys = || std::fs::read(dir.path().join("data/hearth.keys")).expect("hearth.keys");

    drop(serve(dir.path(), port, "", OLD_KEY));
    let before = keys();

    let server = serve(dir.path(), port, &new_key, OLD_KEY);
    poll::blocking::eventually(Duration::from_secs(60), || {
        let shown = output(dir.path(), &check);
        shown.ends_with(" 0\n").then_some(()).ok_or(shown)
    });
    let log = std::fs::File::open(dir.path().join(LOG)).expect("log");
    let mut lines = BufReader::new(log).lines().map_while(Result::ok);
    assert!(lines.any(|line| line.contains("the master key changed")));
    assert!(lines.any(|line| line.contains("every file is under the new storage key")));
    drop(server);
    let after = keys();
    assert_eq!(after.len(), before.len(), "one storage key is left");
    assert_ne!(after[2..18], before[2..18], "and it is a new one");

    let key = std::fs::read_to_string(dir.path().join("key")).expect("new key");
    assert_ne!(key.trim(), OLD_KEY);
    let _server = serve(dir.path(), port, &clean_up, key.trim());
    assert_eq!(keys(), after);
}
