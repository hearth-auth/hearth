#![cfg(all(unix, feature = "dev-endpoints"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hearth_test_support::poll;

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start(config: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("free port");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        let child = Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(["serve", "--dev", "--port", &port.to_string(), "--config"])
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the server");
        let server = Self { child, port };
        poll::blocking::eventually(Duration::from_secs(30), || {
            TcpStream::connect(("127.0.0.1", port)).map(drop)
        });
        server
    }

    fn request(&self, method: &str, path: &str, cookies: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nCookie: {cookies}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n",
            port = self.port
        )
        .expect("send");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("answer");
        String::from_utf8_lossy(&answer).into_owned()
    }

    fn console_status(&self, cookies: &str) -> String {
        let answer = self.request("GET", "/ui/admin/realms", cookies);
        answer.lines().next().unwrap_or_default().to_string()
    }

    fn stop(mut self) {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.expect("kill").success());
        assert!(self.child.wait().expect("exit").success());
    }
}

fn cookies_of(answer: &str) -> String {
    let cookies = answer.lines().filter_map(|line| {
        let (name, value) = line.split_once(": ")?;
        let pair = value.split(';').next()?;
        name.eq_ignore_ascii_case("set-cookie").then_some(pair)
    });
    cookies.collect::<Vec<_>>().join("; ")
}

#[test]
fn a_browser_stays_signed_in_when_another_process_serves_the_same_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("hearth.yaml");
    let data = dir.path().join("data");
    std::fs::write(
        &config,
        format!("storage:\n  data_dir: \"{}\"\n", data.display()),
    )
    .expect("config");

    let first = Server::start(&config);
    let cookies = cookies_of(&first.request("POST", "/dev/sign-in/console", ""));
    assert_eq!(first.console_status(&cookies), "HTTP/1.1 200 OK");
    assert_ne!(first.console_status(""), "HTTP/1.1 200 OK");
    first.stop();

    let second = Server::start(&config);
    assert_eq!(second.console_status(&cookies), "HTTP/1.1 200 OK");
}
