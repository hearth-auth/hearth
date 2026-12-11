#[cfg(all(unix, feature = "dev-endpoints"))]
#[path = "support/server_output.rs"]
mod server_output;

#[cfg(unix)]
#[path = "common/poll.rs"]
mod poll;

#[cfg(unix)]
mod sigterm {
    use super::poll;
    #[cfg(feature = "dev-endpoints")]
    use super::server_output::ServerOutput;
    #[cfg(feature = "dev-endpoints")]
    use std::io::{Read, Write};
    use std::net::TcpListener;
    #[cfg(feature = "dev-endpoints")]
    use std::net::TcpStream;
    use std::process::{Child, Command};
    #[cfg(feature = "dev-endpoints")]
    use std::sync::mpsc::Receiver;
    use std::time::Duration;

    fn find_available_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind to port 0");
        listener.local_addr().expect("local addr").port()
    }

    fn hearth_bin() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
    }

    fn start_server_dev(port: u16) -> Child {
        Command::new(hearth_bin())
            .args(["serve", "--dev", "--port", &port.to_string()])
            .env("RUST_LOG", "warn")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn hearth server")
    }

    #[cfg(feature = "dev-endpoints")]
    fn start_server_dev_traced(port: u16) -> Child {
        Command::new(hearth_bin())
            .args(["serve", "--dev", "--port", &port.to_string()])
            .env("RUST_LOG", "warn,tower_http::trace=debug")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hearth server")
    }

    #[cfg(feature = "dev-endpoints")]
    fn watch_for_request_start(child: &mut Child, output: &ServerOutput) -> Receiver<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        output.capture_with(
            child.stdout.take().expect("server stdout must be piped"),
            move |line| {
                if line.contains("started processing request") {
                    let _ = tx.send(());
                }
            },
        );
        output.capture(child.stderr.take().expect("server stderr must be piped"));
        rx
    }

    #[track_caller]
    fn wait_for_server(port: u16, timeout: Duration) {
        poll::blocking::eventually(timeout, || {
            std::net::TcpStream::connect(format!("127.0.0.1:{port}")).map(drop)
        });
    }

    fn send_sigterm(pid: u32) {
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("send SIGTERM");
    }

    struct KillOnDrop<'a>(&'a mut Child);

    impl Drop for KillOnDrop<'_> {
        fn drop(&mut self) {
            let _ = self.0.kill();
        }
    }

    #[track_caller]
    fn wait_for_exit(child: &mut Child, deadline: Duration) -> std::process::ExitStatus {
        let child = KillOnDrop(child);
        poll::blocking::eventually(deadline, || {
            child
                .0
                .try_wait()
                .expect("try_wait")
                .ok_or("server has not exited after SIGTERM")
        })
    }

    #[tokio::test]
    async fn sigterm_exits_zero() {
        let port = find_available_port();
        let mut child = start_server_dev(port);

        wait_for_server(port, Duration::from_secs(20));

        send_sigterm(child.id());

        let status = wait_for_exit(&mut child, Duration::from_secs(15));

        assert_eq!(
            status.code(),
            Some(0),
            "SIGTERM must trigger graceful drain and the process must exit 0 \
             (without the fix the process is killed by signal and status.code() is None)"
        );
    }

    #[cfg(feature = "dev-endpoints")]
    #[test]
    fn sigterm_does_not_abort_inflight_http_request() {
        let port = find_available_port();
        let mut child = start_server_dev_traced(port);
        let output = ServerOutput::default();
        let request_started = watch_for_request_start(&mut child, &output);

        wait_for_server(port, Duration::from_secs(20));

        let pid = child.id();

        let mut stream =
            TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect to server");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("set read timeout");
        let request = format!(
            "POST /admin/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .expect("write bootstrap request");
        stream.flush().expect("flush bootstrap request");

        request_started
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| {
                panic!(
                    "server must log that it started processing the bootstrap request\n\
                     --- server output, last 80 lines ---\n{}",
                    output.tail(80)
                )
            });

        send_sigterm(pid);

        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap_or_else(|e| {
            panic!(
                "in-flight bootstrap request must complete cleanly during graceful drain; \
                 a read error here means SIGTERM aborted the request: {e}\n\
                 --- server output, last 80 lines ---\n{}",
                output.tail(80)
            )
        });
        let head = String::from_utf8_lossy(&response);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "bootstrap should return 200 when the server drains cleanly, got: {}\n\
             --- server output, last 80 lines ---\n{}",
            head.lines().next().unwrap_or("<empty response>"),
            output.tail(80)
        );

        let status = wait_for_exit(&mut child, Duration::from_secs(15));
        assert_eq!(
            status.code(),
            Some(0),
            "SIGTERM must produce exit code 0 after the drain completes"
        );
    }
}
