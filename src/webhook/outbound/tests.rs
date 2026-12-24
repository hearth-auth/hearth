use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use super::{agent_for_one_call, config, text, MAX_ANSWER_BYTES};

const WHOLE_CALL: Duration = Duration::from_secs(1);

fn serve(first: &'static [u8], then: impl FnMut() -> Vec<u8> + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    let mut then = then;
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.read(&mut [0; 4096]);
        let _ = stream.write_all(first);
        while stream.write_all(&then()).is_ok() {}
    });
    address
}

fn slowly(byte: u8) -> impl FnMut() -> Vec<u8> + Send + 'static {
    move || {
        std::thread::sleep(Duration::from_millis(100));
        vec![byte]
    }
}

fn call(url: &str) -> Result<String, ureq::Error> {
    let agent = agent_for_one_call(config(WHOLE_CALL, WHOLE_CALL).build());
    text(agent.get(url).call()?)
}

#[test]
fn an_answer_that_trickles_ends_at_the_time_limit() {
    let cases: [(&str, &str, &'static [u8], u8); 4] = [
        ("status line", "http", b"HTTP/1.1 200 ", b'x'),
        ("header", "http", b"HTTP/1.1 200 OK\r\nX-Long: ", b'x'),
        (
            "body",
            "http",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n",
            b'x',
        ),
        ("TLS handshake", "https", b"\x16\x03\x03\x3f\xff\x02", 0),
    ];
    let calls = cases.map(|(name, scheme, first, byte)| {
        let url = format!("{scheme}://{}/", serve(first, slowly(byte)));
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let answer = call(&url);
            done.send((answer, start.elapsed()))
        });
        (name, result)
    });
    let give_up = Instant::now() + WHOLE_CALL * 4;
    let outcomes = calls.map(|(name, result)| {
        let left = give_up.saturating_duration_since(Instant::now());
        match result.recv_timeout(left) {
            Ok((Err(ureq::Error::Timeout(_) | ureq::Error::Io(_)), took))
                if took >= WHOLE_CALL / 2 =>
            {
                format!("{name}: ended")
            }
            Ok((answer, took)) => format!("{name}: {answer:?} after {took:?}"),
            Err(_) => format!("{name}: goes on after its time limit"),
        }
    });
    assert_eq!(outcomes, cases.map(|(name, ..)| format!("{name}: ended")));
}

#[test]
fn an_answer_above_the_size_limit_is_refused() {
    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    let mut sent = 0;
    let address = serve(head, move || {
        sent += 1;
        assert!(sent < 100, "the caller reads on");
        vec![b'x'; usize::try_from(MAX_ANSWER_BYTES / 8).expect("size")]
    });
    let answer = call(&format!("http://{address}/"));
    assert!(
        matches!(answer, Err(ureq::Error::BodyExceedsLimit(_))),
        "{:?}",
        answer.map(|body| body.len())
    );
}

#[test]
fn an_ordinary_answer_arrives_whole() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let address = serve(head, Vec::new);
    let answer = call(&format!("http://{address}/")).expect("answer");
    assert_eq!(answer, "hello");
}
