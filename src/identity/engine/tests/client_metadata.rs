use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

use super::*;
use crate::identity::engine::client_metadata::MAX_CONCURRENT_READS;
use crate::identity::federation::{FedHttpRequest, FedHttpResponse, FederationHttpTransport};

struct SlowHost {
    started: mpsc::Sender<()>,
    answer: Mutex<mpsc::Receiver<()>>,
}

impl FederationHttpTransport for SlowHost {
    fn send(&self, _request: &FedHttpRequest) -> Result<FedHttpResponse, IdentityError> {
        self.started.send(()).expect("started");
        let _ = self
            .answer
            .lock()
            .expect("lock")
            .recv_timeout(Duration::from_secs(5));
        Ok(FedHttpResponse {
            status: 404,
            body: String::new(),
        })
    }
}

#[test]
fn a_server_reads_a_limited_number_of_documents_at_once() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "documents".to_string(),
            config: Some(RealmConfig {
                client_id_metadata_documents: true,
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let (started, reads) = mpsc::channel();
    let (answers, answer) = mpsc::channel();
    let host = SlowHost {
        started,
        answer: Mutex::new(answer),
    };
    let read = |n: usize| {
        engine.read_metadata_client(
            &realm,
            &UserId::generate(),
            &format!("https://n{n}.example.com/c"),
            &host,
        )
    };
    std::thread::scope(|scope| {
        for n in 0..MAX_CONCURRENT_READS {
            let read = &read;
            scope.spawn(move || read(n).expect_err("the host answers 404"));
        }
        for _ in 0..MAX_CONCURRENT_READS {
            reads.recv().expect("a read started");
        }
        let refusal = read(99).expect_err("one read too many").to_string();
        drop(answers);
        assert!(refusal.contains("too many"), "{refusal}");
    });
    let after = read(100).expect_err("the host answers 404").to_string();
    assert!(after.contains("did not answer 200"), "{after}");
}
