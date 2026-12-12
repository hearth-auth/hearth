#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct ServerOutput {
    lines: Arc<Mutex<Vec<String>>>,
}

impl ServerOutput {
    pub fn capture(&self, stream: impl Read + Send + 'static) {
        self.capture_with(stream, |_| {});
    }

    pub fn capture_with(
        &self,
        stream: impl Read + Send + 'static,
        mut on_line: impl FnMut(&str) + Send + 'static,
    ) {
        let lines = Arc::clone(&self.lines);
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                on_line(&line);
                lines.lock().expect("server output lock").push(line);
            }
        });
    }

    pub fn tail(&self, n: usize) -> String {
        let lines = self.lines.lock().expect("server output lock");
        lines[lines.len().saturating_sub(n)..].join("\n")
    }
}
