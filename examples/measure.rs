//! Times the slow operations on a real file:
//! `cargo run --release --example measure -- capture.har`
use harscope::core::capture::Capture;
use harscope::core::filter::{Filter, Scope, TextQuery};
use harscope::core::redact::sanitized_har;
use std::time::Instant;

fn main() {
    let path = std::env::args().nth(1).expect("give a HAR file");
    let bytes = std::fs::read(path).expect("the file can be read");
    let start = Instant::now();
    let capture = Capture::parse(&bytes).expect("the file is a HAR file");
    println!(
        "parse {} sessions: {:?}",
        capture.sessions.len(),
        start.elapsed()
    );
    for scope in Scope::ALL {
        let query = TextQuery {
            text: "needle-42".into(),
            scope,
            ..Default::default()
        };
        let start = Instant::now();
        let hits = Filter {
            query,
            ..Default::default()
        }
        .apply(&capture.sessions)
        .unwrap();
        println!(
            "search {}: {} hits, {:?}",
            scope.label(),
            hits.len(),
            start.elapsed()
        );
    }
    let all: Vec<usize> = (0..capture.sessions.len()).collect();
    let start = Instant::now();
    let (bytes, summary) = sanitized_har(&capture, &all, false);
    println!(
        "sanitize: {} bytes, {summary:?}, {:?}",
        bytes.len(),
        start.elapsed()
    );
}
