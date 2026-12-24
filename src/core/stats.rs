//! Totals for a group of sessions.
use super::capture::{PHASES, Session};
use std::collections::BTreeMap;

#[derive(Debug, Default, PartialEq)]
pub struct Stats {
    pub count: usize,
    pub errors: usize,
    pub bytes: u64,
    /// From the first start to the last finish, in milliseconds.
    pub elapsed: f64,
    /// Sum of all durations, in milliseconds.
    pub total_duration: f64,
    pub phases: [f64; PHASES.len()],
    pub by_status: BTreeMap<u16, usize>,
    /// Label, count and bytes, largest first.
    pub by_kind: Vec<(String, usize, u64)>,
    pub by_host: Vec<(String, usize, u64)>,
}

impl Stats {
    pub fn of<'a>(sessions: impl Iterator<Item = &'a Session>) -> Stats {
        let mut stats = Stats::default();
        let mut span: Option<(f64, f64)> = None;
        let mut kinds = BTreeMap::new();
        let mut hosts = BTreeMap::new();
        for s in sessions {
            stats.count += 1;
            stats.errors += usize::from(s.is_error());
            stats.bytes += s.size;
            stats.total_duration += s.duration;
            for (sum, phase) in stats.phases.iter_mut().zip(s.phases) {
                *sum += phase;
            }
            *stats.by_status.entry(s.status).or_default() += 1;
            for (map, key) in [(&mut kinds, s.kind.label()), (&mut hosts, s.host.as_str())] {
                let group: &mut (usize, u64) = map.entry(key).or_default();
                group.0 += 1;
                group.1 += s.size;
            }
            if let Some(start) = s.started {
                let end = start + s.duration;
                let (first, last) = span.unwrap_or((start, end));
                span = Some((first.min(start), last.max(end)));
            }
        }
        stats.elapsed = span.map_or(0.0, |(first, last)| last - first);
        let ranked = |map: BTreeMap<&str, (usize, u64)>| {
            let mut list: Vec<_> = map
                .into_iter()
                .map(|(key, (n, bytes))| (key.to_owned(), n, bytes))
                .collect();
            list.sort_by_key(|(_, _, bytes)| std::cmp::Reverse(*bytes));
            list
        };
        stats.by_kind = ranked(kinds);
        stats.by_host = ranked(hosts);
        stats
    }
}

pub fn format_bytes(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{:.1} KB", bytes as f64 / 1e3),
        _ => format!("{:.2} MB", bytes as f64 / 1e6),
    }
}

pub fn format_ms(ms: f64) -> String {
    if ms >= 1000.0 {
        format!("{:.2} s", ms / 1000.0)
    } else if ms >= 10.0 || ms == 0.0 {
        format!("{ms:.0} ms")
    } else {
        format!("{ms:.1} ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capture::Capture;
    use serde_json::json;

    #[test]
    fn sums_up() {
        let har = json!({"log": {"entries": [
            {"startedDateTime": "2024-01-01T00:00:00Z", "time": 100,
             "request": {"url": "http://a/"},
             "response": {"status": 200, "content": {"size": 10}}, "timings": {"wait": 90}},
            {"startedDateTime": "2024-01-01T00:00:00.050Z", "time": 200,
             "request": {"url": "http://b/"},
             "response": {"status": 404, "content": {"size": 500}}, "timings": {"wait": 10}}
        ]}});
        let capture = Capture::parse(har.to_string().as_bytes()).unwrap();
        let stats = Stats::of(capture.sessions.iter());
        assert_eq!((stats.count, stats.errors, stats.bytes), (2, 1, 510));
        assert_eq!((stats.elapsed, stats.total_duration), (250.0, 300.0));
        assert_eq!(stats.phases[5], 100.0);
        assert_eq!(stats.by_host[0], ("b".to_owned(), 1, 500));
        assert_eq!(Stats::of([].iter()), Stats::default());
    }
}
