//! Reads HAR files into a [`Capture`] made of [`Session`]s.
use serde_json::{Map, Value};
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Kind {
    Document,
    Script,
    Style,
    Image,
    Data,
    Font,
    Media,
    WebSocket,
    Other,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Document,
        Kind::Script,
        Kind::Style,
        Kind::Image,
        Kind::Data,
        Kind::Font,
        Kind::Media,
        Kind::WebSocket,
        Kind::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Document => "Document",
            Kind::Script => "Script",
            Kind::Style => "CSS",
            Kind::Image => "Image",
            Kind::Data => "XHR / data",
            Kind::Font => "Font",
            Kind::Media => "Media",
            Kind::WebSocket => "WebSocket",
            Kind::Other => "Other",
        }
    }

    fn detect(resource_type: &str, mime: &str, scheme: &str) -> Kind {
        if matches!(scheme, "ws" | "wss") {
            return Kind::WebSocket;
        }
        match resource_type {
            "document" => return Kind::Document,
            "script" => return Kind::Script,
            "stylesheet" => return Kind::Style,
            "image" => return Kind::Image,
            "xhr" | "fetch" => return Kind::Data,
            "font" => return Kind::Font,
            "media" => return Kind::Media,
            "websocket" => return Kind::WebSocket,
            _ => {}
        }
        let mime = mime.to_ascii_lowercase();
        if mime.contains("javascript") || mime.contains("ecmascript") {
            Kind::Script
        } else if mime.contains("html") {
            Kind::Document
        } else if mime.contains("css") {
            Kind::Style
        } else if mime.starts_with("image/") {
            Kind::Image
        } else if mime.contains("json") || mime.contains("xml") || mime.contains("grpc") {
            Kind::Data
        } else if mime.contains("font") {
            Kind::Font
        } else if mime.starts_with("audio/") || mime.starts_with("video/") {
            Kind::Media
        } else {
            Kind::Other
        }
    }
}

pub const PHASES: [&str; 7] = [
    "blocked", "dns", "connect", "ssl", "send", "wait", "receive",
];

/// One request together with its response, if it got one.
#[derive(Debug)]
pub struct Session {
    /// Position in the file, counted from 1. Never changes.
    pub number: usize,
    pub method: String,
    pub url: String,
    pub scheme: String,
    pub host: String,
    /// Path, query and fragment.
    pub path: String,
    /// 0 when there was no response.
    pub status: u16,
    pub status_text: String,
    pub protocol: String,
    pub mime: String,
    pub kind: Kind,
    /// Decoded size of the response body in bytes.
    pub size: u64,
    /// Total duration in milliseconds.
    pub duration: f64,
    /// Milliseconds since the Unix epoch.
    pub started: Option<f64>,
    /// Milliseconds per entry of [`PHASES`]. `connect` does not include `ssl`.
    pub phases: [f64; 7],
    pub error: String,
    /// The raw HAR record.
    pub entry: Value,
}

impl Session {
    pub fn request_headers(&self) -> Vec<(&str, &str)> {
        pairs(&self.entry["request"]["headers"])
    }
    pub fn response_headers(&self) -> Vec<(&str, &str)> {
        pairs(&self.entry["response"]["headers"])
    }
    pub fn query(&self) -> Vec<(&str, &str)> {
        pairs(&self.entry["request"]["queryString"])
    }
    pub fn is_error(&self) -> bool {
        self.status == 0 || self.status >= 400
    }
}

/// The name/value pairs of a HAR list such as `headers` or `queryString`.
pub fn pairs(list: &Value) -> Vec<(&str, &str)> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            Some((
                item["name"].as_str()?,
                item["value"].as_str().unwrap_or_default(),
            ))
        })
        .collect()
}

#[derive(Debug)]
pub struct Capture {
    pub sessions: Vec<Session>,
    /// What could not be read, in plain words.
    pub warnings: Vec<String>,
    /// The file without its entries, kept so that exports preserve it.
    root: Value,
}

impl Capture {
    pub fn parse(bytes: &[u8]) -> Result<Capture, String> {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let mut warnings = Vec::new();
        let text = String::from_utf8_lossy(bytes);
        if matches!(text, Cow::Owned(_)) {
            warnings.push(
                "The file is not valid UTF-8. Unreadable characters were replaced.".to_owned(),
            );
        }
        let (mut root, repaired) =
            parse_json(&text).map_err(|e| format!("This file is not valid JSON: {e}"))?;
        if repaired {
            warnings.push("Some text has broken characters, which were replaced.".to_owned());
        }

        let entries = match root.get_mut("log").and_then(|log| log.get_mut("entries")) {
            Some(Value::Array(entries)) => std::mem::take(entries),
            _ => return Err("This is not a HAR file: it has no log.entries list.".to_owned()),
        };
        let mut sessions = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            match read_entry(index + 1, entry) {
                Ok(session) => sessions.push(session),
                Err(why) => warnings.push(format!("Entry {} was skipped: {why}", index + 1)),
            }
        }
        Ok(Capture {
            sessions,
            warnings,
            root,
        })
    }

    /// Builds a HAR document from this capture's metadata and the given entries.
    pub fn to_har(&self, entries: Vec<Value>) -> Value {
        let mut root = self.root.clone();
        root["log"]["entries"] = Value::Array(entries);
        root
    }
}

/// Parses JSON, also when it has halves of characters such as `\ud83d`, which tools
/// write when they cut text in the middle of an emoji. Returns whether it had any.
pub fn parse_json(text: &str) -> serde_json::Result<(Value, bool)> {
    match serde_json::from_str(text) {
        Ok(value) => Ok((value, false)),
        Err(error) => match repair_surrogates(text) {
            Some(repaired) => Ok((serde_json::from_str(&repaired)?, true)),
            None => Err(error),
        },
    }
}

fn repair_surrogates(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let escape = |at: usize| {
        let hex = bytes.get(at..at + 6)?.strip_prefix(b"\\u")?;
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let mut out = String::new();
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            at += 1;
            continue;
        }
        match escape(at) {
            Some(0xD800..=0xDBFF) if matches!(escape(at + 6), Some(0xDC00..=0xDFFF)) => at += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&text[copied..at]);
                out.push_str("\\uFFFD");
                at += 6;
                copied = at;
            }
            // Skips the second of two backslashes too.
            _ => at += 2,
        }
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&text[copied..]);
    Some(out)
}

fn read_entry(number: usize, entry: Value) -> Result<Session, String> {
    if !entry.is_object() {
        return Err("it is not an object".to_owned());
    }
    let request = entry
        .get("request")
        .and_then(Value::as_object)
        .ok_or("it has no request")?;
    let url = text(request, "url");
    if url.is_empty() {
        return Err("its request has no URL".to_owned());
    }
    let empty = Map::new();
    let response = entry
        .get("response")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let content = response
        .get("content")
        .and_then(Value::as_object)
        .unwrap_or(&empty);

    let (scheme, host, path) = split_url(&url);
    let status = response
        .get("status")
        .and_then(number_of)
        .filter(|s| (0.0..1000.0).contains(s))
        .unwrap_or(0.0) as u16;
    let mime = text(content, "mimeType");
    let phases = read_phases(&entry["timings"]);
    let duration = entry
        .get("time")
        .and_then(number_of)
        .filter(|t| *t >= 0.0)
        .unwrap_or_else(|| phases.iter().sum());
    let size = [content.get("size"), response.get("bodySize")]
        .into_iter()
        .flatten()
        .filter_map(number_of)
        .find(|s| *s >= 0.0)
        .unwrap_or(0.0) as u64;
    let protocol = [response, request]
        .into_iter()
        .map(|part| text(part, "httpVersion"))
        .find(|p| !p.is_empty())
        .unwrap_or_default();
    let error = [response, entry.as_object().unwrap()]
        .into_iter()
        .map(|part| text(part, "_error"))
        .find(|e| !e.is_empty())
        .unwrap_or_default();

    Ok(Session {
        number,
        method: text(request, "method").to_ascii_uppercase(),
        kind: Kind::detect(
            entry["_resourceType"].as_str().unwrap_or_default(),
            &mime,
            &scheme,
        ),
        scheme,
        host,
        path,
        status,
        status_text: text(response, "statusText"),
        protocol,
        mime,
        size,
        duration,
        started: entry["startedDateTime"].as_str().and_then(parse_time),
        phases,
        error,
        url,
        entry,
    })
}

fn text(map: &Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Some tools write numbers as strings.
fn number_of(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .filter(|n: &f64| n.is_finite())
}

fn read_phases(timings: &Value) -> [f64; 7] {
    let mut phases = PHASES.map(|name| {
        timings
            .get(name)
            .and_then(number_of)
            .unwrap_or(0.0)
            .max(0.0)
    });
    // HAR counts TLS time as part of `connect`.
    if phases[2] >= phases[3] {
        phases[2] -= phases[3];
    }
    phases
}

/// Splits a URL into scheme, host (with port, without credentials) and the rest.
pub fn split_url(url: &str) -> (String, String, String) {
    let Some((scheme, rest)) = url.split_once("://") else {
        let scheme = url.split_once(':').map_or("", |(s, _)| s);
        return (scheme.to_ascii_lowercase(), String::new(), url.to_owned());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let path = if path.is_empty() { "/" } else { path };
    (
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        path.to_owned(),
    )
}

/// Parses an ISO 8601 date and time into milliseconds since the Unix epoch.
pub fn parse_time(text: &str) -> Option<f64> {
    let (date, time) = text.trim().split_once(['T', 't', ' '])?;
    let mut date = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1..=9999).contains(&year) {
        return None;
    }
    let (clock, offset) = match time.find(['Z', 'z', '+', '-']) {
        Some(at) => (&time[..at], &time[at..]),
        None => (time, ""),
    };
    let mut clock = clock.splitn(3, ':');
    let hours: f64 = clock.next()?.parse().ok()?;
    let minutes: f64 = clock.next()?.parse().ok()?;
    let seconds: f64 = clock.next().unwrap_or("0").parse().ok()?;
    let offset_minutes = match offset.as_bytes().first() {
        Some(sign @ (b'+' | b'-')) => {
            let digits: String = offset.chars().filter(char::is_ascii_digit).collect();
            let hours: f64 = digits.get(..2)?.parse().ok()?;
            let minutes: f64 = digits.get(2..4).unwrap_or("0").parse().ok()?;
            (hours * 60.0 + minutes) * if *sign == b'-' { -1.0 } else { 1.0 }
        }
        _ => 0.0,
    };
    // Days since the epoch in the proleptic Gregorian calendar.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100
        + day_of_year
        - 719_468;
    Some(
        days as f64 * 86_400_000.0
            + (hours * 3600.0 + (minutes - offset_minutes) * 60.0 + seconds) * 1000.0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: Value) -> Result<Capture, String> {
        Capture::parse(value.to_string().as_bytes())
    }

    #[test]
    fn loads_good_entries_and_reports_bad_ones() {
        let capture = parse(json!({"log": {"entries": [
            {"request": {"method": "get", "url": "https://a.test/x?y=1"},
             "response": {"status": 200, "content": {"size": 12, "mimeType": "application/json"}},
             "time": 30},
            "nonsense",
            {"response": {}},
            {"request": {"method": "GET"}},
            {"request": {"method": "GET", "url": "https://b.test"}}
        ]}}))
        .unwrap();
        assert_eq!(capture.sessions.len(), 2);
        assert_eq!(capture.warnings.len(), 3);
        assert!(capture.warnings[0].contains("Entry 2"));
        let first = &capture.sessions[0];
        assert_eq!(
            (first.method.as_str(), first.status, first.size),
            ("GET", 200, 12)
        );
        assert_eq!(
            (first.host.as_str(), first.path.as_str()),
            ("a.test", "/x?y=1")
        );
        assert_eq!(first.kind, Kind::Data);
        // Numbers refer to the position in the file.
        assert_eq!(capture.sessions[1].number, 5);
        assert_eq!(capture.sessions[1].status, 0);
    }

    #[test]
    fn accepts_byte_order_mark_and_bad_utf8() {
        let har = br#"{"log":{"entries":[{"request":{"url":"http://a/"}}]}}"#;
        let with_bom = [b"\xEF\xBB\xBF".as_slice(), har].concat();
        assert_eq!(Capture::parse(&with_bom).unwrap().sessions.len(), 1);
        let bad = b"{\"log\":{\"entries\":[],\"comment\":\"\xFF\"}}";
        assert_eq!(Capture::parse(bad).unwrap().warnings.len(), 1);
    }

    #[test]
    fn refuses_what_is_not_har() {
        assert!(
            Capture::parse(b"{oops")
                .unwrap_err()
                .contains("not valid JSON")
        );
        assert!(Capture::parse(b"[]").unwrap_err().contains("not a HAR"));
        assert!(Capture::parse(b"{}").unwrap_err().contains("not a HAR"));
    }

    #[test]
    fn export_keeps_metadata_and_field_order() {
        let source = json!({"log": {"version": "1.2", "creator": {"name": "z", "a": 1},
            "entries": [{"request": {"url": "http://a/"}, "_custom": true}]}});
        let capture = parse(source.clone()).unwrap();
        let entries = capture.sessions.iter().map(|s| s.entry.clone()).collect();
        assert_eq!(capture.to_har(entries).to_string(), source.to_string());
    }

    #[test]
    fn parses_times() {
        assert_eq!(parse_time("1970-01-01T00:00:00.000Z"), Some(0.0));
        assert_eq!(
            parse_time("2024-02-29T12:00:00Z"),
            Some(1_709_208_000_000.0)
        );
        assert_eq!(
            parse_time("2024-02-29T14:00:00.250+02:00"),
            Some(1_709_208_000_250.0)
        );
        assert_eq!(
            parse_time("2024-02-29T07:00:00-0500"),
            Some(1_709_208_000_000.0)
        );
        assert_eq!(parse_time("soon"), None);
        assert_eq!(parse_time("2024-13-01T00:00:00Z"), None);
    }

    #[test]
    fn splits_urls() {
        let parts = |u| split_url(u);
        assert_eq!(parts("HTTPS://u:p@A.test:8443?q").1, "a.test:8443");
        assert_eq!(parts("http://a.test").2, "/");
        assert_eq!(parts("data:text/plain,hi").0, "data");
    }

    #[test]
    fn tls_time_is_not_counted_twice() {
        let phases = read_phases(&json!({"connect": 50, "ssl": 30, "dns": -1, "wait": 5}));
        assert_eq!(phases, [0.0, 0.0, 20.0, 30.0, 0.0, 5.0, 0.0]);
    }

    #[test]
    fn opens_files_with_half_an_emoji() {
        let har = |title: &str| {
            format!(
                r#"{{"log":{{"entries":[{{"request":{{"url":"http://a/"}},"_t":"{title}"}}]}}}}"#
            )
        };
        let title = |text: &str| {
            let capture = Capture::parse(har(text).as_bytes()).unwrap();
            let title = capture.sessions[0].entry["_t"].as_str().unwrap().to_owned();
            (title, capture.warnings.len())
        };
        assert_eq!(title(r"a\ud83d"), ("a\u{FFFD}".to_owned(), 1));
        assert_eq!(title(r"\uDE00b"), ("\u{FFFD}b".to_owned(), 1));
        assert_eq!(title(r"\ud83d\ud83d\ude00"), ("\u{FFFD}😀".to_owned(), 1));
        // Whole ones, and escaped backslashes, are left alone.
        assert_eq!(title(r"\ud83d\ude00"), ("😀".to_owned(), 0));
        assert_eq!(title(r"\\ud83d \ud83d"), ("\\ud83d \u{FFFD}".to_owned(), 1));
    }
}
