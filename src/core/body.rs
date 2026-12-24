//! Decodes and lays out message bodies.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Body {
    pub bytes: Vec<u8>,
    pub mime: String,
}

/// Decodes base64 as written by HAR tools, which sometimes wrap lines.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok().or_else(|| {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        STANDARD.decode(compact).ok()
    })
}

pub fn is_base64(content: &Value) -> bool {
    content["encoding"]
        .as_str()
        .is_some_and(|e| e.eq_ignore_ascii_case("base64"))
}

pub fn response_body(entry: &Value) -> Body {
    let content = &entry["response"]["content"];
    let text = content["text"].as_str().unwrap_or_default();
    let decoded = is_base64(content).then(|| decode_base64(text)).flatten();
    Body {
        bytes: decoded.unwrap_or_else(|| text.as_bytes().to_vec()),
        mime: content["mimeType"].as_str().unwrap_or_default().to_owned(),
    }
}

pub fn request_body(entry: &Value) -> Body {
    let data = &entry["request"]["postData"];
    let text = match data["text"].as_str() {
        Some(text) if !text.is_empty() => text.to_owned(),
        _ => super::capture::pairs(&data["params"])
            .iter()
            .map(|(name, value)| format!("{}={}", encode_form(name), encode_form(value)))
            .collect::<Vec<_>>()
            .join("&"),
    };
    Body {
        bytes: text.into_bytes(),
        mime: data["mimeType"].as_str().unwrap_or_default().to_owned(),
    }
}

pub fn encode_form(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Splits `a=1&b=2` and decodes both sides.
pub fn parse_form(text: &str) -> Vec<(String, String)> {
    let decode = |part: &str| {
        let bytes = part.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = bytes
                .get(i + 1..i + 3)
                .filter(|_| bytes[i] == b'%')
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match hex {
                Some(byte) => {
                    out.push(byte);
                    i += 2;
                }
                None if bytes[i] == b'+' => out.push(b' '),
                None => out.push(bytes[i]),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

impl Body {
    /// The body as text, or `None` when it looks binary.
    pub fn as_text(&self) -> Option<Cow<'_, str>> {
        let head = &self.bytes[..self.bytes.len().min(4096)];
        if head.contains(&0) {
            return None;
        }
        match std::str::from_utf8(&self.bytes) {
            Ok(text) => Some(Cow::Borrowed(text)),
            // Text in an older encoding still has mostly printable bytes.
            Err(_) => {
                let printable = |b: &&u8| matches!(**b, b' '..=b'~' | b'\t' | b'\r' | b'\n');
                let share = head.iter().filter(printable).count() * 10 / head.len().max(1);
                (share >= 8).then(|| String::from_utf8_lossy(&self.bytes))
            }
        }
    }

    pub fn pretty_json(&self) -> Option<String> {
        let text = std::str::from_utf8(&self.bytes).ok()?.trim_start();
        // Skip the prefix some servers add against JSON hijacking.
        let text = text.strip_prefix(")]}'").unwrap_or(text).trim_start();
        if !text.starts_with(['{', '[']) {
            return None;
        }
        serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
        Some(indent_json(text))
    }

    pub fn is_image(&self) -> bool {
        image::guess_format(&self.bytes).is_ok()
    }

    pub fn hex_rows(&self) -> usize {
        self.bytes.len().div_ceil(16)
    }

    pub fn hex_row(&self, row: usize) -> String {
        let start = row * 16;
        let chunk = &self.bytes[start..self.bytes.len().min(start + 16)];
        let mut line = format!("{start:08X}  ");
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => line.push_str(&format!("{b:02X} ")),
                None => line.push_str("   "),
            }
            if i == 7 {
                line.push(' ');
            }
        }
        line.push(' ');
        line.extend(chunk.iter().map(|b| match b {
            b' '..=b'~' => *b as char,
            _ => '.',
        }));
        line
    }
}

/// Lays out valid JSON. Works on the text itself, so that repeated names and
/// long numbers are shown as they were sent.
fn indent_json(text: &str) -> String {
    fn new_line(out: &mut String, depth: usize) {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", depth));
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() * 2);
    let mut depth = 0;
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        at += 1;
        match bytes[start] {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'"' => {
                while bytes[at] != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
                let raw = &text[start..at];
                // Show \u00e9 as é. Halves of characters stay as they are.
                let decoded = serde_json::from_str::<String>(raw)
                    .ok()
                    .filter(|_| raw.contains('\\'))
                    .and_then(|s| serde_json::to_string(&s).ok());
                out.push_str(decoded.as_deref().unwrap_or(raw));
            }
            open @ (b'{' | b'[') => {
                out.push(open as char);
                while bytes[at].is_ascii_whitespace() {
                    at += 1;
                }
                if matches!(bytes[at], b'}' | b']') {
                    out.push(bytes[at] as char);
                    at += 1;
                } else {
                    depth += 1;
                    new_line(&mut out, depth);
                }
            }
            close @ (b'}' | b']') => {
                depth -= 1;
                new_line(&mut out, depth);
                out.push(close as char);
            }
            b',' => {
                out.push(',');
                new_line(&mut out, depth);
            }
            b':' => out.push_str(": "),
            other => out.push(other as char),
        }
    }
    out
}

/// Splits text into display lines, breaking very long ones so that minified
/// files stay fast to draw. Returns byte ranges.
pub fn display_lines(text: &str) -> Vec<std::ops::Range<usize>> {
    const LONGEST: usize = 400;
    let mut lines = Vec::new();
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let end = start + line.trim_end_matches(['\n', '\r']).len();
        let mut from = start;
        while end - from > LONGEST {
            let mut to = from + LONGEST;
            while !text.is_char_boundary(to) {
                to -= 1;
            }
            lines.push(from..to);
            from = to;
        }
        lines.push(from..end);
        start += line.len();
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_base64_responses() {
        let body = |content| response_body(&json!({"response": {"content": content}})).bytes;
        assert_eq!(
            body(json!({"text": "aGVs\r\nbG8=", "encoding": "base64"})),
            b"hello"
        );
        assert_eq!(body(json!({"text": "aGVsbG8="})), b"aGVsbG8=");
        assert_eq!(
            body(json!({"text": "not base64!", "encoding": "base64"})),
            b"not base64!"
        );
        assert_eq!(body(json!({})), b"");
    }

    #[test]
    fn builds_form_bodies_from_params() {
        let entry = json!({"request": {"postData": {"params": [
            {"name": "a b", "value": "1&2"}, {"name": "é", "value": ""}]}}});
        assert_eq!(request_body(&entry).bytes, b"a+b=1%262&%C3%A9=");
    }

    #[test]
    fn parses_forms() {
        let form = parse_form("a+b=1%262&%C3%A9=&odd=100%&x");
        let expected = [("a b", "1&2"), ("é", ""), ("odd", "100%"), ("x", "")];
        assert_eq!(form, expected.map(|(n, v)| (n.to_owned(), v.to_owned())));
    }

    #[test]
    fn tells_text_from_binary() {
        let body = |bytes: &[u8]| Body {
            bytes: bytes.to_vec(),
            mime: String::new(),
        };
        assert!(
            body(b"caf\xE9 au lait, s'il vous plait")
                .as_text()
                .is_some()
        );
        assert!(body(b"\x89PNG\r\n\x1a\n\0\0").as_text().is_none());
        assert!(body(b"").as_text().is_some());
    }

    #[test]
    fn formats_json() {
        let pretty = |text: &str| {
            Body {
                bytes: text.into(),
                mime: String::new(),
            }
            .pretty_json()
        };
        assert_eq!(
            pretty(")]}'\n{\"b\":1,\"a\":2}").unwrap(),
            "{\n  \"b\": 1,\n  \"a\": 2\n}"
        );
        assert_eq!(pretty("{\"a\":1} trailing"), None);
        assert_eq!(pretty("hello"), None);
    }

    #[test]
    fn formats_hex() {
        let body = Body {
            bytes: b"0123456789abcdef\x00z".to_vec(),
            mime: String::new(),
        };
        assert_eq!(body.hex_rows(), 2);
        assert!(body.hex_row(0).ends_with("0123456789abcdef"));
        assert!(body.hex_row(1).starts_with("00000010  00 7A "));
        assert!(body.hex_row(1).ends_with(".z"));
        assert_eq!(body.hex_row(0).len(), body.hex_row(1).len() + 14);
    }

    #[test]
    fn breaks_long_lines_between_characters() {
        let text = format!("a\r\n\n{}\nend", "é".repeat(500));
        let lines: Vec<&str> = display_lines(&text).into_iter().map(|r| &text[r]).collect();
        assert_eq!(lines[..2], ["a", ""]);
        assert_eq!(lines[2..5].concat(), "é".repeat(500));
        assert_eq!(lines[5], "end");
    }

    #[test]
    fn json_view_shows_what_was_sent() {
        let pretty = |text: &str| {
            Body {
                bytes: text.into(),
                mime: String::new(),
            }
            .pretty_json()
            .unwrap()
        };
        assert_eq!(pretty(r#"{"a":1,"a":2}"#), "{\n  \"a\": 1,\n  \"a\": 2\n}");
        assert_eq!(
            pretty("[123456789012345678901234567890,1.10]"),
            "[\n  123456789012345678901234567890,\n  1.10\n]"
        );
        assert_eq!(
            pretty(r#"[ {} , [ ], "{,:\"\u00e9", "\ud83d", true]"#),
            "[\n  {},\n  [],\n  \"{,:\\\"é\",\n  \"\\ud83d\",\n  true\n]"
        );
    }
}
