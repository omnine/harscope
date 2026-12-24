//! Removes secrets from HAR entries. This is best effort: it recognizes
//! secrets by where they are, what they are called and what they look like.
use super::body;
use super::capture::Capture;
use regex::{Captures, Regex};
use serde_json::Value;
use std::sync::LazyLock;

pub const MARK: &str = "[REDACTED]";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub cookies: usize,
    pub headers: usize,
    pub fields: usize,
    pub tokens: usize,
    pub bodies: usize,
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern")
}

/// Something every pattern below needs. Most text has none of it and is done quickly.
static SUSPECT: LazyLock<Regex> = LazyLock::new(|| regex(r"[:=]|eyJ|(?i:bearer|basic)"));
static JWT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){1,3}"));
static CREDENTIALS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)\b(Bearer|Basic)(\s+|%20)([A-Za-z0-9._~+/-]{8,}=*)"));
/// `"name": "value"`, also with the quotes escaped, for text that is not valid JSON.
static JSON_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(\\*["'])([\w.\-]{1,64})(\\*["']\s*:\s*)(?:(")((?:[^"\\]|\\.)*)(")|(\\")(.*?)(\\")|(')((?:[^'\\]|\\.)*)(')|()(-?\d[\d.]*)())"#,
    )
});
/// `name=value` in addresses and forms.
static PAIR: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(^|[?&;#\s"'])([\w.\-\[\]%]{1,64})=([^&\s"'<>;#\\]+)"#));
static PASSWORD_IN_URL: LazyLock<Regex> = LazyLock::new(|| regex(r#"(\w://)[^/\s"'@?#]+@"#));
static PART_NAME: LazyLock<Regex> = LazyLock::new(|| regex(r#"(?i)\bname="?([^";\r\n]+)"#));

/// Whether a field with this name is likely to hold a secret.
pub fn is_secret_name(name: &str) -> bool {
    let name: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    const EXACT: [&str; 15] = [
        "code",
        "auth",
        "sid",
        "pin",
        "otp",
        "sig",
        "pass",
        "key",
        "cvv",
        "cvc",
        "ssn",
        "totp",
        "mfa",
        "assertion",
        "cookie",
    ];
    const PARTS: [&str; 22] = [
        "password",
        "passwd",
        "passcode",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "subscriptionkey",
        "authkey",
        "credential",
        "authorization",
        "sessionid",
        "sessid",
        "signature",
        "jwt",
        "csrf",
        "xsrf",
        "saml",
        "codeverifier",
    ];
    name != "tokentype"
        && (EXACT.contains(&name.as_str()) || PARTS.iter().any(|p| name.contains(p)))
}

/// Redacts any HAR value that is not an entry, such as the list of pages.
pub fn sweep(value: &mut Value, summary: &mut Summary) {
    match value {
        Value::String(text) => *text = redact_text(text, summary),
        Value::Array(items) => items.iter_mut().for_each(|item| sweep(item, summary)),
        Value::Object(map) => map.values_mut().for_each(|item| sweep(item, summary)),
        _ => {}
    }
}

pub fn redact_entry(entry: &mut Value, drop_bodies: bool, summary: &mut Summary) {
    for side in ["request", "response"] {
        let Some(message) = entry.get_mut(side).filter(|m| m.is_object()) else {
            continue;
        };
        each(message, "cookies", |cookie| {
            if hide(cookie.get_mut("value")) {
                summary.cookies += 1;
            }
        });
        each(message, "headers", |header| redact_header(header, summary));
        each(message, "queryString", |param| redact_param(param, summary));
    }

    if let Some(post) = entry
        .pointer_mut("/request/postData")
        .filter(|p| p.is_object())
    {
        if drop_bodies {
            if post["text"].as_str().is_some_and(|t| !t.is_empty())
                || post["params"].as_array().is_some_and(|p| !p.is_empty())
            {
                summary.bodies += 1;
            }
            post["text"] = Value::from("");
            post["params"] = Value::Array(Vec::new());
        } else {
            each(post, "params", |param| redact_param(param, summary));
            let mime = post["mimeType"].as_str().unwrap_or_default().to_owned();
            if let Some(Value::String(text)) = post.get_mut("text") {
                *text = redact_body(text, &mime, summary);
            }
        }
    }

    if let Some(content) = entry
        .pointer_mut("/response/content")
        .filter(|c| c.is_object())
    {
        if drop_bodies {
            if let Some(map) = content.as_object_mut()
                && map.remove("text").is_some_and(|t| t != "")
            {
                map.remove("encoding");
                summary.bodies += 1;
            }
        } else {
            redact_content(content, summary);
        }
    }

    // WebSocket messages, under the name Chrome uses.
    if drop_bodies {
        if let Some(Value::Array(messages)) = entry.get_mut("_webSocketMessages") {
            summary.bodies += messages.len();
            messages.clear();
        }
    } else {
        each(entry, "_webSocketMessages", |message| {
            if let Some(Value::String(data)) = message.get_mut("data") {
                *data = redact_body(data, "", summary);
            }
        });
    }
    // Everything else: addresses, call stacks, custom fields. Large bodies were done above.
    if let Some(map) = entry.as_object_mut() {
        for (key, value) in map {
            match key.as_str() {
                "request" | "response" => {
                    for (key, value) in value.as_object_mut().into_iter().flatten() {
                        if !matches!(
                            key.as_str(),
                            "postData" | "content" | "cookies" | "headers" | "queryString"
                        ) {
                            sweep(value, summary);
                        }
                    }
                }
                "_webSocketMessages" => {}
                _ => sweep(value, summary),
            }
        }
    }
}

fn each(parent: &mut Value, key: &str, action: impl FnMut(&mut Value)) {
    if let Some(Value::Array(items)) = parent.get_mut(key) {
        items.iter_mut().for_each(action);
    }
}

/// Replaces a value. Returns whether there was one.
fn hide(value: Option<&mut Value>) -> bool {
    match value {
        Some(value) if !matches!(value, Value::Null) && *value != "" && *value != MARK => {
            *value = Value::from(MARK);
            true
        }
        _ => false,
    }
}

fn redact_param(param: &mut Value, summary: &mut Summary) {
    if is_secret_name(param["name"].as_str().unwrap_or_default()) {
        summary.fields += usize::from(hide(param.get_mut("value")));
    } else if let Some(Value::String(text)) = param.get_mut("value") {
        *text = redact_body(text, "", summary);
    }
}

fn redact_header(header: &mut Value, summary: &mut Summary) {
    let name = header["name"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let Some(Value::String(value)) = header.get_mut("value") else {
        return;
    };
    match name.as_str() {
        "cookie" => {
            let cookies: Vec<String> = value.split(';').map(|c| hide_cookie(c, summary)).collect();
            *value = cookies.join(";");
        }
        // Some tools join several cookies with line breaks.
        "set-cookie" | "set-cookie2" => {
            let lines: Vec<String> = value
                .split('\n')
                .map(|line| match line.split_once(';') {
                    Some((cookie, rest)) => format!("{};{rest}", hide_cookie(cookie, summary)),
                    None => hide_cookie(line, summary),
                })
                .collect();
            *value = lines.join("\n");
        }
        _ if is_secret_name(&name) || name == "x-amz-security-token" => {
            if !value.is_empty() {
                *value = MARK.to_owned();
                summary.headers += 1;
            }
        }
        _ => *value = redact_text(value, summary),
    }
}

fn hide_cookie(cookie: &str, summary: &mut Summary) -> String {
    if cookie.trim().is_empty() {
        return cookie.to_owned();
    }
    summary.cookies += 1;
    match cookie.split_once('=') {
        Some((name, _)) => format!("{name}={MARK}"),
        // Without a name, all of it is the value.
        None => MARK.to_owned(),
    }
}

fn redact_content(content: &mut Value, summary: &mut Summary) {
    let mime = content["mimeType"].as_str().unwrap_or_default().to_owned();
    if body::is_base64(content) {
        let encoded = content["text"].as_str().unwrap_or_default();
        let Some(bytes) = body::decode_base64(encoded) else {
            // It cannot be checked, so it cannot stay.
            summary.bodies += usize::from(hide(content.get_mut("text")));
            return;
        };
        let decoded = body::Body {
            bytes,
            mime: String::new(),
        };
        if let Some(text) = decoded.as_text() {
            let clean = redact_body(&text, &mime, summary);
            if clean != text {
                content["text"] = Value::from(clean);
                content.as_object_mut().map(|map| map.remove("encoding"));
            }
        }
    } else if let Some(Value::String(text)) = content.get_mut("text") {
        *text = redact_body(text, &mime, summary);
    }
}

fn redact_body(text: &str, mime: &str, summary: &mut Summary) -> String {
    if text.trim_start().starts_with(['{', '['])
        && let Ok(mut json) = serde_json::from_str::<Value>(text)
    {
        let before = summary.clone();
        redact_json(&mut json, false, summary);
        // Keep the original layout when nothing was found.
        return if *summary == before {
            text.to_owned()
        } else {
            json.to_string()
        };
    }
    if mime.to_ascii_lowercase().starts_with("multipart/") || text.starts_with("--") {
        return redact_multipart(text, summary);
    }
    redact_text(text, summary)
}

fn redact_json(value: &mut Value, secret: bool, summary: &mut Summary) {
    match value {
        Value::Object(map) => {
            // Lists of {"name": "password", "value": "..."} are common.
            let named_secret = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(is_secret_name);
            for (key, item) in map {
                let secret = secret || is_secret_name(key) || (named_secret && key == "value");
                redact_json(item, secret, summary);
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| redact_json(item, secret, summary)),
        Value::String(_) | Value::Number(_) if secret => {
            summary.fields += usize::from(hide(Some(value)));
        }
        Value::String(text) => *text = redact_body(text, "", summary),
        _ => {}
    }
}

fn redact_multipart(text: &str, summary: &mut Summary) -> String {
    let boundary = text.lines().next().unwrap_or_default().trim_end();
    if boundary.len() < 3 {
        return redact_text(text, summary);
    }
    let parts: Vec<String> = text
        .split(boundary)
        .map(|part| {
            let split = part
                .find("\r\n\r\n")
                .map(|at| at + 4)
                .or_else(|| part.find("\n\n").map(|at| at + 2));
            let Some(split) = split else {
                return part.to_owned();
            };
            let (head, content) = part.split_at(split);
            let secret = PART_NAME
                .captures(head)
                .is_some_and(|c| is_secret_name(&c[1]));
            let value = content.trim_end_matches(['\r', '\n']);
            if secret && !value.is_empty() {
                summary.fields += 1;
                format!("{head}{MARK}{}", &content[value.len()..])
            } else {
                format!(
                    "{head}{}{}",
                    redact_body(value, "", summary),
                    &content[value.len()..]
                )
            }
        })
        .collect();
    parts.join(boundary)
}

/// Finds secrets in any text by pattern.
fn redact_text(text: &str, summary: &mut Summary) -> String {
    if !SUSPECT.is_match(text) {
        return text.to_owned();
    }
    let mut fields = 0;
    let mut tokens = 0;
    let text = PASSWORD_IN_URL.replace_all(text, |c: &Captures| {
        fields += 1;
        format!("{}{MARK}@", &c[1])
    });
    let text = JSON_FIELD.replace_all(&text, |c: &Captures| {
        // The value is in one of four groups, between its quotes.
        let at = [4, 7, 10, 13]
            .into_iter()
            .find(|i| c.get(*i).is_some())
            .unwrap_or(4);
        if !is_secret_name(&c[2]) || c[at + 1].is_empty() || &c[at + 1] == MARK {
            return c[0].to_owned();
        }
        fields += 1;
        let quote = if at == 13 { &c[1] } else { &c[at] };
        format!("{}{}{}{quote}{MARK}{quote}", &c[1], &c[2], &c[3])
    });
    let text = PAIR.replace_all(&text, |c: &Captures| {
        if !is_secret_name(&c[2]) || &c[3] == MARK {
            return c[0].to_owned();
        }
        fields += 1;
        format!("{}{}={MARK}", &c[1], &c[2])
    });
    let text = JWT.replace_all(&text, |_: &Captures| {
        tokens += 1;
        MARK
    });
    let text = CREDENTIALS.replace_all(&text, |c: &Captures| {
        tokens += 1;
        format!("{}{}{MARK}", &c[1], &c[2])
    });
    summary.fields += fields;
    summary.tokens += tokens;
    text.into_owned()
}

/// Builds a HAR file from the given sessions with their secrets removed.
pub fn sanitized_har(
    capture: &Capture,
    sessions: &[usize],
    drop_bodies: bool,
) -> (Vec<u8>, Summary) {
    let clean = |indexes: &[usize]| {
        let mut summary = Summary::default();
        let redact = |index: &usize| {
            let mut entry = capture.sessions[*index].entry.clone();
            redact_entry(&mut entry, drop_bodies, &mut summary);
            entry
        };
        let entries: Vec<Value> = indexes.iter().map(redact).collect();
        (entries, summary)
    };
    // Leave some of the processor to everything else that is running.
    let threads = std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).clamp(1, 4));
    let mut summary = Summary::default();
    let mut entries = Vec::with_capacity(sessions.len());
    std::thread::scope(|scope| {
        let workers: Vec<_> = sessions
            .chunks(sessions.len().div_ceil(threads).max(1))
            .map(|chunk| scope.spawn(move || clean(chunk)))
            .collect();
        // In order, so the sessions stay in order too.
        for worker in workers {
            let (cleaned, found) = worker.join().expect("redaction does not panic");
            entries.extend(cleaned);
            summary.cookies += found.cookies;
            summary.headers += found.headers;
            summary.fields += found.fields;
            summary.tokens += found.tokens;
            summary.bodies += found.bodies;
        }
    });
    let mut har = capture.to_har(Vec::new());
    // Page titles are often addresses.
    sweep(&mut har, &mut summary);
    har["log"]["entries"] = Value::Array(entries);
    let bytes = serde_json::to_vec_pretty(&har).expect("a JSON value can always be written");
    (bytes, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";

    fn clean(mut entry: Value) -> (Value, Summary) {
        let mut summary = Summary::default();
        redact_entry(&mut entry, false, &mut summary);
        (entry, summary)
    }

    fn clean_text(text: &str) -> String {
        redact_body(text, "", &mut Summary::default())
    }

    /// Every place a secret can be, each marked with HUNTER2.
    #[test]
    fn no_secret_survives_anywhere() {
        let base64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            r#"{"access_token":"HUNTER2"}"#,
        );
        let (entry, summary) = clean(json!({
            "request": {
                "url": "https://me:HUNTER2@a.test/cb?code=HUNTER2&page=2#access_token=HUNTER2",
                "headers": [
                    {"name": "Cookie", "value": "sid=HUNTER2; theme=HUNTER2"},
                    {"name": "Authorization", "value": "Basic HUNTER2"},
                    {"name": "proxy-authorization", "value": "HUNTER2"},
                    {"name": "X-Api-Key", "value": "HUNTER2"},
                    {"name": "Referer", "value": "https://a.test/?token=HUNTER2"},
                    {"name": "X-Custom", "value": "Bearer HUNTER2HUNTER2"}],
                "cookies": [{"name": "sid", "value": "HUNTER2"}],
                "queryString": [{"name": "code", "value": "HUNTER2"}, {"name": "page", "value": "2"}],
                "postData": {"mimeType": "application/x-www-form-urlencoded",
                    "text": "user=bob&password=HUNTER2",
                    "params": [{"name": "password", "value": "HUNTER2"}]}},
            "response": {
                "redirectURL": "https://a.test/?id_token=HUNTER2",
                "headers": [
                    {"name": "Set-Cookie", "value": "sid=HUNTER2; Path=/\nb=HUNTER2; Secure"},
                    {"name": "Location", "value": "/next?session_id=HUNTER2"}],
                "cookies": [{"name": "sid", "value": "HUNTER2", "path": "/"}],
                "content": {"mimeType": "application/json", "text": base64, "encoding": "base64"}},
            "_initiator": {"url": "https://a.test/?api_key=HUNTER2"},
            "_webSocketMessages": [{"data": "{\"auth\":{\"key\":[\"HUNTER2\"]}}"}]
        }));
        let text = entry.to_string();
        assert!(!text.contains("HUNTER2"), "{text}");
        // What is not secret stays.
        for kept in [
            "page=2",
            "user=bob",
            "Path=/",
            "Secure",
            "theme=[REDACTED]",
            "a.test",
        ] {
            assert!(text.contains(kept), "{kept} is missing from {text}");
        }
        assert!(entry["response"]["content"].get("encoding").is_none());
        assert_eq!(summary.cookies, 6);
        assert_eq!(summary.headers, 3);
    }

    #[test]
    fn finds_tokens_by_pattern() {
        assert_eq!(
            clean_text(&format!("var t = '{TOKEN}';")),
            "var t = '[REDACTED]';"
        );
        let nested = json!({"note": format!("got {TOKEN}")}).to_string();
        assert_eq!(clean_text(&nested), r#"{"note":"got [REDACTED]"}"#);
    }

    #[test]
    fn handles_json() {
        assert_eq!(
            clean_text(r#"{"password":"x","ok":true,"n":1}"#),
            r#"{"password":"[REDACTED]","ok":true,"n":1}"#
        );
        // Everything below a secret name goes, except for true, false and null.
        assert_eq!(
            clean_text(r#"{"credentials":{"a":"x","b":[1,null,false]}}"#),
            r#"{"credentials":{"a":"[REDACTED]","b":["[REDACTED]",null,false]}}"#
        );
        // JSON inside a string.
        assert!(!clean_text(r#"{"data":"{\"secret\":\"x9x\"}"}"#).contains("x9x"));
        assert_eq!(
            clean_text(r#"[{"name":"password","value":"x"}]"#),
            r#"[{"name":"password","value":"[REDACTED]"}]"#
        );
        // The layout is kept when there is nothing to hide.
        assert_eq!(clean_text("{ \"a\" :  1 }"), "{ \"a\" :  1 }");
    }

    #[test]
    fn handles_text_that_is_not_quite_json() {
        assert_eq!(
            clean_text(r#"cb({"token":"a\"b","x":"y"});"#),
            r#"cb({"token":"[REDACTED]","x":"y"});"#
        );
        assert_eq!(
            clean_text(r#"{"pin": 1234, "cut": "of"#),
            r#"{"pin": "[REDACTED]", "cut": "of"#
        );
        assert!(!clean_text(r#"x = "{\"token\":\"abc9\"}";"#).contains("abc9"));
        assert_eq!(clean_text("{'secret': 'abc'}"), "{'secret': '[REDACTED]'}");
    }

    #[test]
    fn handles_multipart() {
        let text = "--X\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nabc\r\n--X\r\nContent-Disposition: form-data; name=\"city\"\r\n\r\nOslo\r\n--X--\r\n";
        let cleaned = clean_text(text);
        assert_eq!(cleaned, text.replace("abc", MARK));
    }

    #[test]
    fn can_drop_bodies() {
        let mut entry = json!({
            "request": {"url": "http://a/", "postData": {"text": "hello", "params": []}},
            "response": {"content": {"text": "aGk=", "encoding": "base64", "size": 2}},
            "_webSocketMessages": [{"data": "hi"}]});
        let mut summary = Summary::default();
        redact_entry(&mut entry, true, &mut summary);
        assert_eq!(summary.bodies, 3);
        assert_eq!(entry["response"]["content"], json!({"size": 2}));
        assert_eq!(entry["request"]["postData"]["text"], "");
        assert_eq!(entry["_webSocketMessages"], json!([]));
    }

    #[test]
    fn undecodable_base64_is_removed() {
        let (entry, _) =
            clean(json!({"response": {"content": {"text": "%%%", "encoding": "base64"}}}));
        assert_eq!(entry["response"]["content"]["text"], MARK);
    }

    #[test]
    fn redacting_twice_changes_nothing() {
        let entry = json!({"request": {"url": "http://a/?token=x&b=1",
            "headers": [{"name": "Authorization", "value": "x"}],
            "postData": {"text": "{\"pwd\":\"x\"}"}}});
        let (once, _) = clean(entry);
        let (twice, _) = clean(once.clone());
        assert_eq!(once, twice);
    }

    #[test]
    fn exports_the_chosen_sessions_and_cleans_pages() {
        let har = json!({"log": {"pages": [{"title": "https://a.test/?token=HUNTER2"}],
            "entries": [{"request": {"url": "http://a/"}},
                {"request": {"url": "http://b/?password=HUNTER2"}}]}});
        let capture = Capture::parse(har.to_string().as_bytes()).unwrap();
        let (bytes, summary) = sanitized_har(&capture, &[1], false);
        assert!(
            !String::from_utf8(bytes.clone())
                .unwrap()
                .contains("HUNTER2")
        );
        assert_eq!(summary.fields, 2);
        let again = Capture::parse(&bytes).unwrap();
        assert_eq!(again.sessions.len(), 1);
        assert_eq!(again.sessions[0].host, "b");
        // The capture itself is untouched.
        assert!(capture.sessions[1].url.contains("HUNTER2"));
    }

    #[test]
    fn many_sessions_stay_in_order() {
        let entries: Vec<Value> = (0..50)
            .map(|i| json!({"request": {"url": format!("http://a/{i}?token=x{i}")}}))
            .collect();
        let har = json!({"log": {"entries": entries}});
        let capture = Capture::parse(har.to_string().as_bytes()).unwrap();
        let all: Vec<usize> = (0..50).collect();
        let (bytes, summary) = sanitized_har(&capture, &all, false);
        assert_eq!(summary.fields, 50);
        for (i, s) in Capture::parse(&bytes).unwrap().sessions.iter().enumerate() {
            assert_eq!(s.url, format!("http://a/{i}?token=[REDACTED]"));
        }
        assert_eq!(sanitized_har(&capture, &[], false).1, Summary::default());
    }

    #[test]
    fn names() {
        for name in [
            "Password",
            "access_token",
            "X-CSRF-Token",
            "client-secret",
            "code",
            "SAMLResponse",
            "PHPSESSID",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "page",
            "keyboard",
            "zipcode",
            "token_type",
            "author",
            "content-type",
            "spin",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }
}
