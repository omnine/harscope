//! Removes secrets from HAR entries. This is best effort: it recognizes
//! secrets by where they are, what they are called and what they look like.
use super::body;
use super::capture::{Capture, parse_json};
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
/// Text that is a form from start to end.
static FORM: LazyLock<Regex> = LazyLock::new(|| regex(r"^[\w.\-\[\]%+]+=\S*$"));
/// Text that is an address from start to end.
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:[A-Za-z][\w+.\-]*://|[/?])\S*$"));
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
    redact_json(value, false, summary);
}

/// Redacts the fields of a HAR object, except for those that are handled elsewhere.
fn sweep_fields(object: Option<&mut Value>, handled: &[&str], summary: &mut Summary) {
    let fields = object.and_then(Value::as_object_mut).into_iter().flatten();
    for (key, value) in fields.filter(|(key, _)| !handled.contains(&key.as_str())) {
        if let ("url" | "redirectURL", Value::String(text)) = (key.as_str(), &mut *value) {
            *text = redact_text(&redact_address(text, summary), summary);
        } else {
            redact_json(value, is_secret_name(key), summary);
        }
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
    // Everything else: addresses, call stacks, custom fields.
    const MESSAGE: [&str; 5] = ["postData", "content", "cookies", "headers", "queryString"];
    const BODY: [&str; 2] = ["text", "params"];
    sweep_fields(entry.pointer_mut("/request/postData"), &BODY, summary);
    sweep_fields(entry.pointer_mut("/response/content"), &BODY, summary);
    sweep_fields(entry.get_mut("request"), &MESSAGE, summary);
    sweep_fields(entry.get_mut("response"), &MESSAGE, summary);
    let handled = ["request", "response", "_webSocketMessages"];
    sweep_fields(Some(entry), &handled, summary);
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
        "referer" | "location" | "content-location" => {
            *value = redact_text(&redact_address(value, summary), summary);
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
        && let Ok((mut json, _)) = parse_json(text)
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
    if mime.to_ascii_lowercase().contains("urlencoded") {
        return redact_text(&redact_pairs(text, &['&'], summary), summary);
    }
    redact_text(text, summary)
}

fn redact_json(value: &mut Value, secret: bool, summary: &mut Summary) {
    match value {
        Value::Object(map) => {
            // Lists of {"name": "password", "value": "..."} are common, also with "key".
            let is = |key: &str, what: &str| key.eq_ignore_ascii_case(what);
            let has_value = map.keys().any(|key| is(key, "value"));
            let labels = map
                .iter()
                .filter(|(key, _)| is(key, "name") || is(key, "key"));
            let named_secret = labels
                .filter_map(|(_, label)| label.as_str())
                .any(is_secret_name);
            for (key, item) in map {
                let label = has_value && is(key, "key") && item.as_str().is_some_and(is_label);
                let secret =
                    secret || (is_secret_name(key) && !label) || (named_secret && is(key, "value"));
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

/// Whether text next to a value reads like its name, rather than like a secret key.
fn is_label(text: &str) -> bool {
    text.len() <= 40
        && text
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, '_' | '-' | '.' | ' '))
}

/// Redacts `name=value` pairs up to the next separator, whatever is in the value.
fn redact_pairs(text: &str, separators: &[char], summary: &mut Summary) -> String {
    let mut out = String::with_capacity(text.len());
    for part in text.split_inclusive(separators) {
        let pair = part.strip_suffix(separators).unwrap_or(part);
        let mut start = 0;
        // Some servers separate with semicolons. Those can also belong to the value,
        // so a secret always goes up to the end.
        let secret = pair.split_inclusive([';', '?']).find_map(|piece| {
            let value = piece.find('=').map(|at| start + at + 1);
            start += piece.len();
            let (name, _) = piece.split_once('=')?;
            value.filter(|_| is_secret_name(name))
        });
        match secret.filter(|at| !pair[*at..].is_empty() && &pair[*at..] != MARK) {
            Some(at) => {
                summary.fields += 1;
                out.push_str(&pair[..at]);
                out.push_str(MARK);
                out.push_str(&part[pair.len()..]);
            }
            None => out.push_str(part),
        }
    }
    out
}

/// Redacts the password and the parameters of an address.
fn redact_address(text: &str, summary: &mut Summary) -> String {
    let start = text.find("://").map_or(0, |at| at + 3);
    let end = text[start..]
        .find(['/', '?', '#'])
        .map_or(text.len(), |at| start + at);
    let (authority, rest) = (&text[start..end], &text[end..]);
    let rest = redact_pairs(rest, &['&', '#'], summary);
    match authority.rsplit_once('@') {
        Some((user, host)) if start > 0 && user != MARK => {
            summary.fields += 1;
            format!("{}{MARK}@{host}{rest}", &text[..start])
        }
        _ => format!("{}{rest}", &text[..end]),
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
    let whole = if ADDRESS.is_match(text) {
        redact_address(text, summary)
    } else if FORM.is_match(text) {
        redact_pairs(text, &['&'], summary)
    } else {
        text.to_owned()
    };
    let text = whole.as_str();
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

    #[test]
    fn custom_fields_are_judged_by_their_names() {
        let (entry, _) = clean(json!({
            "_authToken": "HUNTER2",
            "_session": {"password": "HUNTER2", "id": 7},
            "request": {"url": "http://a/", "_apiKey": "HUNTER2",
                "postData": {"text": "", "_secret": "HUNTER2"}},
            "response": {"_token": ["HUNTER2"], "content": {"size": 3, "_password": "HUNTER2"}}}));
        assert!(!entry.to_string().contains("HUNTER2"), "{entry}");
        assert_eq!(entry["_session"]["id"], 7);
        assert_eq!(entry["response"]["content"]["size"], 3);
        let har = json!({"log": {"_accessToken": "HUNTER2", "version": "1.2", "entries": []}});
        let capture = Capture::parse(har.to_string().as_bytes()).unwrap();
        let text = String::from_utf8(sanitized_har(&capture, &[], false).0).unwrap();
        assert!(!text.contains("HUNTER2") && text.contains("1.2"), "{text}");
    }

    #[test]
    fn hides_all_of_a_secret_with_punctuation() {
        for secret in [
            "hunt'er2",
            "hunt;er2",
            "hunt<er2",
            "hunt>er2",
            "hunt\"er2",
            "hunt\\er2",
            "hunt er2",
        ] {
            let (entry, _) = clean(json!({
                "request": {"url": format!("https://a.test/?password={secret}&page=2"),
                    "headers": [{"name": "Referer", "value": format!("https://a.test/?token={secret}")}],
                    "postData": {"mimeType": "application/x-www-form-urlencoded; charset=UTF-8",
                        "text": format!("user=bob&password={secret}&city=Oslo")}},
                "response": {"redirectURL": format!("/next?code={secret}#top")}}));
            let text = entry.to_string();
            assert!(!text.contains("er2"), "{secret}: {text}");
            for kept in ["page=2", "user=bob", "city=Oslo", "#top"] {
                assert!(text.contains(kept), "{kept}: {text}");
            }
        }
        // Also without being told what it is.
        assert_eq!(
            clean_text("a=1&password=hunt'er2&b=2"),
            "a=1&password=[REDACTED]&b=2"
        );
        assert_eq!(clean_text("a=1;token=abc9;b=2"), "a=1;token=[REDACTED]");
        assert_eq!(clean_text("password=a#b&c=1"), "password=[REDACTED]&c=1");
    }

    #[test]
    fn handles_labelled_values() {
        assert_eq!(
            clean_text(r#"{"key":"password","value":"hunter2"}"#),
            r#"{"key":"password","value":"[REDACTED]"}"#
        );
        assert_eq!(
            clean_text(r#"{"Name":"api_key","Value":{"a":"x"}}"#),
            r#"{"Name":"api_key","Value":{"a":"[REDACTED]"}}"#
        );
        assert_eq!(
            clean_text(r#"{"key":"theme","value":"dark"}"#),
            r#"{"key":"theme","value":"dark"}"#
        );
        // This key is not a label but the secret itself.
        assert!(!clean_text(r#"{"key":"AIzaSy12345","value":"x"}"#).contains("AIza"));
        assert!(!clean_text(r#"{"key":"abcdef"}"#).contains("abcdef"));
    }

    #[test]
    fn half_an_emoji_does_not_weaken_redaction() {
        let text = r#"{"cut":"\ud83d","list":[{"name":"password","value":"hunter2"}]}"#;
        assert!(!clean_text(text).contains("hunter2"));
    }
}
