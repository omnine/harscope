//! Turns a HAR entry into a cURL command.
use super::body;
use super::capture::pairs;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shell {
    Bash,
    /// The interactive Windows command prompt, not batch files.
    Cmd,
}

pub struct Curl {
    pub text: String,
    /// What the user should know before running it.
    pub notes: Vec<&'static str>,
}

const FILES: &str = "It uploads files by name, so put them in the current folder first";
const LINE_ENDS: &str = "The line ends in the body differ from the original, use bash to keep them";

/// A field of a form that is sent as multipart/form-data.
struct Part {
    name: String,
    file: Option<String>,
    mime: Option<String>,
    value: String,
}

impl Part {
    fn argument(&self) -> (&'static str, String) {
        let quoted = |text: &str| format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""));
        let mime = self
            .mime
            .as_ref()
            .map_or(String::new(), |m| format!(";type={m}"));
        match &self.file {
            Some(file) if file.contains([',', ';', '"']) => {
                ("-F", format!("{}=@{}{mime}", self.name, quoted(file)))
            }
            Some(file) => ("-F", format!("{}=@{file}{mime}", self.name)),
            None if self.mime.is_some() => {
                ("-F", format!("{}={}{mime}", self.name, quoted(&self.value)))
            }
            None => ("--form-string", format!("{}={}", self.name, self.value)),
        }
    }
}

/// Splits a multipart body. `None` when it cannot be written as form arguments.
fn split_multipart(text: &str) -> Option<Vec<Part>> {
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)[;\s]name="([^"]*)""#).unwrap());
    static FILE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)[;\s]filename="([^"]*)""#).unwrap());
    static MIME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?im)^content-type:[ \t]*([^\r\n]+)").unwrap());
    let boundary = text.lines().next().filter(|line| line.starts_with("--"))?;
    let find = |regex: &Regex, head: &str| regex.captures(head).map(|c| c[1].to_owned());
    let mut parts = Vec::new();
    for part in text
        .strip_prefix(boundary)?
        .split(&format!("\r\n{boundary}"))
    {
        if part.starts_with("--") {
            return Some(parts);
        }
        let (head, value) = part.strip_prefix("\r\n")?.split_once("\r\n\r\n")?;
        parts.push(Part {
            // cURL takes everything up to the first equals sign as the name.
            name: find(&NAME, head).filter(|name| !name.contains('='))?,
            file: find(&FILE, head),
            mime: find(&MIME, head),
            value: value.to_owned(),
        });
    }
    // The end is missing.
    None
}

pub fn command(entry: &Value, shell: Shell) -> Curl {
    let request = &entry["request"];
    let url = request["url"].as_str().unwrap_or_default();
    let method = request["method"]
        .as_str()
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let headers = pairs(&request["headers"]);
    let post = &request["postData"];
    let mime = post["mimeType"].as_str().unwrap_or_default();
    let has_text = post["text"].as_str().is_some_and(|t| !t.is_empty());
    let is_form = mime.to_ascii_lowercase().starts_with("multipart/form-data");
    let multipart: Option<Vec<Part>> = if !is_form {
        None
    } else if !has_text {
        let params = post["params"].as_array().filter(|p| !p.is_empty());
        params.map(|params| {
            let text = |value: &Value| value.as_str().map(str::to_owned);
            let part = |param: &Value| Part {
                name: text(&param["name"]).unwrap_or_default(),
                file: text(&param["fileName"]),
                mime: None,
                value: text(&param["value"]).unwrap_or_default(),
            };
            params.iter().map(part).collect()
        })
    } else if shell == Shell::Cmd {
        // The command prompt cannot pass on the line ends that such a body needs.
        split_multipart(post["text"].as_str().unwrap_or_default())
    } else {
        None
    };
    let data = String::from_utf8_lossy(&body::request_body(entry).bytes).into_owned();
    let has_data = multipart.is_none() && !data.is_empty();

    let mut notes = Vec::new();
    let parts = multipart.as_deref().unwrap_or_default();
    if parts.iter().any(|part| part.file.is_some()) {
        notes.push(FILES);
    }
    let sent = |part: &Part| part.file.is_none() && part.value.contains("\r\n");
    if shell == Shell::Cmd && (parts.iter().any(sent) || (has_data && data.contains("\r\n"))) {
        notes.push(LINE_ENDS);
    }

    let mut args: Vec<(&str, String)> = vec![("", url.to_owned())];
    if url.contains(['[', ']', '{', '}']) {
        args.push(("--globoff", String::new()));
    }
    let implied = if has_data || multipart.is_some() {
        "POST"
    } else {
        "GET"
    };
    if method == "HEAD" && !has_data {
        args.push(("--head", String::new()));
    } else if method != implied {
        args.push(("-X", method));
    }
    let mut cookies = Vec::new();
    let mut has_type = false;
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            // Worked out by cURL itself.
            "content-length" | "connection" | "transfer-encoding" => {}
            "accept-encoding" => args.push(("--compressed", String::new())),
            // HTTP/2 may split cookies over several headers.
            "cookie" => cookies.push(value),
            // cURL makes a new boundary for the form.
            "content-type" if multipart.is_some() => {}
            _ if name.starts_with(':') => {}
            _ => {
                has_type |= lower == "content-type";
                // A header without a value needs a semicolon, or cURL drops it.
                args.push((
                    "-H",
                    if value.is_empty() {
                        format!("{name};")
                    } else {
                        format!("{name}: {value}")
                    },
                ));
            }
        }
    }
    if !cookies.is_empty() {
        args.push(("-H", format!("cookie: {}", cookies.join("; "))));
    }
    if has_data {
        if !has_type && !mime.is_empty() {
            args.push(("-H", format!("content-type: {mime}")));
        }
        args.push(("--data-raw", data));
    }
    args.extend(parts.iter().map(Part::argument));

    let separator = match shell {
        Shell::Bash => " \\\n  ",
        Shell::Cmd => " ^\r\n  ",
    };
    let args: Vec<String> = args
        .into_iter()
        .map(|(flag, value)| match (flag, value.is_empty()) {
            ("", _) => quote(&value, shell),
            (_, true) => flag.to_owned(),
            _ => format!("{flag} {}", quote(&value, shell)),
        })
        .collect();
    Curl {
        text: format!("curl {}", args.join(separator)),
        notes,
    }
}

fn quote(text: &str, shell: Shell) -> String {
    match shell {
        Shell::Bash => format!("'{}'", text.replace('\'', r"'\''")),
        Shell::Cmd => quote_cmd(text),
    }
}

/// Two parsers read this: first cmd, then the C runtime that splits arguments.
fn quote_cmd(text: &str) -> String {
    // For the C runtime: escape quotes, and backslashes only in front of one.
    let mut arg = String::from("\"");
    let mut backslashes = 0;
    for c in text.replace("\r\n", "\n").chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                arg.push_str(&"\\".repeat(backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        arg.push(c);
    }
    arg.push_str(&"\\".repeat(backslashes));
    arg.push('"');
    // For cmd: a caret in front of everything special, so it never sees a quoted part.
    let mut out = String::new();
    for c in arg.chars() {
        match c {
            '\n' => out.push_str("^\r\n\r\n"),
            '\r' => {}
            '"' | '^' | '&' | '|' | '<' | '>' | '(' | ')' | '%' | '!' => {
                out.push('^');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bash(request: Value) -> String {
        command(&json!({ "request": request }), Shell::Bash)
            .text
            .replace(" \\\n  ", " ")
    }

    #[test]
    fn simple_requests() {
        assert_eq!(
            bash(json!({"method": "GET", "url": "http://a/?x=1&y=2"})),
            "curl 'http://a/?x=1&y=2'"
        );
        assert_eq!(
            bash(json!({"method": "HEAD", "url": "http://a/"})),
            "curl 'http://a/' --head"
        );
        assert_eq!(
            bash(json!({"method": "DELETE", "url": "http://a/"})),
            "curl 'http://a/' -X 'DELETE'"
        );
        assert_eq!(
            bash(json!({"method": "GET", "url": "http://a/[1]"})),
            "curl 'http://a/[1]' --globoff"
        );
    }

    #[test]
    fn headers() {
        let text = bash(json!({"method": "GET", "url": "http://a/", "headers": [
            {"name": ":authority", "value": "a"}, {"name": "Content-Length", "value": "3"},
            {"name": "Cookie", "value": "a=1"}, {"name": "cookie", "value": "b=2"},
            {"name": "X-Empty", "value": ""}, {"name": "X-Quote", "value": "it's"},
            {"name": "Accept-Encoding", "value": "gzip"}]}));
        assert_eq!(
            text,
            r"curl 'http://a/' -H 'X-Empty;' -H 'X-Quote: it'\''s' --compressed -H 'cookie: a=1; b=2'"
        );
    }

    #[test]
    fn bodies() {
        let text = bash(json!({"method": "POST", "url": "http://a/", "postData":
            {"mimeType": "application/json", "text": "{\"a\":\"$x\"}"}}));
        assert_eq!(
            text,
            r#"curl 'http://a/' -H 'content-type: application/json' --data-raw '{"a":"$x"}'"#
        );
        let text = bash(json!({"method": "PUT", "url": "http://a/", "postData":
            {"mimeType": "multipart/form-data; boundary=x", "params": [
                {"name": "a", "value": "@b"}, {"name": "f", "fileName": "x.txt"}]}}));
        assert_eq!(
            text,
            "curl 'http://a/' -X 'PUT' --form-string 'a=@b' -F 'f=@x.txt'"
        );
    }

    #[test]
    fn cmd_quoting() {
        assert_eq!(quote_cmd("a&b"), "^\"a^&b^\"");
        assert_eq!(quote_cmd("%PATH%"), "^\"^%PATH^%^\"");
        assert_eq!(quote_cmd(r#"{"a":"x\n"}"#), r#"^"{\^"a\^":\^"x\n\^"}^""#);
        assert_eq!(quote_cmd(r"C:\dir\"), r#"^"C:\dir\\^""#);
        assert_eq!(quote_cmd(r#"\""#), r#"^"\\\^"^""#);
    }

    #[test]
    fn cmd_multipart_uses_form_arguments() {
        let entry = json!({"request": {"method": "POST", "url": "http://a/",
            "headers": [{"name": "Content-Type", "value": "multipart/form-data; boundary=X"}],
            "postData": {"mimeType": "multipart/form-data; boundary=X", "text":
                "--X\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--X\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n@2\r\n--X--\r\n"}}});
        assert_eq!(
            command(&entry, Shell::Cmd).text.replace(" ^\r\n  ", " "),
            "curl ^\"http://a/^\" --form-string ^\"a=1^\" --form-string ^\"b=@2^\""
        );
        assert!(
            command(&entry, Shell::Bash)
                .text
                .contains("--data-raw '--X\r\n")
        );
    }

    #[test]
    fn notes_what_cannot_be_reproduced() {
        let notes = |mime: &str, text: &str, shell| {
            let post = json!({"mimeType": mime, "text": text});
            command(
                &json!({"request": {"method": "POST", "url": "http://a/", "postData": post}}),
                shell,
            )
            .notes
        };
        let file = "--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--X--\r\n";
        assert_eq!(
            notes("multipart/form-data; boundary=X", file, Shell::Cmd),
            [FILES]
        );
        assert!(notes("multipart/form-data; boundary=X", file, Shell::Bash).is_empty());
        assert_eq!(notes("text/plain", "a\r\nb", Shell::Cmd), [LINE_ENDS]);
        assert!(notes("text/plain", "a\nb", Shell::Cmd).is_empty());
        // Cut off, so it is sent as text.
        let cut = file.trim_end_matches("--X--\r\n");
        assert_eq!(
            notes("multipart/form-data; boundary=X", cut, Shell::Cmd),
            [LINE_ENDS]
        );
    }
}
