//! Turns a HAR entry into a cURL command.
use super::body;
use super::capture::pairs;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shell {
    Bash,
    /// The interactive Windows command prompt, not batch files.
    Cmd,
}

pub fn command(entry: &Value, shell: Shell) -> String {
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
    let params = post["params"].as_array().filter(|p| !p.is_empty());
    let multipart = params.filter(|_| !has_text && mime.starts_with("multipart/form-data"));
    let data = String::from_utf8_lossy(&body::request_body(entry).bytes).into_owned();
    let has_data = multipart.is_none() && !data.is_empty();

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
    for param in multipart.into_iter().flatten() {
        let name = param["name"].as_str().unwrap_or_default();
        match param["fileName"].as_str() {
            Some(file) => args.push(("-F", format!("{name}=@{file}"))),
            None => args.push((
                "--form-string",
                format!("{name}={}", param["value"].as_str().unwrap_or_default()),
            )),
        }
    }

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
    format!("curl {}", args.join(separator))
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
        command(&json!({ "request": request }), Shell::Bash).replace(" \\\n  ", " ")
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
}
