//! Hides sessions (filters) and matches text in them (find).
use super::body;
use super::capture::{Kind, Session};
use regex::{Regex, RegexBuilder};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Scope {
    #[default]
    Url,
    Headers,
    Bodies,
    Everything,
}

impl Scope {
    pub const ALL: [Scope; 4] = [Scope::Url, Scope::Headers, Scope::Bodies, Scope::Everything];
    pub fn label(self) -> &'static str {
        match self {
            Scope::Url => "URL",
            Scope::Headers => "Headers",
            Scope::Bodies => "Bodies",
            Scope::Everything => "Everything",
        }
    }
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct TextQuery {
    pub text: String,
    pub scope: Scope,
    pub regex: bool,
    pub match_case: bool,
}

impl TextQuery {
    /// `None` when there is nothing to look for.
    pub fn compile(&self) -> Result<Option<Matcher>, String> {
        if self.text.is_empty() {
            return Ok(None);
        }
        let pattern = if self.regex {
            self.text.clone()
        } else {
            regex::escape(&self.text)
        };
        RegexBuilder::new(&pattern)
            .case_insensitive(!self.match_case)
            .build()
            .map(|regex| {
                Some(Matcher {
                    regex,
                    scope: self.scope,
                })
            })
            .map_err(|_| "This is not a valid regular expression".to_owned())
    }
}

pub struct Matcher {
    regex: Regex,
    scope: Scope,
}

impl Matcher {
    pub fn matches(&self, s: &Session) -> bool {
        let all = self.scope == Scope::Everything;
        (all || self.scope == Scope::Url) && self.regex.is_match(&s.url)
            || (all || self.scope == Scope::Headers) && self.in_headers(s)
            || (all || self.scope == Scope::Bodies) && self.in_bodies(s)
    }

    fn in_headers(&self, s: &Session) -> bool {
        [s.request_headers(), s.response_headers()]
            .into_iter()
            .flatten()
            .any(|(name, value)| self.regex.is_match(&format!("{name}: {value}")))
    }

    fn in_bodies(&self, s: &Session) -> bool {
        let request = body::request_body(&s.entry);
        if request.as_text().is_some_and(|t| self.regex.is_match(&t)) {
            return true;
        }
        let content = &s.entry["response"]["content"];
        if body::is_base64(content) {
            let response = body::response_body(&s.entry);
            return response.as_text().is_some_and(|t| self.regex.is_match(&t));
        }
        content["text"]
            .as_str()
            .is_some_and(|t| self.regex.is_match(t))
    }
}

/// An empty set or a blank field means "do not filter by this".
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Filter {
    pub query: TextQuery,
    pub methods: BTreeSet<String>,
    /// First digit of the status. 0 stands for "no response".
    pub status_classes: BTreeSet<u16>,
    pub kinds: Vec<Kind>,
    pub host: String,
    pub min_duration: String,
    pub max_duration: String,
    pub min_size: String,
    pub max_size: String,
}

impl Filter {
    pub fn is_active(&self) -> bool {
        *self
            != Filter {
                query: TextQuery {
                    text: String::new(),
                    ..self.query.clone()
                },
                ..Filter::default()
            }
    }

    /// The indexes of the sessions to show, in file order.
    pub fn apply(&self, sessions: &[Session]) -> Result<Vec<usize>, String> {
        let matcher = self.query.compile()?;
        let duration = |text: &str| match text.trim() {
            "" => Ok(None),
            t => t
                .parse::<f64>()
                .map(Some)
                .map_err(|_| format!("Not a number of milliseconds: {t}")),
        };
        let size = |text: &str| match text.trim() {
            "" => Ok(None),
            t => super::command::parse_size(t).map(Some),
        };
        let (min_duration, max_duration) =
            (duration(&self.min_duration)?, duration(&self.max_duration)?);
        let (min_size, max_size) = (size(&self.min_size)?, size(&self.max_size)?);
        let host = self.host.trim().to_lowercase();

        let keep = |s: &Session| {
            (self.methods.is_empty() || self.methods.contains(&s.method))
                && (self.status_classes.is_empty()
                    || self.status_classes.contains(&(s.status / 100)))
                && (self.kinds.is_empty() || self.kinds.contains(&s.kind))
                && s.host.contains(&host)
                && min_duration.is_none_or(|m| s.duration >= m)
                && max_duration.is_none_or(|m| s.duration <= m)
                && min_size.is_none_or(|m| s.size >= m)
                && max_size.is_none_or(|m| s.size <= m)
                // Last, because it is the slowest.
                && matcher.as_ref().is_none_or(|m| m.matches(s))
        };
        Ok((0..sessions.len())
            .filter(|i| keep(&sessions[*i]))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::capture::Capture;
    use serde_json::json;

    fn sessions() -> Vec<Session> {
        let har = json!({"log": {"entries": [
            {"request": {"method": "GET", "url": "https://a.test/Login",
                "headers": [{"name": "X-Trace", "value": "abc"}]},
             "response": {"status": 200, "content": {"mimeType": "text/html", "size": 100,
                "text": "aGVsbG8gd29ybGQ=", "encoding": "base64"}}, "time": 10},
            {"request": {"method": "POST", "url": "https://b.test/api",
                "postData": {"text": "user=bob"}},
             "response": {"status": 503, "content": {"mimeType": "application/json",
                "size": 9000, "text": "{\"error\":\"busy\"}"}}, "time": 900},
            {"request": {"method": "GET", "url": "https://b.test/gone"}, "time": 5}
        ]}});
        Capture::parse(har.to_string().as_bytes()).unwrap().sessions
    }

    fn shown(change: impl FnOnce(&mut Filter)) -> Vec<usize> {
        let mut filter = Filter::default();
        change(&mut filter);
        filter.apply(&sessions()).unwrap()
    }

    #[test]
    fn searches_each_scope() {
        let search = |text: &str, scope| {
            shown(|f| {
                f.query = TextQuery {
                    text: text.into(),
                    scope,
                    ..Default::default()
                }
            })
        };
        assert_eq!(search("login", Scope::Url), [0]);
        assert_eq!(search("x-trace: abc", Scope::Headers), [0]);
        assert_eq!(search("hello world", Scope::Bodies), [0]);
        assert_eq!(search("bob", Scope::Bodies), [1]);
        assert_eq!(search("bob", Scope::Url), [] as [usize; 0]);
        assert_eq!(search("b", Scope::Everything), [0, 1, 2]);
        assert_eq!(search("a.test", Scope::Url), [0]);
        assert_eq!(search("a.t.st", Scope::Url), [] as [usize; 0]);
    }

    #[test]
    fn regex_and_case() {
        let query = |text: &str, regex, match_case| TextQuery {
            text: text.into(),
            regex,
            match_case,
            ..Default::default()
        };
        assert_eq!(
            shown(|f| f.query = query("api$|gone$", true, false)),
            [1, 2]
        );
        assert_eq!(
            shown(|f| f.query = query("login", false, true)),
            [] as [usize; 0]
        );
        assert!(query("(", true, false).compile().is_err());
        assert!(query("(", false, false).compile().is_ok());
    }

    #[test]
    fn combines_conditions() {
        assert_eq!(shown(|_| {}), [0, 1, 2]);
        assert_eq!(shown(|f| f.host = "B.test".into()), [1, 2]);
        assert_eq!(
            shown(|f| {
                f.status_classes.insert(5);
            }),
            [1]
        );
        assert_eq!(
            shown(|f| {
                f.status_classes.insert(0);
            }),
            [2]
        );
        assert_eq!(
            shown(|f| {
                f.methods.insert("GET".into());
                f.host = "b".into();
            }),
            [2]
        );
        assert_eq!(shown(|f| f.kinds = vec![Kind::Data]), [1]);
        assert_eq!(shown(|f| f.min_size = "5k".into()), [1]);
        assert_eq!(
            shown(|f| {
                f.min_duration = "6".into();
                f.max_duration = "10".into();
            }),
            [0]
        );
    }

    #[test]
    fn reports_bad_numbers_and_knows_when_active() {
        let bad = Filter {
            min_size: "big".into(),
            ..Default::default()
        };
        assert!(bad.apply(&sessions()).is_err());
        assert!(!Filter::default().is_active());
        let mut scope_only = Filter::default();
        scope_only.query.scope = Scope::Bodies;
        assert!(!scope_only.is_active());
        assert!(bad.is_active());
    }
}
