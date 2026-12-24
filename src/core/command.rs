//! The commands of the QuickExec box.
use super::capture::Session;

#[derive(Debug, PartialEq, Clone)]
pub enum Command {
    Select(Rule),
    Close,
}

#[derive(Debug, PartialEq, Clone)]
pub enum Rule {
    Url(String),
    Status(u16),
    Method(String),
    Larger(u64),
    Smaller(u64),
    Host(String),
}

pub const HELP: &str = "?text  URL contains\n=404  status\n=POST  method\n>40000  larger than\n<5k  smaller than\n@host  host contains\ncls  close capture";

impl Command {
    pub fn parse(input: &str) -> Result<Command, String> {
        let input = input.trim();
        if input.eq_ignore_ascii_case("cls") {
            return Ok(Command::Close);
        }
        let mut chars = input.chars();
        let first = chars.next().ok_or("Type a command")?;
        let rest = chars.as_str().trim();
        if !"?=><@".contains(first) {
            return Err(format!("Unknown command: {input}"));
        }
        if rest.is_empty() {
            return Err(format!("Nothing given after {first}"));
        }
        Ok(Command::Select(match first {
            '?' => Rule::Url(rest.to_lowercase()),
            '@' => Rule::Host(rest.to_lowercase()),
            '>' => Rule::Larger(parse_size(rest)?),
            '<' => Rule::Smaller(parse_size(rest)?),
            _ if rest.bytes().all(|b| b.is_ascii_digit()) => {
                Rule::Status(rest.parse().map_err(|_| "Not a status code")?)
            }
            _ => Rule::Method(rest.to_ascii_uppercase()),
        }))
    }
}

impl Rule {
    pub fn matches(&self, s: &Session) -> bool {
        match self {
            Rule::Url(text) => s.url.to_lowercase().contains(text),
            Rule::Host(text) => s.host.contains(text),
            Rule::Status(status) => s.status == *status,
            Rule::Method(method) => s.method == *method,
            Rule::Larger(size) => s.size > *size,
            Rule::Smaller(size) => s.size < *size,
        }
    }
}

/// Reads sizes such as `500`, `5k` and `1.5m`. As in Fiddler, `k` means 1000.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim().to_ascii_lowercase();
    let text = text.strip_suffix('b').unwrap_or(&text);
    let (digits, factor) = if let Some(d) = text.strip_suffix('k') {
        (d, 1e3)
    } else if let Some(d) = text.strip_suffix('m') {
        (d, 1e6)
    } else {
        (text, 1.0)
    };
    digits
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| (n * factor).round() as u64)
        .ok_or_else(|| format!("Not a size: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_command() {
        let rule = |text| match Command::parse(text) {
            Ok(Command::Select(rule)) => rule,
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(rule("?Login"), Rule::Url("login".into()));
        assert_eq!(rule("=404"), Rule::Status(404));
        assert_eq!(rule("=post"), Rule::Method("POST".into()));
        assert_eq!(rule("> 40000"), Rule::Larger(40_000));
        assert_eq!(rule("<5k"), Rule::Smaller(5_000));
        assert_eq!(rule("<1.5MB"), Rule::Smaller(1_500_000));
        assert_eq!(rule("@API.test"), Rule::Host("api.test".into()));
        assert_eq!(Command::parse(" CLS "), Ok(Command::Close));
    }

    #[test]
    fn rejects_the_rest() {
        for text in ["", "?", "hello", ">big", ">-5", "=99999999", "é"] {
            assert!(Command::parse(text).is_err(), "{text}");
        }
    }
}
