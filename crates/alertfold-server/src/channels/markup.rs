//! The little HTML that templates are written in. It is the one of Telegram, and
//! each channel turns it into what it takes. Whatever is not one of its tags is
//! refused, so what a channel gets has only what was meant as format.

use reqwest::Url;

/// What a channel takes.
pub struct Rules {
    /// How the channel is called in what goes wrong.
    pub name: &'static str,
    /// Those that go without attributes, except `a`, which has its address.
    pub tags: &'static [&'static str],
    /// Any others.
    pub also: fn(&Tag<'_>) -> bool,
    /// How the address of a link can start. Without any, as it wants.
    pub addresses: &'static [&'static str],
}

pub const WEB: &[&str] = &["https://", "http://"];

/// The start of an element, as it is written.
pub struct Tag<'a> {
    pub name: &'a str,
    pub attributes: Vec<(&'a str, Option<&'a str>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// As it is read, without escapes.
    Text(String),
    Tag {
        /// One for each format: `b` is also for `strong`.
        name: String,
        /// Of a link.
        url: Option<String>,
        inside: Vec<Node>,
    },
}

/// More would be of no use, and reading them could take all the memory of a thread.
const MAX_DEPTH: usize = 50;
/// No address that Telegram opens starts like these.
const SCRIPTS: [&str; 4] = ["javascript:", "vbscript:", "data:", "file:"];

/// These have nothing inside, and nothing closes them.
const EMPTY: [&str; 2] = ["br", "hr"];

impl Rules {
    fn take(&self, tag: &Tag<'_>) -> bool {
        let simple = self.tags.contains(&canonical(tag.name));
        let known = match (tag.name, tag.attributes.as_slice()) {
            ("a", [("href", Some(_))]) => simple,
            ("a", _) => false,
            (_, attributes) => simple && attributes.is_empty(),
        };
        known || (self.also)(tag)
    }

    /// The address of a link, if it has one. A label that the alert does not have
    /// leaves only the text.
    fn address(&self, tag: &Tag<'_>) -> Result<Option<String>, String> {
        let Some(href) = tag.value("href") else {
            return Ok(None);
        };
        let url = decode(href).trim().to_owned();
        let bare: String = url
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        let bare = bare.to_ascii_lowercase();
        if SCRIPTS.iter().any(|start| bare.starts_with(start)) && self.addresses.is_empty() {
            return Err(format!("the address of a link cannot be {url:?}"));
        }
        let good = self.addresses.is_empty()
            || self.addresses.iter().any(|start| {
                url.get(..start.len())
                    .is_some_and(|own| own.eq_ignore_ascii_case(start))
            });
        match (url.is_empty(), good) {
            (true, _) => Ok(None),
            // One that nobody could open, such as "https://", is only text.
            (false, true) if !self.addresses.is_empty() && !opens(&url) => Ok(None),
            (false, true) => Ok(Some(without_spaces(url))),
            (false, false) => Err(format!(
                "the address of a link has to start with {}, and there is {url:?}",
                self.addresses.join(" or ")
            )),
        }
    }

    pub fn parse(&self, text: &str) -> Result<Vec<Node>, String> {
        // Each element that is open, and what is before it in the one around it.
        let mut open: Vec<(&str, Option<String>, Vec<Node>)> = Vec::new();
        let mut nodes: Vec<Node> = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find('<') {
            add_text(&mut nodes, &rest[..start]);
            let inside = &rest[start + 1..];
            let end = inside
                .find('>')
                .ok_or("a < has no >: write it as &lt; if it is not a tag")?;
            let written = &inside[..end];
            rest = &inside[end + 1..];
            if let Some(name) = written.strip_prefix('/') {
                match open.pop() {
                    Some((last, url, before)) if last == name => {
                        let inside = std::mem::replace(&mut nodes, before);
                        nodes.push(Node::Tag {
                            name: canonical(name).to_owned(),
                            url,
                            inside,
                        });
                        continue;
                    }
                    Some((last, ..)) => return Err(format!("</{name}> comes before </{last}>")),
                    None => return Err(format!("</{name}> closes nothing")),
                }
            }
            let tag = Tag::read(written)
                .filter(|tag| self.take(tag))
                .ok_or_else(|| format!("{} does not take <{written}>", self.name))?;
            let url = self.address(&tag)?;
            if tag.name == "a" && open.iter().any(|(name, ..)| *name == "a") {
                return Err("a link cannot be inside another".to_owned());
            }
            if open.len() >= MAX_DEPTH {
                return Err(format!(
                    "it has more than {MAX_DEPTH} tags one inside another"
                ));
            }
            if EMPTY.contains(&tag.name) {
                nodes.push(Node::Tag {
                    name: tag.name.to_owned(),
                    url: None,
                    inside: Vec::new(),
                });
            } else {
                open.push((tag.name, url, std::mem::take(&mut nodes)));
            }
        }
        add_text(&mut nodes, rest);
        match open.pop() {
            Some((name, ..)) => Err(format!("<{name}> is not closed")),
            None => Ok(nodes),
        }
    }
}

impl<'a> Tag<'a> {
    fn read(written: &'a str) -> Option<Self> {
        let written = written.strip_suffix('/').unwrap_or(written).trim_end();
        let end = written.find(char::is_whitespace).unwrap_or(written.len());
        let (name, mut rest) = written.split_at(end);
        let mut attributes = Vec::new();
        loop {
            rest = rest.trim_start();
            if rest.is_empty() {
                return Some(Self { name, attributes });
            }
            let end = rest
                .find(|c: char| c == '=' || c == '"' || c.is_whitespace())
                .unwrap_or(rest.len());
            let (attribute, after) = rest.split_at(end);
            if attribute.is_empty() {
                return None;
            }
            if let Some(value) = after.strip_prefix("=\"") {
                let (value, after) = value.split_once('"')?;
                if after.starts_with(|c: char| !c.is_whitespace()) {
                    return None;
                }
                attributes.push((attribute, Some(value)));
                rest = after;
            } else if after.is_empty() || after.starts_with(char::is_whitespace) {
                attributes.push((attribute, None));
                rest = after;
            } else {
                return None;
            }
        }
    }

    pub fn value(&self, name: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find(|(attribute, _)| *attribute == name)
            .and_then(|(_, value)| *value)
    }
}

/// Some channels do not take a link if an alert has put a space or a quote in it.
fn without_spaces(url: String) -> String {
    let strange = |c: char| c.is_whitespace() || "\"<>`{}|\\^".contains(c);
    match Url::parse(&url) {
        Ok(right) if url.contains(strange) => right.into(),
        _ => url,
    }
}

fn opens(url: &str) -> bool {
    !url.chars().any(char::is_control)
        && Url::parse(url).is_ok_and(|url| url.scheme() == "mailto" || url.has_host())
}

/// Whether nobody would see anything.
pub fn is_blank(nodes: &[Node]) -> bool {
    let unseen = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\u{ad}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            )
            || matches!(c, '\u{180b}'..='\u{180e}' | '\u{200b}'..='\u{200f}')
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
            || matches!(
                c,
                '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            )
    };
    plain(nodes).chars().all(unseen)
}

fn canonical(name: &str) -> &str {
    match name {
        "strong" => "b",
        "em" => "i",
        "ins" => "u",
        "strike" | "del" => "s",
        name => name,
    }
}

fn add_text(nodes: &mut Vec<Node>, written: &str) {
    if !written.is_empty() {
        nodes.push(Node::Text(decode(written)));
    }
}

/// What is read there, without its format.
pub fn plain(nodes: &[Node]) -> String {
    let mut text = String::new();
    for node in nodes {
        match node {
            Node::Text(own) => text += own,
            Node::Tag { name, .. } if name == "br" => text.push('\n'),
            Node::Tag { inside, .. } => text += &plain(inside),
        }
    }
    text
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// With the & and the ;.
const MAX_ENTITY: usize = 10;

/// An & that is of nothing is only that.
pub fn decode(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out += &rest[..start];
        rest = &rest[start..];
        // No longer than the longest one, or many & would take too long.
        let read = rest
            .bytes()
            .take(MAX_ENTITY)
            .position(|byte| byte == b';')
            .and_then(|end| Some((entity(&rest[1..end])?, end + 1)));
        let (c, length) = read.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[length..];
    }
    out + rest
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "nbsp" => Some('\u{a0}'),
        _ => {
            let number = name.strip_prefix('#')?;
            let number = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => number.parse(),
            };
            char::from_u32(number.ok()?).filter(|c| !c.is_control() || ['\n', '\t'].contains(c))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: Rules = Rules {
        name: "It",
        tags: &["b", "a"],
        also: |tag| tag.name == "br",
        addresses: WEB,
    };

    fn text(text: &str) -> Node {
        Node::Text(text.to_owned())
    }

    fn tag(name: &str, url: Option<&str>, inside: Vec<Node>) -> Node {
        Node::Tag {
            name: name.to_owned(),
            url: url.map(str::to_owned),
            inside,
        }
    }

    #[test]
    fn reads_what_is_written() {
        let source = "1 &lt; 2 & 3 &amp;lt; &#60;&#x3e; &no; \
                      <strong>a<a href=\"https://a.example/?a=1&amp;b=2\">b</a></strong><br>c<br/>";
        assert_eq!(
            RULES.parse(source).unwrap(),
            [
                text("1 < 2 & 3 &lt; <> &no; "),
                tag(
                    "b",
                    None,
                    vec![
                        text("a"),
                        tag("a", Some("https://a.example/?a=1&b=2"), vec![text("b")])
                    ]
                ),
                tag("br", None, vec![]),
                text("c"),
                tag("br", None, vec![]),
            ]
        );
    }

    #[test]
    fn what_is_escaped_comes_back() {
        for own in ["<b>&amp;\"'", "a & b; &lt;", "ñ🔥"] {
            assert_eq!(RULES.parse(&escape(own)).unwrap(), [text(own)]);
        }
    }

    #[test]
    fn says_what_is_wrong() {
        for (source, expected) in [
            ("<i>x</i>", "It does not take <i>"),
            ("<b class=\"x\">x</b>", "does not take"),
            ("<a>x</a>", "does not take <a>"),
            ("<a href=x>x</a>", "does not take"),
            ("<a href=\"https://a\" onclick=\"x\">x</a>", "does not take"),
            ("<a href=\"https://a\"onclick=\"x\">x</a>", "does not take"),
            ("<B>x</B>", "does not take <B>"),
            ("<>", "does not take <>"),
            ("<!-- x -->", "does not take"),
            ("<b>x", "<b> is not closed"),
            ("<b><a href=\"\">x</b></a>", "</b> comes before </a>"),
            ("x</b>", "closes nothing"),
            ("x</br>", "closes nothing"),
            ("1 < 2", "has no >"),
            (
                "<a href=\"javascript:x\">x</a>",
                "has to start with https://",
            ),
            ("<a href=\"a.example\">x</a>", "\"a.example\""),
            (
                "<a href=\"https://a.example\"><b><a href=\"https://a.example\">x</a></b></a>",
                "inside another",
            ),
            (&"<b>".repeat(100_000), "more than 50 tags"),
        ] {
            let error = RULES.parse(source).unwrap_err();
            assert!(error.contains(expected), "{source}\n{error}");
        }
    }

    #[test]
    fn where_any_address_is_right_a_script_is_not() {
        let rules = Rules {
            addresses: &[],
            ..RULES
        };
        for source in ["tg://user?id=1", "example.com", "https://a b", ""] {
            rules.parse(&format!("<a href=\"{source}\">x</a>")).unwrap();
        }
        for source in [
            "javascript:x",
            " JavaScript:x",
            "java&#10;script:x",
            "&#106;avascript:x",
            "data:text/html,x",
        ] {
            let error = rules.parse(&format!("<a href=\"{source}\">x</a>"));
            assert!(error.unwrap_err().contains("cannot be"), "{source}");
        }
    }

    #[test]
    fn knows_what_nobody_would_see() {
        for source in [
            "",
            " \n",
            "&#8203;<b>&nbsp;</b>",
            "\u{2800}\u{3164}",
            "<br>",
        ] {
            assert!(is_blank(&RULES.parse(source).unwrap()), "{source}");
        }
        assert!(!is_blank(&RULES.parse("&#8203;.").unwrap()));
    }

    #[test]
    fn many_marks_of_nothing_are_read_at_once() {
        let source = "&".repeat(1_000_000);
        let start = std::time::Instant::now();
        assert_eq!(plain(&RULES.parse(&source).unwrap()), source);
        // Without MAX_ENTITY it takes more than a minute, even on a fast machine.
        assert!(start.elapsed().as_secs() < 20);
        // A control character is not one that a message can have.
        assert_eq!(plain(&RULES.parse("a&#0;b").unwrap()), "a&#0;b");
    }

    #[test]
    fn a_link_to_nowhere_is_only_text() {
        let nodes = RULES.parse("<a href=\"\">Runbook</a>").unwrap();
        assert_eq!(nodes, [tag("a", None, vec![text("Runbook")])]);
        assert_eq!(plain(&nodes), "Runbook");
        let nodes = RULES.parse("<a href=\"https://a.example/?b=c d&quot;\">x</a>");
        let url = Some("https://a.example/?b=c%20d%22");
        assert_eq!(nodes.unwrap(), [tag("a", url, vec![text("x")])]);
        for url in ["https://", "https://a b", "http://[1"] {
            let nodes = RULES.parse(&format!("<a href=\"{url}\">x</a>")).unwrap();
            assert_eq!(nodes, [tag("a", None, vec![text("x")])], "{url}");
        }
    }
}
