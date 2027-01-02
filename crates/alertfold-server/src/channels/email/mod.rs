//! Emails cannot be edited, so an incident is a conversation: one to open it,
//! one for each new severity and one to close it.
//!
//! What it says is here. Each way of sending it is a [`Sender`].

mod resend;
mod smtp;

use std::collections::BTreeMap;

use alertfold_sdk::Nature;
use async_trait::async_trait;
use sha2::{Digest, Sha256};

use self::{resend::Resend, smtp::Smtp};
use super::{
    Channel, ChannelError, Given,
    markup::{Node, Rules, Tag, decode, escape, plain},
    standard,
    template::{BLOCKS, Dialect, Drawn, Format, GroupTemplate, Own, Template, Templates, one_line},
};
use crate::{
    incident::{Group, Incident, Status},
    settings::{EmailConfig, People, own},
    store::StoreError,
    web,
};

/// Longer ones are cut in every inbox.
const MAX_SUBJECT: usize = 150;

/// Only what goes inside its body: the rest is in [`page`].
pub static DIALECT: Dialect = Dialect {
    rules: Rules {
        name: "an email",
        tags: &["b", "i", "u", "s", "code", "pre", "blockquote", "a"],
        also: is_of_email,
        addresses: &["https://", "http://", "mailto:"],
    },
    key: "template",
    table: "email",
    format: Format::Email,
    titled: false,
    standard: standard::EMAIL,
    standard_group: standard::EMAIL_GROUP,
    summary: usize::MAX,
    check: |_| Ok(()),
};

static SUBJECT: Dialect = Dialect {
    rules: Rules {
        name: "a subject",
        tags: &[],
        also: |_| false,
        addresses: &[],
    },
    key: "subject",
    table: "email",
    format: Format::Message,
    titled: false,
    standard: standard::SUBJECT,
    standard_group: "",
    summary: MAX_SUBJECT,
    check: |_| Ok(()),
};

/// Any tag of a text can have style, as emails have nowhere else to put it. Nothing
/// here can load or run something.
fn is_of_email(tag: &Tag<'_>) -> bool {
    let known = [
        "a",
        "b",
        "blockquote",
        "br",
        "code",
        "del",
        "div",
        "em",
        "h1",
        "h2",
        "h3",
        "hr",
        "i",
        "li",
        "ol",
        "p",
        "pre",
        "s",
        "small",
        "span",
        "strong",
        "table",
        "tbody",
        "td",
        "th",
        "thead",
        "tr",
        "u",
        "ul",
    ];
    let good = |(name, value): &(&str, Option<&str>)| match *name {
        "style" => value.is_some_and(is_plain_style),
        "href" => tag.name == "a" && value.is_some(),
        "align" | "valign" | "width" | "colspan" => {
            ["table", "td", "th", "tr"].contains(&tag.name) && value.is_some()
        }
        _ => false,
    };
    known.contains(&tag.name)
        && tag.attributes.iter().all(good)
        && (tag.name != "a" || tag.value("href").is_some())
}

/// Whether it only has colors, sizes and the like. An address in it would be loaded
/// when somebody opens the email, and an alert may have written it.
fn is_plain_style(style: &str) -> bool {
    let style = decode(style).to_ascii_lowercase();
    let known = ["rgb", "rgba", "hsl", "hsla", "calc"];
    !style.contains(['\\', '@', '{', '}', '<', '>'])
        && !style.contains("/*")
        && !style.chars().any(|c| c.is_control() && c != '\n')
        && style.match_indices('(').all(|(at, _)| {
            let before = &style[..at];
            let word = |c: char| c.is_alphanumeric() || c == '-';
            known.contains(&&before[before.trim_end_matches(word).len()..])
        })
}

/// Whoever takes the emails to where they go. Another one is a file in this
/// folder, its settings, and a line in [`Email::new`].
#[async_trait]
trait Sender: Send + Sync {
    async fn send(&self, letter: &Letter) -> Result<(), ChannelError>;
}

struct Letter {
    people: People,
    subject: String,
    text: String,
    html: String,
    /// The same for every email about an incident. Mail programs show together
    /// those that answer to the same one, although it was never sent.
    thread: String,
    /// The same if the same email is sent again, for senders that can tell.
    key: String,
}

impl Letter {
    /// The headers that do not depend on how it is sent. The second one is for
    /// automatic answers not to be sent.
    fn headers(&self) -> [(&'static str, &str); 3] {
        [
            ("In-Reply-To", &self.thread),
            ("References", &self.thread),
            ("Auto-Submitted", "auto-generated"),
        ]
    }
}

pub struct Email {
    people: BTreeMap<Nature, People>,
    recipients: Vec<String>,
    /// The same for all the emails of an incident, also if its nature changes.
    domain: String,
    sender: Box<dyn Sender>,
    templates: Templates,
    subjects: Templates,
}

impl Email {
    pub fn new(http: reqwest::Client, config: &EmailConfig, name: &str) -> Result<Self, String> {
        let sender: Box<dyn Sender> = match (&config.smtp, &config.resend) {
            (Some(smtp), None) => Box::new(Smtp::new(smtp)?),
            (None, Some(resend)) => Box::new(Resend::new(http, resend)),
            _ => return Err("`email` needs exactly one of `smtp` or `resend`".to_owned()),
        };
        let main = [&config.to, &config.cc, &config.bcc];
        let mut recipients: Vec<_> = main
            .into_iter()
            .flatten()
            .map(|person| format!("email {}", person.email.to_string().to_lowercase()))
            .collect();
        recipients.sort();
        recipients.dedup();
        Ok(Self {
            recipients,
            people: Nature::ALL
                .iter()
                .map(|&nature| (nature, config.people(nature)))
                .collect(),
            domain: config.from.email.domain().to_owned(),
            sender,
            templates: Templates::new(&DIALECT, name, own!(config)),
            subjects: Templates::new(
                &SUBJECT,
                name,
                Own {
                    template: config.subject.clone(),
                    templates: config.subjects.clone(),
                    ..Own::default()
                },
            ),
        })
    }

    fn letter(&self, incident: &Incident) -> Result<Letter, String> {
        let drawn = self.templates.message(incident).message;
        let text = match self.templates.is_standard(incident.nature) {
            true => standard_text(incident).unwrap_or_else(|_| text(&drawn.text_nodes)),
            false => text(&drawn.text_nodes),
        };
        let html = page(&incident.title, &drawn);
        self.write(
            incident.nature,
            incident,
            self.subject(incident),
            text,
            html,
        )
    }

    fn group_letter(&self, group: &Group) -> Result<Letter, String> {
        // They are the same conversation as the email about the first one.
        let first = group.incidents.iter().min_by_key(|incident| incident.id);
        let first = first.ok_or("there is nothing to tell")?;
        let drawn = self.templates.group_message(group).message;
        let text = match self.templates.is_standard_group(group.nature) {
            true => standard_group_text(group).unwrap_or_else(|_| text(&drawn.text_nodes)),
            false => text(&drawn.text_nodes),
        };
        let title = format!("{}: {}", web::title(group.nature), group.state());
        let html = page(&title, &drawn);
        // The same in all of them, or some programs start another conversation.
        let subject = self.subject(first);
        let subject = format!("Re: {}", subject.trim_start_matches("Re: "));
        self.write(group.nature, first, subject, text, html)
    }

    fn subject(&self, incident: &Incident) -> String {
        subject(incident, &self.subjects.message(incident).message)
    }

    /// `incident` is the one that started the conversation.
    fn write(
        &self,
        nature: Nature,
        incident: &Incident,
        subject: String,
        text: String,
        html: String,
    ) -> Result<Letter, String> {
        let people = self.people.get(&nature);
        let people = people.ok_or("nobody gets this nature")?;
        // The time tells apart two incidents with the same number, as after
        // starting again with an empty database.
        let thread = format!(
            "<alertfold.{}.{}@{}>",
            incident.id,
            incident.first_seen.as_millisecond(),
            self.domain
        );
        // With the last time, or one that got better and then worse again would
        // be taken for the first.
        let seen = incident.last_seen.as_millisecond().to_string();
        let mut hash = Sha256::new();
        for part in [&thread, &seen, &subject, &text, &html] {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        // Two destinations may tell the same to different people.
        let People {
            from,
            to,
            cc,
            bcc,
            reply_to,
        } = people;
        for list in [std::slice::from_ref(from), to, cc, bcc, reply_to] {
            for person in list {
                hash.update(person.to_string().as_bytes());
                hash.update([0]);
            }
            hash.update([1]);
        }
        let key = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(Letter {
            people: people.clone(),
            subject,
            text,
            html,
            thread,
            key,
        })
    }
}

#[async_trait]
impl Channel for Email {
    fn can_edit(&self) -> bool {
        false
    }

    async fn recipients(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.recipients.clone())
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        let letter = self.letter(incident).map_err(ChannelError::Failed)?;
        self.sender.send(&letter).await?;
        Ok(String::new())
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        let letter = self.group_letter(group).map_err(ChannelError::Failed)?;
        self.sender.send(&letter).await?;
        Ok(String::new())
    }

    async fn edit(&self, _: &str, _: &Incident) -> Result<(), ChannelError> {
        Err(ChannelError::Gone)
    }

    fn templates(&self) -> Option<&Templates> {
        Some(&self.templates)
    }

    fn subjects(&self) -> Option<&Templates> {
        Some(&self.subjects)
    }

    async fn send_test(&self, incident: &Incident, given: Given<'_>) -> Result<(), ChannelError> {
        let wrong = ChannelError::Failed;
        let title = self.subjects.preview(incident, given.subject);
        let drawn = self.templates.preview(incident, given.template);
        let title = subject(incident, &title.map_err(wrong)?);
        let drawn = drawn.map_err(wrong)?;
        let letter = self.write(
            incident.nature,
            incident,
            format!("🧪 Test: {title}"),
            text(&drawn.text_nodes),
            page(&incident.title, &drawn),
        );
        self.sender.send(&letter.map_err(wrong)?).await
    }
}

/// What a template says, in one line and with the mark of an answer when it ends.
fn subject(incident: &Incident, drawn: &Drawn) -> String {
    let again = match incident.status {
        Status::Resolved => "Re: ",
        Status::Open | Status::Notice => "",
    };
    let subject = one_line(&format!("{again}{}", plain(&drawn.text_nodes)));
    match subject.char_indices().nth(MAX_SUBJECT) {
        Some((end, _)) => format!("{}…", &subject[..end]),
        None => subject,
    }
}

/// The rest of the HTML of an email.
fn page(title: &str, drawn: &Drawn) -> String {
    let title = escape(title);
    let body = &drawn.text;
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark">
<title>{title}</title>
</head>
<body style="margin:0;padding:16px;font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif">
{body}
</body>
</html>"#
    )
}

fn standard_text(incident: &Incident) -> Result<String, String> {
    let template = Template::try_from(standard::EMAIL_TEXT.to_owned())?;
    unescape(&template.write_one(incident)?)
}

fn standard_group_text(group: &Group) -> Result<String, String> {
    let template = GroupTemplate::try_from(standard::EMAIL_GROUP_TEXT.to_owned())?;
    unescape(&template.write(group)?)
}

/// What a template without tags wrote, as text.
fn unescape(written: &str) -> Result<String, String> {
    Ok(plain(&SUBJECT.rules.parse(written)?))
}

/// The same for programs that show no HTML.
fn text(nodes: &[Node]) -> String {
    let mut out = String::new();
    add_text(nodes, false, &mut out);
    let mut text = String::new();
    // One empty line at most.
    for line in out.trim().lines().map(str::trim_end) {
        if !(line.is_empty() && text.ends_with("\n\n")) {
            text += line;
            text.push('\n');
        }
    }
    text
}

/// `kept` is if the spaces and the lines are as they are written.
fn add_text(nodes: &[Node], kept: bool, out: &mut String) {
    for node in nodes {
        match node {
            Node::Text(text) if kept => *out += text,
            Node::Text(text) => {
                for c in text.chars() {
                    if !c.is_ascii_whitespace() {
                        out.push(c);
                    } else if !out.is_empty() && !out.ends_with([' ', '\n']) {
                        out.push(' ');
                    }
                }
            }
            Node::Tag { name, url, inside } => {
                let name = name.as_str();
                let apart = [
                    "p",
                    "h1",
                    "h2",
                    "h3",
                    "blockquote",
                    "pre",
                    "table",
                    "ul",
                    "ol",
                ];
                let block = BLOCKS.contains(&name) && name != "br";
                if block {
                    end_line(out, if apart.contains(&name) { 2 } else { 1 });
                }
                match name {
                    "br" => out.push('\n'),
                    "hr" => *out += "---",
                    "li" => *out += "- ",
                    _ => {}
                }
                match url {
                    Some(url) => {
                        let title = plain(inside);
                        let same = title.trim() == url || title.trim().is_empty();
                        *out += &if same {
                            url.clone()
                        } else {
                            format!("{title} ({url})")
                        };
                    }
                    None => add_text(inside, kept || name == "pre", out),
                }
                match name {
                    "td" | "th" => out.push(' '),
                    _ if block => end_line(out, if apart.contains(&name) { 2 } else { 1 }),
                    _ => {}
                }
            }
        }
    }
}

/// So that what comes next is after so many line breaks.
fn end_line(out: &mut String, breaks: usize) {
    out.truncate(out.trim_end_matches(' ').len());
    let there = out.len() - out.trim_end_matches('\n').len();
    if !out.is_empty() {
        *out += &"\n".repeat(breaks.saturating_sub(there));
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use alertfold_sdk::{Link, Severity};
    use jiff::Timestamp;
    use lettre::message::Mailbox;

    use super::*;

    struct Nobody;

    #[async_trait]
    impl Sender for Nobody {
        async fn send(&self, _: &Letter) -> Result<(), ChannelError> {
            Ok(())
        }
    }

    pub fn incident() -> Incident {
        let at = |second: i64| Timestamp::from_second(1_800_000_000 + second).unwrap();
        Incident {
            id: 7,
            source: "gatus".into(),
            status: Status::Open,
            nature: Nature::Outage,
            severity: Severity::Critical,
            title: "Shop is <down>".into(),
            summary: "It answered 502 & then nothing".into(),
            service: Some("shop".into()),
            labels: [("team".into(), "shop".into())].into(),
            links: vec![Link {
                title: "Logs".into(),
                url: "https://logs.example.com/?a=1&b=2".into(),
            }],
            about: Vec::new(),
            count: 1,
            episode: 1,
            reminder: None,
            recurring_since: at(0),
            returned_as: None,
            first_seen: at(0),
            last_seen: at(0),
            resolved_at: None,
            acknowledged_by: None,
            silenced: None,
        }
    }

    fn people() -> People {
        let address = |text| Mailbox::from_str(text).unwrap();
        People {
            from: address("Alertfold <alerts@example.com>"),
            to: vec![
                address("ops@example.com"),
                address("Mira <mira@example.com>"),
            ],
            cc: vec![address("shop@example.com")],
            bcc: vec![
                address("audit@example.com"),
                address("Archive <archive@example.com>"),
            ],
            reply_to: vec![address("team@example.com")],
        }
    }

    fn email(people: People, nature: Nature) -> Email {
        Email {
            recipients: Vec::new(),
            domain: people.from.email.domain().to_owned(),
            people: [(nature, people)].into(),
            sender: Box::new(Nobody),
            templates: Templates::new(&DIALECT, "mail", Own::default()),
            subjects: Templates::new(&SUBJECT, "mail", Own::default()),
        }
    }

    fn letter_to(people: People, incident: &Incident) -> Letter {
        email(people, incident.nature).letter(incident).unwrap()
    }

    pub fn letter(incident: &Incident) -> Letter {
        letter_to(people(), incident)
    }

    #[test]
    fn what_comes_from_the_alert_is_only_text() {
        let letter = letter(&incident());
        assert!(
            letter.html.contains("Shop is &lt;down&gt;"),
            "{}",
            letter.html
        );
        assert!(!letter.html.contains("<down>"));
        assert!(
            letter
                .html
                .contains("href=\"https://logs.example.com/?a=1&amp;b=2\"")
        );
        assert!(letter.text.contains("Shop is <down>"));
        assert!(
            letter
                .text
                .contains("[Logs](https://logs.example.com/?a=1&b=2)")
        );
    }

    #[test]
    fn the_subject_is_one_line() {
        let mut incident = incident();
        incident.title = "Shop\r\nBcc: everybody@example.com \u{7}is down".into();
        assert_eq!(
            letter(&incident).subject,
            "[outage] Shop Bcc: everybody@example.com is down"
        );
        incident.title = "ñ".repeat(500);
        assert_eq!(letter(&incident).subject.chars().count(), MAX_SUBJECT + 1);
    }

    #[test]
    fn a_group_follows_the_conversation_of_its_first_incident() {
        let mut worse = incident();
        worse.id = 9;
        worse.title = "Pay is <slow>".into();
        let group = Group {
            id: 1,
            nature: Nature::Outage,
            incidents: vec![worse, incident(), incident()],
            news: Severity::Critical,
            list: 2,
            page: Some("https://alerts.example.com".into()),
        };
        let first = letter(&incident());
        let letter = email(people(), Nature::Outage)
            .group_letter(&group)
            .unwrap();
        assert_eq!(letter.thread, first.thread);
        assert_eq!(letter.subject, format!("Re: {}", first.subject));
        assert_eq!(
            letter.text,
            "**Outages: 3 open**\n\n\
             - 🔴 Critical: [Pay is <slow>](https://alerts.example.com/alerts/9) · shop · gatus\n\
             - 🔴 Critical: [Shop is <down>](https://alerts.example.com/alerts/7) · shop · gatus\n\
             - and 1 more\n"
        );
        assert!(!letter.html.contains("<slow>"));
        assert!(letter.html.contains("https://alerts.example.com/alerts/9"));
    }

    #[test]
    fn an_incident_is_a_conversation() {
        let start = incident();
        let mut end = start.clone();
        end.status = Status::Resolved;
        end.last_seen = Timestamp::from_second(1_800_000_300).unwrap();
        end.resolved_at = Some(end.last_seen);
        let (first, last) = (letter(&start), letter(&end));
        assert_eq!(first.thread, "<alertfold.7.1800000000000@example.com>");
        assert_eq!(first.thread, last.thread);
        assert_eq!(last.subject, format!("Re: {}", first.subject));
        assert!(
            last.text.starts_with("✅ Resolved after 5m"),
            "{}",
            last.text
        );

        // Nobody said that this one ended.
        end.last_seen = start.last_seen;
        let quiet = letter(&end).text;
        assert!(
            quiet.starts_with("⚪ Closed: no news of it for 5m"),
            "{quiet}"
        );

        let mut other = start.clone();
        other.id = 8;
        assert_ne!(letter(&other).thread, first.thread);
    }

    #[test]
    fn a_nature_changes_only_what_it_says() {
        let config: EmailConfig<String> = toml::from_str(
            r#"
            from = "Alerts <alerts@example.com>"
            to = ["ops@example.com"]
            bcc = ["archive@example.com"]
            smtp = { host = "a.example" }
            [natures.security]
            from = "Security <security@sec.example.com>"
            to = ["one@example.com", "two@example.com"]
            [natures.update]
            bcc = []
            "#,
        )
        .unwrap();
        let general = config.people(Nature::Outage);
        assert_eq!(general.from.to_string(), "Alerts <alerts@example.com>");
        let security = config.people(Nature::Security);
        assert_eq!(security.from.email.to_string(), "security@sec.example.com");
        assert_eq!(security.to.len(), 2);
        assert_eq!(security.bcc, general.bcc);
        let update = config.people(Nature::Update);
        assert_eq!((update.to, update.bcc), (general.to, vec![]));

        let sent = Email::new(
            crate::channels::http_client().unwrap(),
            &config
                .try_map(|secret| Ok::<_, String>(secret.as_str().into()))
                .unwrap(),
            "mail",
        )
        .unwrap();
        let mut incident = incident();
        let outage = sent.letter(&incident).unwrap();
        incident.nature = Nature::Security;
        let changed = sent.letter(&incident).unwrap();
        assert_eq!(changed.people, security);
        assert_eq!(changed.thread, outage.thread);
    }

    #[test]
    fn only_the_same_email_has_the_same_key() {
        let first = incident();
        assert_eq!(letter(&first).key, letter(&first).key);
        let mut later = first.clone();
        later.last_seen = Timestamp::from_second(1_800_000_060).unwrap();
        assert_ne!(letter(&later).key, letter(&first).key);
        let mut others = people();
        others.cc.append(&mut others.bcc);
        assert_ne!(letter_to(others, &first).key, letter(&first).key);
    }

    fn with(config: &str) -> Email {
        let config = format!("template = '''{config}\nsmtp = {{ host = \"a.example\" }}");
        let config = format!("from = \"a@example.com\"\nto = [\"b@example.com\"]\n{config}");
        let config: EmailConfig<String> = toml::from_str(&config).unwrap();
        let config = config.try_map(|secret| Ok::<_, String>(secret.as_str().into()));
        let http = crate::channels::http_client().unwrap();
        Email::new(http, &config.unwrap(), "mail").unwrap()
    }

    #[test]
    fn a_template_makes_the_html_and_the_text() {
        let email = with(
            "<h1 style=\"color:{{ color }}\">{{ title }}</h1>\n<p>{{ summary }}<br>now</p>\n\
             <ul>\n<li>One</li>\n<li><a href=\"{{ links[0].url }}\">Logs</a></li>\n</ul>'''\n\
             subject = \"{{ service }}: {{ title }}\"\nsubjects.task = \"task\"",
        );
        assert_eq!(email.problem(), None);
        let letter = email.letter(&incident()).unwrap();
        assert_eq!(letter.subject, "shop: Shop is <down>");
        assert_eq!(
            letter.text,
            "Shop is <down>\n\nIt answered 502 & then nothing\nnow\n\n- One\n\
             - Logs (https://logs.example.com/?a=1&b=2)\n"
        );
        let html =
            "<h1 style=\"color:#cf222e\">Shop is &lt;down&gt;</h1>\n<p>It answered 502 &amp; then";
        assert!(letter.html.contains(html), "{}", letter.html);
        assert!(letter.html.ends_with("</ul>\n</body>\n</html>"));
        let task = Incident {
            nature: Nature::Task,
            status: Status::Resolved,
            ..incident()
        };
        assert_eq!(email.letter(&task).unwrap().subject, "Re: task");
    }

    #[test]
    fn the_lines_of_a_simple_template_are_kept() {
        let letter = with("<b>{{ title }}</b>\n{{ source }}'''")
            .letter(&incident())
            .unwrap();
        assert!(letter.html.contains("</b><br>\ngatus\n</body>"));
        assert_eq!(letter.text, "Shop is <down>\ngatus\n");
    }

    #[test]
    fn nothing_that_loads_or_runs_is_taken() {
        let templates = Templates::new(&DIALECT, "mail", Own::default());
        for (source, expected) in [
            ("<script>x</script>", "an email does not take <script>"),
            (
                "<img src=\"https://a.example/x.png\">",
                "does not take <img",
            ),
            ("<p onclick=\"x\">x</p>", "does not take <p onclick"),
            ("<a style=\"x\">x</a>", "does not take <a style"),
            (
                "<a href=\"javascript:x\">x</a>",
                "has to start with https://",
            ),
            ("<style>x</style>", "does not take <style>"),
            (
                "<p style=\"background:url(https://a.example)\">x</p>",
                "does not take <p style",
            ),
            ("<p style=\"a:&#117;rl(x)\">x</p>", "does not take"),
            ("<p style=\"a:u\\72l(x)\">x</p>", "does not take"),
            ("<p style=\"a:url/**/(x)\">x</p>", "does not take"),
            ("<p style=\"a:image-set('x')\">x</p>", "does not take"),
            ("<p style=\"a:xrgb(1)\">x</p>", "does not take"),
            (
                "<p style=\"color:{{ 'red;a:url(x)' }}\">x</p>",
                "does not take",
            ),
        ] {
            let error = templates.preview(&incident(), Some(source)).unwrap_err();
            assert!(error.contains(expected), "{source}\n{error}");
        }
        for source in [
            "<a href=\"mailto:a@example.com\" style=\"color:red\">x</a>",
            "<p style=\"color:rgb(1, 2, 3);width:calc(100% - 1px);font:16px/1.5 'A B'\">x</p>",
            "<table><tr><td align=\"right\">x</td></tr></table><hr>",
        ] {
            templates.preview(&incident(), Some(source)).unwrap();
        }
    }
}
