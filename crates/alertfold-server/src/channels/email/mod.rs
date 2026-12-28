//! Emails cannot be edited, so an incident is a conversation: one to open it,
//! one for each new severity and one to close it.
//!
//! What it says is here. Each way of sending it is a [`Sender`].

mod resend;
mod smtp;

use std::collections::BTreeMap;

use alertfold_sdk::{Nature, Severity};
use askama::Template;
use async_trait::async_trait;
use sha2::{Digest, Sha256};

use self::{resend::Resend, smtp::Smtp};
use super::{Channel, ChannelError};
use crate::{
    incident::{Group, Incident, Status},
    settings::{EmailConfig, People},
    web,
};

/// Longer ones are cut in every inbox.
const MAX_SUBJECT: usize = 150;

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
    /// The same for all the emails of an incident, also if its nature changes.
    domain: String,
    sender: Box<dyn Sender>,
}

#[derive(Template)]
#[template(path = "email.html")]
struct Html<'a> {
    incident: &'a Incident,
    state: &'a str,
    color: &'static str,
    since: &'a str,
}

#[derive(Template)]
#[template(path = "email.md")]
struct Text<'a> {
    incident: &'a Incident,
    state: &'a str,
    since: &'a str,
}

#[derive(Template)]
#[template(path = "email_group.html")]
struct GroupHtml<'a> {
    title: &'a str,
    color: &'static str,
    incidents: &'a [Line<'a>],
    more: usize,
}

#[derive(Template)]
#[template(path = "email_group.md")]
struct GroupText<'a> {
    title: &'a str,
    incidents: &'a [Line<'a>],
    more: usize,
}

/// An incident, how it is and its page.
type Line<'a> = (&'a Incident, String, Option<String>);

impl Email {
    pub fn new(http: reqwest::Client, config: &EmailConfig) -> Result<Self, String> {
        let sender: Box<dyn Sender> = match (&config.smtp, &config.resend) {
            (Some(smtp), None) => Box::new(Smtp::new(smtp)?),
            (None, Some(resend)) => Box::new(Resend::new(http, resend)),
            _ => return Err("`email` needs exactly one of `smtp` or `resend`".to_owned()),
        };
        Ok(Self {
            people: Nature::ALL
                .iter()
                .map(|&nature| (nature, config.people(nature)))
                .collect(),
            domain: config.from.email.domain().to_owned(),
            sender,
        })
    }

    fn letter(&self, incident: &Incident) -> Result<Letter, String> {
        let state = state(incident);
        let since = incident
            .first_seen
            .strftime("%Y-%m-%d %H:%M UTC")
            .to_string();
        let html = Html {
            incident,
            state: &state,
            color: color(incident),
            since: &since,
        };
        let text = Text {
            incident,
            state: &state,
            since: &since,
        };
        let html = html.render().map_err(|error| error.to_string())?;
        let text = text.render().map_err(|error| error.to_string())?;
        self.write(incident.nature, incident, subject(incident), text, html)
    }

    fn group_letter(&self, group: &Group) -> Result<Letter, String> {
        // They are the same conversation as the email about the first one.
        let first = group.incidents.iter().min_by_key(|incident| incident.id);
        let (Some(first), Some(worst)) = (first, group.incidents.first()) else {
            return Err("there is nothing to tell".to_owned());
        };
        let line = |incident| (incident, state(incident), group.url(incident));
        let named: Vec<Line<'_>> = group.listed().into_iter().map(line).collect();
        let more = group.incidents.len() - named.len();
        let title = format!("{}: {}", web::title(group.nature), group.state());
        let html = GroupHtml {
            title: &title,
            color: color(worst),
            incidents: &named,
            more,
        };
        let text = GroupText {
            title: &title,
            incidents: &named,
            more,
        };
        let html = html.render().map_err(|error| error.to_string())?;
        let text = text.render().map_err(|error| error.to_string())?;
        // The same in all of them, or some programs start another conversation.
        let subject = format!("Re: {}", subject(first).trim_start_matches("Re: "));
        self.write(group.nature, first, subject, text, html)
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

    fn preview(&self, incident: &Incident, _: Option<&str>) -> Result<String, String> {
        let letter = self.letter(incident)?;
        Ok(format!("Subject: {}\n\n{}", letter.subject, letter.text))
    }
}

/// It does not say how bad it is or if it is over: some programs start another
/// conversation when it changes.
fn subject(incident: &Incident) -> String {
    let again = match incident.status {
        Status::Resolved => "Re: ",
        Status::Open | Status::Notice => "",
    };
    let subject = format!("{again}[{}] {}", incident.nature, incident.title);
    // In one line, whatever the title has.
    let clean = |c: char| if c.is_control() { ' ' } else { c };
    let subject: String = subject.chars().map(clean).collect();
    let subject = subject.split_whitespace().collect::<Vec<_>>().join(" ");
    match subject.char_indices().nth(MAX_SUBJECT) {
        Some((end, _)) => format!("{}…", &subject[..end]),
        None => subject,
    }
}

fn state(incident: &Incident) -> String {
    let state = match (incident.status, incident.severity) {
        (Status::Resolved, _) if let Some(continuation) = incident.continuation() => {
            format!("{} {continuation}", incident.icon())
        }
        (Status::Resolved, _) => match (incident.quiet(), incident.duration()) {
            (Some(quiet), _) => format!("⚪ Closed: no news of it for {quiet}"),
            (None, Some(duration)) => format!("✅ Resolved after {duration}"),
            (None, None) => "✅ Resolved".to_owned(),
        },
        (_, Severity::Critical) => "🔴 Critical".to_owned(),
        (_, Severity::Warning) => "🟠 Warning".to_owned(),
        (_, Severity::Info) => "🔵 Info".to_owned(),
    };
    let again = incident.recurrence().map(|text| format!(" · 🔁 {text}"));
    let lasts = incident.still_open().map(|text| format!(" · ⏰ {text}"));
    state + &again.unwrap_or_default() + &lasts.unwrap_or_default()
}

fn color(incident: &Incident) -> &'static str {
    match (incident.status, incident.severity) {
        (Status::Resolved, _) if incident.quiet().or(incident.continuation()).is_some() => {
            "#57606a"
        }
        (Status::Resolved, _) => "#1a7f37",
        (_, Severity::Critical) => "#cf222e",
        (_, Severity::Warning) => "#bc4c00",
        (_, Severity::Info) => "#0969da",
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use alertfold_sdk::Link;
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
            domain: people.from.email.domain().to_owned(),
            people: [(nature, people)].into(),
            sender: Box::new(Nobody),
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
            letter.html.contains("Shop is &#60;down&#62;"),
            "{}",
            letter.html
        );
        assert!(!letter.html.contains("<down>"));
        assert!(
            letter
                .html
                .contains("href=\"https://logs.example.com/?a=1&#38;b=2\"")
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
}
