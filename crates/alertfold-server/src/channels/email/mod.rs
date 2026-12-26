//! Emails cannot be edited, so an incident is a conversation: one to open it,
//! one for each new severity and one to close it.
//!
//! What it says is here. Each way of sending it is a [`Sender`].

mod resend;
mod smtp;

use alertfold_sdk::Severity;
use askama::Template;
use async_trait::async_trait;
use lettre::message::Mailbox;
use sha2::{Digest, Sha256};

use self::{resend::Resend, smtp::Smtp};
use super::{Channel, ChannelError};
use crate::{
    incident::{Incident, Status},
    settings::EmailConfig,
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

/// Who it is from and who gets it.
#[derive(Clone)]
struct People {
    from: Mailbox,
    to: Vec<Mailbox>,
    cc: Vec<Mailbox>,
    /// Never in what the others get.
    bcc: Vec<Mailbox>,
    reply_to: Vec<Mailbox>,
}

pub struct Email {
    people: People,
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
#[template(path = "email.txt")]
struct Text<'a> {
    incident: &'a Incident,
    state: &'a str,
    since: &'a str,
}

impl Email {
    pub fn new(http: reqwest::Client, config: &EmailConfig) -> Result<Self, String> {
        let sender: Box<dyn Sender> = match (&config.smtp, &config.resend) {
            (Some(smtp), None) => Box::new(Smtp::new(smtp)?),
            (None, Some(resend)) => Box::new(Resend::new(http, resend)),
            _ => return Err("`email` needs exactly one of `smtp` or `resend`".to_owned()),
        };
        Ok(Self {
            people: People {
                from: config.from.clone(),
                to: config.to.clone(),
                cc: config.cc.clone(),
                bcc: config.bcc.clone(),
                reply_to: config.reply_to.clone(),
            },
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
        let subject = subject(incident);
        // The time tells apart two incidents with the same number, as after
        // starting again with an empty database.
        let thread = format!(
            "<alertfold.{}.{}@{}>",
            incident.id,
            incident.first_seen.as_millisecond(),
            self.people.from.email.domain()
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
        } = &self.people;
        for list in [std::slice::from_ref(from), to, cc, bcc, reply_to] {
            for person in list {
                hash.update(person.to_string().as_bytes());
                hash.update([0]);
            }
            hash.update([1]);
        }
        let key = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(Letter {
            people: self.people.clone(),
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
    match (incident.status, incident.severity) {
        (Status::Resolved, _) => match incident.duration() {
            Some(duration) => format!("✅ Resolved after {duration}"),
            None => "✅ Resolved".to_owned(),
        },
        (_, Severity::Critical) => "🔴 Critical".to_owned(),
        (_, Severity::Warning) => "🟠 Warning".to_owned(),
        (_, Severity::Info) => "🔵 Info".to_owned(),
    }
}

fn color(incident: &Incident) -> &'static str {
    match (incident.status, incident.severity) {
        (Status::Resolved, _) => "#1a7f37",
        (_, Severity::Critical) => "#cf222e",
        (_, Severity::Warning) => "#bc4c00",
        (_, Severity::Info) => "#0969da",
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use alertfold_sdk::{Link, Nature};
    use jiff::Timestamp;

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
            labels: [("team".into(), "web".into())].into(),
            links: vec![Link {
                title: "Logs".into(),
                url: "https://logs.example.com/?a=1&b=2".into(),
            }],
            count: 1,
            first_seen: at(0),
            last_seen: at(0),
            resolved_at: None,
        }
    }

    fn people() -> People {
        let address = |text| Mailbox::from_str(text).unwrap();
        People {
            from: address("Alertfold <alerts@example.com>"),
            to: vec![address("a@example.com"), address("Bea <b@example.com>")],
            cc: vec![address("c@example.com")],
            bcc: vec![address("d@example.com"), address("Eve <e@example.com>")],
            reply_to: vec![address("team@example.com")],
        }
    }

    fn letter_to(people: People, incident: &Incident) -> Letter {
        let sender = Box::new(Nobody);
        Email { people, sender }.letter(incident).unwrap()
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
                .contains("Logs: https://logs.example.com/?a=1&b=2")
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
    fn an_incident_is_a_conversation() {
        let start = incident();
        let mut end = start.clone();
        end.status = Status::Resolved;
        end.resolved_at = Some(Timestamp::from_second(1_800_000_300).unwrap());
        let (first, last) = (letter(&start), letter(&end));
        assert_eq!(first.thread, "<alertfold.7.1800000000000@example.com>");
        assert_eq!(first.thread, last.thread);
        assert_eq!(last.subject, format!("Re: {}", first.subject));
        assert!(
            last.text.starts_with("✅ Resolved after 5m"),
            "{}",
            last.text
        );

        let mut other = start.clone();
        other.id = 8;
        assert_ne!(letter(&other).thread, first.thread);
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
