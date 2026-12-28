use std::{collections::BTreeMap, fmt};

use alertfold_sdk::{Link, Nature, Severity, Subject};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Resolved,
    /// Something that happened once: it is never open.
    Notice,
}

impl Status {
    pub const ALL: &'static [Self] = &[Self::Open, Self::Resolved, Self::Notice];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::Notice => "notice",
        }
    }
}

/// One problem, however many times its source reports it. Channels render
/// this, each in its own way.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Incident {
    #[cfg_attr(test, ts(type = "number"))]
    pub id: i64,
    pub source: String,
    pub status: Status,
    pub nature: Nature,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub service: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub links: Vec<Link>,
    /// The things that it is about, as `subjects` writes them.
    pub about: Vec<Subject>,
    /// Times it was reported.
    #[cfg_attr(test, ts(type = "number"))]
    pub count: i64,
    /// Which time in a row it is, if it keeps ending and coming back.
    #[cfg_attr(test, ts(type = "number"))]
    pub episode: i64,
    /// When the first of those times began.
    #[cfg_attr(test, ts(type = "string"))]
    pub recurring_since: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    pub first_seen: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    pub last_seen: Timestamp,
    #[cfg_attr(test, ts(type = "string | null"))]
    pub resolved_at: Option<Timestamp>,
    /// How severe it was when it came back, if it did soon after it ended.
    pub returned_as: Option<Severity>,
    /// Who said that they are on it.
    pub acknowledged_by: Option<String>,
    pub silenced: Option<Silence>,
    /// When the message is sent again because it lasts, if that is why.
    #[serde(skip)]
    pub reminder: Option<Timestamp>,
}

/// Another incident that has to do with one.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Relative {
    #[cfg_attr(test, ts(type = "number"))]
    pub id: i64,
    pub source: String,
    pub status: Status,
    pub severity: Severity,
    pub title: String,
    #[cfg_attr(test, ts(type = "string"))]
    pub first_seen: Timestamp,
    /// What both are about.
    pub shared: Vec<Subject>,
}

/// Some of them, the open ones first and then the latest.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Relatives {
    /// How many there are.
    pub total: u32,
    pub some: Vec<Relative>,
}

/// What else is known about the things that an incident is about.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Related {
    /// About the same website, image, repository, vulnerability or attacker.
    pub same: Relatives,
    /// In the same server at about the same time. One may have nothing to do with
    /// the other.
    pub nearby: Relatives,
}

/// Several incidents of a nature that share a message, the ones that matter most
/// first.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub id: i64,
    pub nature: Nature,
    pub incidents: Vec<Incident>,
    /// How severe what is new in it is.
    pub news: Severity,
    /// How many to name.
    pub list: usize,
    /// The address of the page.
    pub page: Option<String>,
}

impl Group {
    pub fn count(&self, status: Status) -> usize {
        let is = |incident: &&Incident| incident.status == status;
        self.incidents.iter().filter(is).count()
    }

    /// The ones to name, as not all of them may fit. First what a reminder is about, or
    /// it might not say.
    pub fn listed(&self) -> Vec<&Incident> {
        let mut listed: Vec<&Incident> = self.incidents.iter().collect();
        listed.sort_by_key(|incident| incident.reminder.is_none());
        listed.truncate(self.list);
        listed
    }

    /// Those that came back, worse or not, which another message tells.
    fn returned(&self, worse: bool) -> usize {
        let returned =
            |incident: &&Incident| incident.back().is_some() && incident.escalated() == worse;
        self.incidents.iter().filter(returned).count()
    }

    /// Those that ended, and did not come back.
    pub fn resolved(&self) -> usize {
        self.count(Status::Resolved) - self.returned(true) - self.returned(false)
    }

    /// "3 open, 2 resolved", "all 5 resolved" or "5 new".
    pub fn state(&self) -> String {
        let total = self.incidents.len();
        let (open, resolved) = (self.count(Status::Open), self.resolved());
        let mut parts = Vec::new();
        if resolved == total {
            return format!("all {total} resolved");
        }
        for (count, what) in [
            (open, "open"),
            (self.count(Status::Notice), "new"),
            (self.returned(true), "escalated"),
            (self.returned(false), "continued"),
            (resolved, "resolved"),
        ] {
            if count > 0 {
                parts.push(format!("{count} {what}"));
            }
        }
        parts.join(", ")
    }

    /// The page of one of its incidents.
    pub fn url(&self, incident: &Incident) -> Option<String> {
        self.page.as_deref().map(|page| address(page, incident.id))
    }
}

fn address(page: &str, id: i64) -> String {
    format!("{}/alerts/{id}", page.trim_end_matches('/'))
}

/// Somebody does not want to hear about it for now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Silence {
    pub by: String,
    /// Without one, until it ends.
    #[cfg_attr(test, ts(type = "string | null"))]
    pub until: Option<Timestamp>,
}

/// "Silenced by Ana until Jan 2, 15:04 UTC".
impl fmt::Display for Silence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Silenced by {} until ", self.by)?;
        match self.until {
            Some(at) => write!(f, "{}", at.strftime("%b %-d, %H:%M UTC")),
            None => f.write_str("it ends"),
        }
    }
}

/// Something that happened to an incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Change {
    pub kind: ChangeKind,
    #[cfg_attr(test, ts(type = "string"))]
    pub at: Timestamp,
    /// The last of the repeats that this counts.
    #[cfg_attr(test, ts(type = "string"))]
    pub last_at: Timestamp,
    #[cfg_attr(test, ts(type = "number"))]
    pub count: i64,
    /// How severe it was from then on.
    pub severity: Severity,
    /// Who did it, if it was a person.
    pub author: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Opened,
    Repeated,
    Severity,
    Acknowledged,
    Released,
    Silenced,
    Unsilenced,
    /// Its time was over.
    SilenceEnded,
    Resolved,
    /// Closed because its source stopped repeating it.
    Quiet,
}

impl ChangeKind {
    const ALL: &'static [Self] = &[
        Self::Opened,
        Self::Repeated,
        Self::Severity,
        Self::Acknowledged,
        Self::Released,
        Self::Silenced,
        Self::Unsilenced,
        Self::SilenceEnded,
        Self::Resolved,
        Self::Quiet,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Repeated => "repeated",
            Self::Severity => "severity",
            Self::Acknowledged => "acknowledged",
            Self::Released => "released",
            Self::Silenced => "silenced",
            Self::Unsilenced => "unsilenced",
            Self::SilenceEnded => "silence_ended",
            Self::Resolved => "resolved",
            Self::Quiet => "quiet",
        }
    }

    pub fn read(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.as_str() == text)
    }
}

/// From when to when an incident was going on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Span {
    #[cfg_attr(test, ts(type = "number"))]
    pub id: i64,
    pub source: String,
    pub service: Option<String>,
    pub title: String,
    pub status: Status,
    pub nature: Nature,
    pub severity: Severity,
    #[cfg_attr(test, ts(type = "number"))]
    pub count: i64,
    #[cfg_attr(test, ts(type = "string"))]
    pub start: Timestamp,
    /// Not for a notice, or while it is open.
    #[cfg_attr(test, ts(type = "string | null"))]
    pub end: Option<Timestamp>,
    /// Nobody said that it ended: its source stopped repeating it.
    pub quiet: bool,
}

impl Incident {
    /// How it is, at a glance.
    pub fn icon(&self) -> &'static str {
        match (self.status, self.severity) {
            (Status::Resolved, _) if self.escalated() => "⏫",
            (Status::Resolved, _) if self.back().is_some() => "🔁",
            (Status::Resolved, _) if self.quiet().is_some() => "⚪",
            (Status::Resolved, _) => "✅",
            (_, Severity::Critical) => "🔴",
            (_, Severity::Warning) => "🟠",
            (_, Severity::Info) => "🔵",
        }
    }

    /// Adds the link to its page, if it is known where that is.
    pub fn link_to_page(&mut self, page: Option<&str>) {
        if let Some(page) = page {
            self.links.push(Link {
                title: "Alertfold".to_owned(),
                url: address(page, self.id),
            });
        }
    }

    /// How long it had not been heard of, if that is why it was closed. Nobody
    /// said that it ended.
    pub fn quiet(&self) -> Option<String> {
        self.resolved_at
            .filter(|end| *end > self.last_seen && self.back().is_none())
            .map(|end| duration(end.as_second() - self.last_seen.as_second()))
    }

    /// How severe it came back, if it did. One that did not end cannot be back.
    fn back(&self) -> Option<Severity> {
        self.returned_as.filter(|_| self.status == Status::Resolved)
    }

    /// Whether it came back worse than it was.
    fn escalated(&self) -> bool {
        self.back().is_some_and(|now| now > self.severity)
    }

    /// "Escalated: it came back as critical" or "Continued: it came back as warning",
    /// if it did.
    pub fn continuation(&self) -> Option<String> {
        let how = if self.escalated() {
            "Escalated"
        } else {
            "Continued"
        };
        self.back()
            .map(|severity| format!("{how}: it came back as {severity}"))
    }

    /// "3rd time in 20m", if it came back.
    pub fn recurrence(&self) -> Option<String> {
        let time = self.first_seen.as_second() - self.recurring_since.as_second();
        (self.episode > 1).then(|| format!("{} time in {}", ordinal(self.episode), duration(time)))
    }

    /// "Still open after 4h 0m", if the message is sent again because of that.
    pub fn still_open(&self) -> Option<String> {
        let now = self.reminder.filter(|_| self.status == Status::Open)?;
        let time = now.as_second() - self.first_seen.as_second();
        Some(format!("Still open after {}", duration(time)))
    }

    /// How long it lasted, once resolved.
    pub fn duration(&self) -> Option<String> {
        if self.quiet().is_some() || self.back().is_some() {
            return None;
        }
        self.resolved_at
            .map(|end| duration(end.as_second() - self.first_seen.as_second()))
    }
}

/// "1st", "2nd", "11th".
fn ordinal(number: i64) -> String {
    let end = match (number % 100, number % 10) {
        (11..=13, _) => "th",
        (_, 1) => "st",
        (_, 2) => "nd",
        (_, 3) => "rd",
        _ => "th",
    };
    format!("{number}{end}")
}

/// "3d 4h", "2h 5m", "12m", "40s".
pub fn duration(seconds: i64) -> String {
    let (minutes, hours, days) = (seconds / 60, seconds / 3_600, seconds / 86_400);
    match seconds {
        ..60 => format!("{}s", seconds.max(0)),
        60..3_600 => format!("{minutes}m"),
        3_600..86_400 => format!("{hours}h {}m", minutes % 60),
        _ => format!("{days}d {}h", hours % 24),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordinals_are_as_they_are_read() {
        let read = [1, 2, 3, 4, 11, 12, 13, 21, 102, 111].map(super::ordinal);
        let right = [
            "1st", "2nd", "3rd", "4th", "11th", "12th", "13th", "21st", "102nd", "111th",
        ];
        assert_eq!(read, right);
    }

    #[test]
    fn durations_are_short() {
        for (seconds, text) in [
            (-5, "0s"),
            (59, "59s"),
            (60, "1m"),
            (7_500, "2h 5m"),
            (273_600, "3d 4h"),
        ] {
            assert_eq!(super::duration(seconds), text);
        }
    }
}
