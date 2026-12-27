use std::collections::BTreeMap;

use alertfold_sdk::{Link, Nature, Severity};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct Incident {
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
    /// Times it was reported.
    pub count: i64,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub resolved_at: Option<Timestamp>,
    /// Who said that they are on it.
    pub acknowledged_by: Option<String>,
    pub silenced: Option<Silence>,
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

    /// "3 open, 2 resolved", "all 5 resolved" or "5 new".
    pub fn state(&self) -> String {
        let total = self.incidents.len();
        let (open, resolved) = (self.count(Status::Open), self.count(Status::Resolved));
        let mut parts = Vec::new();
        if resolved == total {
            return format!("all {total} resolved");
        }
        for (count, what) in [
            (open, "open"),
            (self.count(Status::Notice), "new"),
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
pub struct Silence {
    pub by: String,
    /// Without one, until it ends.
    pub until: Option<Timestamp>,
}

impl Incident {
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
            .filter(|end| *end > self.last_seen)
            .map(|end| duration(end.as_second() - self.last_seen.as_second()))
    }

    /// How long it lasted, once resolved.
    pub fn duration(&self) -> Option<String> {
        if self.quiet().is_some() {
            return None;
        }
        self.resolved_at
            .map(|end| duration(end.as_second() - self.first_seen.as_second()))
    }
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
