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
                url: format!("{}/alerts/{}", page.trim_end_matches('/'), self.id),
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
