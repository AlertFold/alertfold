//! Watchtower's report of each run, from its template `json.v1`. The original and
//! its forks send the same, with these differences: some write the name of a
//! container as "/shop", and one says which version it has.

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;
use serde::Deserialize;

use super::SourceError;
use crate::incident::Incident;

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    host: String,
    /// What it wrote in its log.
    entries: Vec<Entry>,
    /// There is none when it starts, or if it was not asked for.
    report: Option<Report>,
}

#[derive(Deserialize)]
struct Entry {
    level: String,
    message: String,
}

/// It also has `skipped`: what it could not check. That is every image that is only
/// in that server, each time, so it is not told.
#[derive(Deserialize)]
struct Report {
    updated: Vec<Container>,
    failed: Vec<Container>,
    /// Those it only watches, that have a newer image.
    stale: Vec<Container>,
    fresh: Vec<Container>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Container {
    name: String,
    image_name: String,
    latest_image_id: String,
    #[serde(default)]
    current_image_version: String,
    #[serde(default)]
    latest_image_version: String,
    #[serde(default)]
    error: String,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    parse_at(body, default, Timestamp::now())
}

fn parse_at(
    body: &[u8],
    default: Option<Nature>,
    now: Timestamp,
) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body).map_err(|error| {
        SourceError::Malformed(format!("{error}: is the template of Watchtower json.v1?"))
    })?;
    let host = &payload.host;
    let Some(report) = payload.report else {
        return Ok(log(host, &payload.entries, default, now)
            .into_iter()
            .collect());
    };
    let mut events = Vec::new();
    for container in &report.updated {
        let title = match container.new_version() {
            Some(version) => format!("{} was updated to {version}", container.name()),
            None => format!("{} was updated", container.name()),
        };
        events.push(Event::resolved(container.key(host)));
        events.push(Event::Notice(container.version(host, title, default)));
    }
    for container in &report.stale {
        let title = match container.new_version() {
            Some(version) => format!("{} can be updated to {version}", container.name()),
            None => format!("{} can be updated", container.name()),
        };
        events.push(Event::Notice(container.version(host, title, default)));
    }
    for container in &report.failed {
        let title = format!("{} could not be updated", container.name());
        let nature = default.unwrap_or(Nature::Task);
        let key = container.key(host);
        let details = container.details(host, key, nature, Severity::Warning, title);
        events.push(Event::Firing(details));
    }
    // The ones that it could not check are also here, with the reason.
    let fresh = report.fresh.iter().filter(|c| c.error.is_empty());
    events.extend(fresh.map(|container| Event::resolved(container.key(host))));
    Ok(events)
}

/// What an alert says of an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Waits,
    Done,
}

/// None if it could not be made, or if it is about something else.
pub fn step(incident: &Incident) -> Option<Step> {
    // The name of a container has no spaces.
    let (_, what) = incident.title.split_once(' ')?;
    if what.starts_with("can be updated") {
        Some(Step::Waits)
    } else if what.starts_with("was updated") {
        Some(Step::Done)
    } else {
        None
    }
}

/// The image of the container, with its tag.
pub fn image(incident: &Incident) -> &str {
    incident.summary.lines().next().unwrap_or_default()
}

impl Container {
    fn name(&self) -> &str {
        self.name.trim_start_matches('/')
    }

    fn key(&self, host: &str) -> String {
        format!("{host}/{}", self.name())
    }

    fn new_version(&self) -> Option<&str> {
        let new = &*self.latest_image_version;
        (!new.is_empty() && new != self.current_image_version).then_some(new)
    }

    /// Told once for each image, although each run says it again.
    fn version(&self, host: &str, title: String, default: Option<Nature>) -> Details {
        let key = format!("{}@{}", self.key(host), self.latest_image_id);
        let nature = default.unwrap_or(Nature::Update);
        self.details(host, key, nature, Severity::Info, title)
    }

    fn details(
        &self,
        host: &str,
        key: String,
        nature: Nature,
        severity: Severity,
        title: String,
    ) -> Details {
        let mut summary = vec![self.image_name.clone()];
        if self.new_version().is_some() && !self.current_image_version.is_empty() {
            summary.push(format!("Before: {}", self.current_image_version));
        }
        if !self.error.is_empty() {
            summary.push(self.error.clone());
        }
        let details = Details::new(key, nature, severity, title)
            .summary(summary.join("\n"))
            .service(self.name())
            .about(SubjectKind::Image, &self.image_name);
        if host.is_empty() {
            details.clamp()
        } else {
            details
                .label("host", host)
                .about(SubjectKind::Server, host)
                .clamp()
        }
    }
}

/// What it says when it starts, which is also how to know that it can send.
fn log(host: &str, entries: &[Entry], default: Option<Nature>, now: Timestamp) -> Option<Event> {
    if entries.is_empty() {
        return None;
    }
    let bad = |entry: &Entry| !matches!(&*entry.level, "info" | "debug" | "trace");
    let severity = if entries.iter().any(bad) {
        Severity::Warning
    } else {
        Severity::Info
    };
    let title = if host.is_empty() {
        "Message from Watchtower".to_owned()
    } else {
        format!("Message from Watchtower on {host}")
    };
    let messages: Vec<_> = entries.iter().map(|entry| &*entry.message).collect();
    let key = format!("{host}/log/{}", now.strftime("%FT%H:%M"));
    let mut details = Details::new(key, default.unwrap_or(Nature::Task), severity, title)
        .summary(messages.join("\n"));
    if !host.is_empty() {
        details = details.about(SubjectKind::Server, host);
    }
    Some(Event::Notice(details.clamp()))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn told(body: &Value) -> Vec<Event> {
        let now = "2030-01-01T03:10:00Z".parse().unwrap();
        parse_at(body.to_string().as_bytes(), None, now).unwrap()
    }

    /// A report with one container in one of its lists.
    fn report(list: &str, changes: Value) -> Vec<Event> {
        let mut container = json!({"id": "c1", "name": "shop", "state": list,
            "imageName": "registry.example.com/acme/shop:latest",
            "currentImageId": "a1", "latestImageId": "b2"});
        for (name, value) in changes.as_object().unwrap() {
            container[name] = value.clone();
        }
        let mut report = json!({"scanned": [container], "updated": [], "failed": [],
            "skipped": [], "stale": [], "fresh": []});
        report[list] = json!([container]);
        told(&json!({"title": "a", "host": "app-1", "entries": [], "report": report}))
    }

    #[test]
    fn says_which_version_if_it_knows() {
        let versions = json!({"currentImageVersion": "2.4.1", "latestImageVersion": "2.5.0"});
        let [_, Event::Notice(details)] = &report("updated", versions.clone())[..] else {
            panic!()
        };
        assert_eq!(details.title, "shop was updated to 2.5.0");
        assert!(details.summary.ends_with("\nBefore: 2.4.1"));
        assert_eq!(details.nature, Nature::Update);
        let [Event::Notice(details)] = &report("stale", versions)[..] else {
            panic!()
        };
        assert_eq!(details.title, "shop can be updated to 2.5.0");
        let same = json!({"currentImageVersion": "2.5", "latestImageVersion": "2.5"});
        let [_, Event::Notice(details)] = &report("updated", same)[..] else {
            panic!()
        };
        assert_eq!(details.title, "shop was updated");
    }

    #[test]
    fn a_failure_ends_when_it_is_up_to_date() {
        let failed = report("failed", json!({"name": "/shop", "error": "no space"}));
        let [Event::Firing(details)] = &failed[..] else {
            panic!()
        };
        assert_eq!(details.title, "shop could not be updated");
        assert!(details.summary.ends_with("\nno space"));
        assert_eq!(details.labels["host"], "app-1");
        let end = Event::resolved(&details.key);
        assert_eq!(report("updated", json!({}))[0], end);
        assert_eq!(report("fresh", json!({})), [end]);
    }

    #[test]
    fn what_it_could_not_check_is_not_good_news() {
        assert_eq!(report("fresh", json!({"error": "access denied"})), []);
        assert_eq!(report("skipped", json!({"error": "access denied"})), []);
    }

    #[test]
    fn a_message_without_a_report_is_told() {
        let entry = |level: &str| json!({"level": level, "message": "Watchtower 1.7.1"});
        for (level, severity) in [("info", Severity::Info), ("error", Severity::Warning)] {
            let body = json!({"host": "app-1", "entries": [entry(level)], "report": null});
            let [Event::Notice(details)] = &told(&body)[..] else {
                panic!()
            };
            assert_eq!(details.title, "Message from Watchtower on app-1");
            assert_eq!(details.severity, severity);
        }
        assert_eq!(told(&json!({"entries": [], "report": null})), []);
    }

    #[test]
    fn another_template_is_refused() {
        let error = parse(br#"{"title": "a", "message": "b"}"#, None).unwrap_err();
        assert!(error.to_string().contains("json.v1"));
        assert!(parse(b"shop was updated", None).is_err());
    }
}
