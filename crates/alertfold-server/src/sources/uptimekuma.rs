//! Uptime Kuma's webhook, with its JSON body. What it says of a monitor has the
//! monitor in it; the rest is only a line of text.

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;
use serde::Deserialize;

use super::{SourceError, about_host, server_is_down};
use crate::subjects;

#[derive(Deserialize)]
struct Payload {
    msg: String,
    heartbeat: Option<Heartbeat>,
    monitor: Option<Monitor>,
}

/// It may also have a `response`, with what the page answered. That can be
/// private, so it is not read.
#[derive(Deserialize)]
struct Heartbeat {
    status: u8,
    #[serde(default)]
    msg: String,
}

#[derive(Deserialize)]
struct Monitor {
    id: i64,
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    description: Option<String>,
    /// The groups that it is in, and itself.
    #[serde(default)]
    path: Vec<String>,
    /// Those that have no address may have a "https://".
    url: Option<String>,
    hostname: Option<String>,
    #[serde(default)]
    tags: Vec<Tag>,
}

#[derive(Deserialize)]
struct Tag {
    name: String,
    value: Option<String>,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    parse_at(body, default, Timestamp::now())
}

fn parse_at(
    body: &[u8],
    default: Option<Nature>,
    now: Timestamp,
) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body)?;
    let event = match (payload.monitor, payload.heartbeat) {
        (Some(monitor), Some(heartbeat)) => {
            let key = format!("monitor/{}", monitor.id);
            match heartbeat.status {
                0 => Event::Firing(down(key, monitor, heartbeat.msg, default)),
                1 => Event::resolved(key),
                other => {
                    return Err(SourceError::Malformed(format!("unknown status {other}")));
                }
            }
        }
        _ => Event::Notice(text(&payload.msg, default, now)),
    };
    Ok(vec![event])
}

fn down(key: String, monitor: Monitor, why: String, default: Option<Nature>) -> Details {
    // The others are asked if they work. This one is a job that has to report.
    let (nature, severity) = match monitor.kind.as_str() {
        "push" => (Nature::Task, Severity::Warning),
        _ => (Nature::Outage, Severity::Critical),
    };
    let name = monitor.name;
    let summary: Vec<_> = [monitor.description.unwrap_or_default(), why]
        .into_iter()
        .filter(|line| !line.is_empty())
        .collect();
    let mut details = Details::new(
        key,
        default.unwrap_or(nature),
        severity,
        format!("{name} is down"),
    )
    .summary(summary.join("\n"))
    .service(name);
    if let Some((_, groups)) = monitor.path.split_last()
        && !groups.is_empty()
    {
        details = details.label("group", groups.join(" / "));
    }
    for tag in monitor.tags {
        details = details.label(tag.name, tag.value.unwrap_or_default());
    }
    if matches!(
        &*monitor.kind,
        "http" | "keyword" | "json-query" | "real-browser"
    ) && let Some(url) = &monitor.url
    {
        if let Some(page) = page(url) {
            details = details.link("Page", page);
        }
        // Without who signs in, so it is known even if there is no link.
        if let Some(site) = subjects::site(url) {
            details = details.about(SubjectKind::Site, site);
        }
    }
    // For others it is who to ask, and not what is down.
    if matches!(&*monitor.kind, "port" | "ping")
        && let Some(host) = monitor.hostname
    {
        details = about_host(details, &host);
        // A port may be closed in a server that works.
        if monitor.kind == "ping" {
            details = server_is_down(details);
        }
    }
    details.clamp()
}

/// Without what may be a secret.
fn page(url: &str) -> Option<&str> {
    let page = url.split(['?', '#']).next()?;
    (!page.contains('@')).then_some(page)
}

/// What Kuma says without a monitor: its test, and what is about to expire. It does
/// not say when that ends.
fn text(msg: &str, default: Option<Nature>, now: Timestamp) -> Details {
    // "[name][url] server certificate example.com will expire in 7 days"
    let certificate = msg
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]["))
        .and_then(|(name, rest)| {
            let (url, text) = rest.split_once("] ")?;
            Some((name, url, text))
        });
    let title = certificate.map_or_else(
        || msg.to_owned(),
        |(name, _, text)| format!("{name}: {text}"),
    );
    let severity = if msg.ends_with(" Testing") {
        Severity::Info
    } else {
        Severity::Warning
    };
    // The same text may come again: next year, or with another test.
    let key = format!("{}/{msg}", now.strftime("%FT%H:%M"));
    let details = Details::new(key, default.unwrap_or(Nature::Task), severity, title);
    match certificate {
        Some((name, url, _)) => details.service(name).about(SubjectKind::Site, url),
        None => details,
    }
    .clamp()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn told(body: &Value) -> Result<Event, SourceError> {
        let now = "2030-01-01T03:10:00Z".parse().unwrap();
        Ok(parse_at(body.to_string().as_bytes(), None, now)?.remove(0))
    }

    fn monitor(status: u8, changes: Value) -> Event {
        let mut monitor = json!({"id": 2, "name": "Shop", "type": "http", "path": ["Shop"],
            "description": null, "url": "https://shop.example.com", "tags": []});
        for (name, value) in changes.as_object().unwrap() {
            monitor[name] = value.clone();
        }
        let heartbeat = json!({"status": status, "msg": "timeout", "response": "private"});
        told(&json!({"msg": "a", "heartbeat": heartbeat, "monitor": monitor})).unwrap()
    }

    fn firing(changes: Value) -> Details {
        match monitor(0, changes) {
            Event::Firing(details) => details,
            other => panic!("{other:?}"),
        }
    }

    fn notice(msg: &str) -> Details {
        match told(&json!({"msg": msg, "heartbeat": null, "monitor": null})) {
            Ok(Event::Notice(details)) => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_a_ping_says_that_the_server_is_down() {
        for (kind, down) in [("ping", true), ("port", false), ("http", false)] {
            let details = firing(json!({"type": kind, "hostname": "db-1"}));
            assert_eq!(details.labels.contains_key("down"), down, "{kind}");
        }
    }

    #[test]
    fn a_monitor_goes_down_and_up() {
        let details = firing(
            json!({"description": "The page", "path": ["Public", "EU", "Shop"],
            "tags": [{"name": "team", "value": "shop"}, {"name": "old", "value": null}]}),
        );
        assert_eq!(details.title, "Shop is down");
        assert_eq!(details.summary, "The page\ntimeout");
        assert_eq!(details.labels["group"], "Public / EU");
        assert_eq!(details.labels["team"], "shop");
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Outage, Severity::Critical)
        );
        assert!(!format!("{details:?}").contains("private"));
        // Even if somebody changed its name in between.
        let up = monitor(1, json!({"name": "The shop"}));
        assert_eq!(up, Event::resolved(details.key));
    }

    #[test]
    fn a_job_that_does_not_report_is_a_task() {
        let details = firing(json!({"type": "push", "url": "https://"}));
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Task, Severity::Warning)
        );
        assert!(details.links.is_empty());
    }

    #[test]
    fn the_link_has_no_secrets() {
        let link = |url: &str| {
            let links = firing(json!({"url": url})).links;
            links.first().map(|link| link.url.clone())
        };
        let page = Some("https://shop.example.com/health".to_owned());
        assert_eq!(link("https://shop.example.com/health?key=abc"), page);
        assert_eq!(link("https://mira:abc@shop.example.com"), None);
        // Which is still known, without who signs in.
        for url in [
            "https://mira:abc@shop.example.com/a?b",
            "https://shop.example.com",
        ] {
            let about = firing(json!({"url": url})).about;
            let about: Vec<_> = about.iter().map(|one| one.value.as_str()).collect();
            assert_eq!(about, ["shop.example.com"], "{url}");
        }
        assert_eq!(firing(json!({"url": null})).links, []);
    }

    #[test]
    fn what_expires_is_told_once() {
        let details = notice(
            "[Shop][https://shop.example.com/?key=abc] server certificate \
             shop.example.com will expire in 7 days",
        );
        assert_eq!(
            details.title,
            "Shop: server certificate shop.example.com will expire in 7 days"
        );
        assert_eq!(details.service.as_deref(), Some("Shop"));
        assert_eq!(details.severity, Severity::Warning);
        let domain = notice("Domain name example.com will expire in 7 days");
        assert_eq!(
            domain.title,
            "Domain name example.com will expire in 7 days"
        );
        assert_eq!(notice("Alertfold Testing").severity, Severity::Info);
    }

    #[test]
    fn what_it_does_not_know_is_refused() {
        assert!(told(&json!({"heartbeat": null})).is_err());
        let body =
            json!({"msg": "a", "heartbeat": {"status": 7}, "monitor": {"id": 1, "name": "a"}});
        assert!(told(&body).is_err());
    }
}
