//! Alertmanager's webhook. Loki's ruler and Grafana send the same format.

use std::collections::BTreeMap;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use serde::Deserialize;

use super::{SourceError, about_url};
use crate::subjects;

#[derive(Deserialize)]
struct Payload {
    alerts: Vec<Alert>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Alert {
    status: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default, rename = "generatorURL")]
    generator_url: String,
    #[serde(default)]
    starts_at: String,
    fingerprint: String,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body)?;
    Ok(payload
        .alerts
        .into_iter()
        .map(|alert| event(alert, default))
        .collect())
}

fn event(alert: Alert, default: Option<Nature>) -> Event {
    if alert.status == "resolved" {
        return Event::resolved(alert.fingerprint);
    }
    let label = |name: &str| alert.labels.get(name).filter(|value| !value.is_empty());
    let annotation = |name: &str| {
        alert
            .annotations
            .get(name)
            .filter(|value| !value.is_empty())
    };

    let severity = match label("severity").map(String::as_str) {
        Some("critical" | "page" | "emergency" | "error") => Severity::Critical,
        Some("info" | "none" | "debug") => Severity::Info,
        _ => Severity::Warning,
    };
    // A nature that does not exist is a mistake in the rule, and no reason to
    // lose the alert.
    let nature = label("nature")
        .and_then(|nature| nature.parse().ok())
        .or(default)
        .unwrap_or(if severity == Severity::Critical {
            Nature::Outage
        } else {
            Nature::Degradation
        });
    let title = label("alertname").cloned().unwrap_or_default();
    // Something that happened has no end, and the next time it is another one.
    let once = label("once").is_some_and(|once| once == "true");
    let key = if once {
        format!("{}@{}", alert.fingerprint, alert.starts_at)
    } else {
        alert.fingerprint.clone()
    };
    let mut details = Details::new(key, nature, severity, title);
    if opens_from_outside(&alert.generator_url) {
        details = details.link("Source", &alert.generator_url);
    }
    if let Some(summary) = annotation("summary").or_else(|| annotation("description")) {
        details = details.summary(summary);
    }
    if let Some(url) = annotation("runbook_url") {
        details = details.link("Runbook", url);
    }
    details.service = ["service", "instance", "job"]
        .into_iter()
        .find_map(label)
        .cloned();
    // The first is what a rule says on purpose, and the last is what was asked, which
    // may be a website if a probe did it.
    if let Some(server) = ["server", "nodename", "hostname", "host", "node", "instance"]
        .into_iter()
        .filter_map(label)
        // Many machines call themselves "localhost", but another label may tell which.
        .find(|name| subjects::is_server(name))
    {
        details = if server.contains("://") || is_page(server) {
            about_url(details, server)
        } else {
            details.about(SubjectKind::Server, server)
        };
    }
    if let Some(image) = label("image") {
        details = details.about(SubjectKind::Image, image);
    }
    details.labels = alert.labels;
    let details = details.clamp();
    if once {
        Event::Notice(details)
    } else {
        Event::Firing(details)
    }
}

/// Whether it is the address of a page without its scheme, which a probe may leave out:
/// "shop.example.com/health". Others may have a slash too, such as an ARN.
fn is_page(text: &str) -> bool {
    text.split_once('/').is_some_and(|(site, _)| {
        let host = match site.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
            _ => site,
        };
        host.contains('.')
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
    })
}

/// Prometheus without `--web.external-url` gives the name of its own machine or
/// container, which nobody can open from a phone.
fn opens_from_outside(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| url.host_str().is_some_and(|h| h.contains(['.', ':'])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(labels: serde_json::Value, default: Option<Nature>) -> Details {
        let body = serde_json::json!({"version": "4", "status": "firing", "alerts": [{
            "status": "firing",
            "labels": labels,
            "annotations": {"summary": "db-1 is down", "runbook_url": "https://wiki.example.com/r"},
            "startsAt": "2030-01-01T00:00:00Z",
            "endsAt": "0001-01-01T00:00:00Z",
            "generatorURL": "https://prometheus.example.com/graph",
            "fingerprint": "abc",
        }]});
        match parse(body.to_string().as_bytes(), default)
            .unwrap()
            .remove(0)
        {
            Event::Firing(details) | Event::Notice(details) => details,
            other @ Event::Resolved { .. } => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_an_alert() {
        let details = one(
            serde_json::json!({"alertname": "NodeDown", "severity": "critical", "instance": "db-1"}),
            None,
        );
        assert_eq!(
            (details.key.as_str(), details.title.as_str()),
            ("abc", "NodeDown")
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Outage, Severity::Critical)
        );
        assert_eq!(details.summary, "db-1 is down");
        assert_eq!(details.service.as_deref(), Some("db-1"));
        assert_eq!(details.links.len(), 2);
    }

    #[test]
    fn what_a_probe_asked_is_a_website_or_a_server() {
        use SubjectKind::{Server, Site};
        for (instance, expected) in [
            ("db-1.example.com:9100", vec![Server]),
            ("https://shop.example.com/login", vec![Site]),
            (
                "shop.example.com/login?next=https://a.example.com",
                vec![Site],
            ),
            ("shop.example.com/health", vec![Site]),
            ("shop.example.com:8443/health", vec![Site]),
            // These are not of a page.
            ("arn:aws:ec2:eu-west-1:1234:instance/i-1", vec![Server]),
            ("rack-1/db-1", vec![Server]),
            ("tcp://db-1.example.com:5432", vec![Server, Site]),
            ("ICMP://db-1.example.com", vec![Server, Site]),
        ] {
            let details = one(serde_json::json!({ "instance": instance }), None);
            let kinds: Vec<_> = details.about.iter().map(|about| about.kind).collect();
            assert_eq!(kinds, expected, "{instance}");
        }
    }

    #[test]
    fn a_label_that_every_machine_has_does_not_hide_the_server() {
        for (host, expected) in [
            ("localhost", "db-1:9100"),
            ("localhost.localdomain", "db-1:9100"),
            ("127.0.0.1", "db-1:9100"),
            ("http://localhost:9090", "db-1:9100"),
            ("app-1", "app-1"),
        ] {
            let labels = serde_json::json!({ "host": host, "instance": "db-1:9100" });
            let about = one(labels, None).about;
            let values: Vec<_> = about.iter().map(|about| &*about.value).collect();
            assert_eq!(values, [expected], "{host}");
        }
    }

    #[test]
    fn the_label_wins_over_the_default() {
        let nature = |labels, default| one(labels, default).nature;
        let task = serde_json::json!({"nature": "task"});
        assert_eq!(nature(task, Some(Nature::Security)), Nature::Task);
        let typo = serde_json::json!({"nature": "tasks"});
        assert_eq!(nature(typo, Some(Nature::Security)), Nature::Security);
        assert_eq!(nature(serde_json::json!({}), None), Nature::Degradation);
    }

    #[test]
    fn what_happens_once_never_ends() {
        let parse = |status: &str, starts_at: &str| {
            let body = serde_json::json!({"alerts": [{
                "status": status, "fingerprint": "abc", "startsAt": starts_at,
                "labels": {"alertname": "NewLogin", "once": "true"},
            }]});
            parse(body.to_string().as_bytes(), None).unwrap().remove(0)
        };
        let first = parse("firing", "2030-01-01T00:00:00Z");
        assert!(matches!(first, Event::Notice(_)));
        assert_eq!(first, parse("firing", "2030-01-01T00:00:00Z"));
        assert_ne!(first.key(), parse("firing", "2030-01-02T00:00:00Z").key());
        // Nothing is open with this key.
        let end = parse("resolved", "2030-01-01T00:00:00Z");
        assert_ne!(first.key(), end.key());
    }

    #[test]
    fn only_links_that_open_from_outside() {
        for (url, opens) in [
            ("https://prometheus.example.com/graph", true),
            ("http://192.0.2.10:9090/graph", true),
            ("http://3f2a9c1b7d4e:9090/graph", false),
            ("http://localhost:9090/graph", false),
            ("/graph", false),
            ("", false),
        ] {
            assert_eq!(opens_from_outside(url), opens, "{url}");
        }
    }

    #[test]
    fn an_alert_without_a_name_is_still_valid() {
        Event::Firing(one(serde_json::json!({}), None))
            .validate()
            .unwrap();
    }

    #[test]
    fn reads_the_end() {
        let body = br#"{"alerts": [{"status": "resolved", "fingerprint": "abc"}]}"#;
        assert_eq!(parse(body, None).unwrap(), [Event::resolved("abc")]);
    }
}
