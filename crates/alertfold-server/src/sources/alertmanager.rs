//! Alertmanager's webhook. Loki's ruler and Grafana send the same format.

use std::collections::BTreeMap;

use alertfold_sdk::{Details, Event, Nature, Severity};
use serde::Deserialize;

use super::SourceError;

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
    let mut details = Details::new(alert.fingerprint.clone(), nature, severity, title)
        .link("Source", &alert.generator_url);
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
    details.labels = alert.labels;
    Event::Firing(details.clamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(labels: serde_json::Value, default: Option<Nature>) -> Details {
        let body = serde_json::json!({"version": "4", "status": "firing", "alerts": [{
            "status": "firing",
            "labels": labels,
            "annotations": {"summary": "node-1 is down", "runbook_url": "https://example.com/r"},
            "startsAt": "2030-01-01T00:00:00Z",
            "endsAt": "0001-01-01T00:00:00Z",
            "generatorURL": "http://prometheus:9090/graph",
            "fingerprint": "abc",
        }]});
        match parse(body.to_string().as_bytes(), default)
            .unwrap()
            .remove(0)
        {
            Event::Firing(details) => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_an_alert() {
        let details = one(
            serde_json::json!({"alertname": "NodeDown", "severity": "critical", "instance": "node-1"}),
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
        assert_eq!(details.summary, "node-1 is down");
        assert_eq!(details.service.as_deref(), Some("node-1"));
        assert_eq!(details.links.len(), 2);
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
