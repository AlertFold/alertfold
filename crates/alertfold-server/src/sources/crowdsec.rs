//! CrowdSec's `http` notifications: a list of its alerts, as `toJson` writes
//! them. A field without a value may be `null`.

use std::collections::{BTreeMap, BTreeSet};

use alertfold_sdk::{Details, Event, Nature, Severity};
use serde::Deserialize;

use super::SourceError;

#[derive(Deserialize)]
struct Alert {
    scenario: String,
    uuid: Option<String>,
    start_at: Option<String>,
    events_count: Option<u32>,
    simulated: Option<bool>,
    source: Option<Origin>,
    decisions: Option<Vec<Decision>>,
    events: Option<Vec<Seen>>,
    /// What the `contexts` of CrowdSec add to the alert.
    meta: Option<Vec<Meta>>,
}

#[derive(Default, Deserialize)]
struct Origin {
    scope: Option<String>,
    value: Option<String>,
    /// The country, in two letters.
    cn: Option<String>,
    as_name: Option<String>,
}

#[derive(Deserialize)]
struct Decision {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    duration: Option<String>,
}

#[derive(Deserialize)]
struct Seen {
    meta: Option<Vec<Meta>>,
}

#[derive(Deserialize)]
struct Meta {
    key: Option<String>,
    value: Option<String>,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let alerts: Vec<Alert> = serde_json::from_slice(body)?;
    Ok(alerts
        .into_iter()
        .map(|alert| Event::Notice(alert.details(default.unwrap_or(Nature::Security))))
        .collect())
}

impl Alert {
    fn details(self, nature: Nature) -> Details {
        let service = self.service();
        let source = self.source.unwrap_or_default();
        let value = source.value.unwrap_or_default();
        let decisions = self.decisions.unwrap_or_default();
        // A list that is imported is one alert with all its addresses.
        let targets: BTreeSet<_> = decisions.iter().map(|d| d.value.as_str()).collect();
        let (who, was) = match (targets.len(), targets.first()) {
            (0 | 1, target) => match target.copied().unwrap_or(&value) {
                "" => ("Somebody".to_owned(), "was"),
                target => (target.to_owned(), "was"),
            },
            (several, _) => (format!("{several} addresses"), "were"),
        };
        let decision = decisions.first();
        let done = match decision.map(|decision| decision.kind.as_str()) {
            None => "not blocked".to_owned(),
            Some("ban") => "banned".to_owned(),
            Some(other) => format!("given {other}"),
        };
        // Only what nobody stopped may need somebody.
        let (was, severity) = match (decision, self.simulated) {
            (None, _) => (was, Severity::Warning),
            (Some(_), Some(true)) => ("would have been", Severity::Info),
            (Some(_), _) => (was, Severity::Info),
        };
        let rule = rule(&self.scenario);

        let mut lines = Vec::new();
        if let Some(count @ 1..) = self.events_count {
            lines.push(format!("Events: {count}"));
        }
        if let Some(duration) = decision.and_then(|decision| decision.duration.as_deref()) {
            lines.push(format!("Duration: {duration}"));
        }
        let from: Vec<_> = [source.cn, source.as_name]
            .into_iter()
            .flatten()
            .filter(|text| !text.is_empty())
            .collect();
        if !from.is_empty() {
            lines.push(format!("From: {}", from.join(", ")));
        }
        let context = context(self.meta.unwrap_or_default());
        lines.extend(
            context
                .iter()
                .map(|(name, value)| format!("{name}: {value}")),
        );

        // Every profile that matches sends the alert again, with the same uuid.
        let key = self.uuid.filter(|id| !id.is_empty()).unwrap_or_else(|| {
            let start = self.start_at.unwrap_or_default();
            format!("{}/{value}/{start}", self.scenario)
        });
        let mut details =
            Details::new(key, nature, severity, format!("{who} {was} {done}: {rule}"))
                .summary(lines.join("\n"))
                .label("scenario", &self.scenario);
        for (name, value) in context {
            details = details.label(name, value);
        }
        if let Some(service) = service {
            details = details.service(service);
        }
        if source
            .scope
            .is_some_and(|scope| scope.eq_ignore_ascii_case("ip"))
            && !value.is_empty()
        {
            details = details
                .link("CrowdSec", format!("https://app.crowdsec.net/cti/{value}"))
                .label("ip", value);
        }
        details.clamp()
    }

    /// What was attacked: the website, or else the kind of service.
    fn service(&self) -> Option<String> {
        let seen = || {
            self.events
                .iter()
                .flatten()
                .filter_map(|event| event.meta.as_ref())
                .flatten()
        };
        ["target_fqdn", "service"].into_iter().find_map(|name| {
            seen()
                .find(|meta| meta.key.as_deref() == Some(name))
                .and_then(|meta| meta.value.clone())
                .filter(|value| !value.is_empty())
        })
    }
}

/// "crowdsecurity/ssh-bf" is "ssh-bf". The ones of `cscli` are a sentence.
fn rule(scenario: &str) -> &str {
    match scenario.split_once('/') {
        Some((_, name)) if !name.is_empty() && !scenario.contains(' ') => name,
        _ => scenario,
    }
}

/// Each value is a list of texts, written as JSON inside a text.
fn context(meta: Vec<Meta>) -> BTreeMap<String, String> {
    meta.into_iter()
        .filter_map(|meta| Some((meta.key?, meta.value?)))
        .map(
            |(name, value)| match serde_json::from_str::<Vec<String>>(&value) {
                Ok(values) => (name, values.join(", ")),
                Err(_) => (name, value),
            },
        )
        .filter(|(name, value)| !name.is_empty() && !value.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn alert() -> Value {
        json!({
            "uuid": "0b5c", "scenario": "crowdsecurity/ssh-bf", "scenario_hash": "",
            "scenario_version": "", "message": "Ip 192.0.2.7 performed ...",
            "events_count": 6, "capacity": 5, "leakspeed": "10s", "simulated": false,
            "start_at": "2026-01-01T00:00:00Z", "stop_at": "2026-01-01T00:00:09Z",
            "labels": null, "remediation": true,
            "source": {"scope": "Ip", "value": "192.0.2.7", "ip": "192.0.2.7",
                       "cn": "FR", "as_name": "Example SAS", "as_number": "64500"},
            "decisions": [{"type": "ban", "value": "192.0.2.7", "scope": "Ip",
                           "duration": "4h", "origin": "crowdsec",
                           "scenario": "crowdsecurity/ssh-bf"}],
            "events": [{"timestamp": "", "meta": [{"key": "service", "value": "ssh"}]}],
            "meta": [{"key": "server", "value": "[\"web-1\",\"web-2\"]"}],
        })
    }

    fn told(alert: Value) -> Details {
        let body = json!([alert]).to_string();
        match parse(body.as_bytes(), None).unwrap().remove(0) {
            Event::Notice(details) => details,
            other => panic!("{other:?}"),
        }
    }

    fn with(changes: Value) -> Details {
        let mut alert = alert();
        for (name, value) in changes.as_object().unwrap() {
            alert[name] = value.clone();
        }
        told(alert)
    }

    #[test]
    fn reads_a_ban() {
        let details = told(alert());
        assert_eq!(details.title, "192.0.2.7 was banned: ssh-bf");
        assert_eq!(
            details.summary,
            "Events: 6\nDuration: 4h\nFrom: FR, Example SAS\nserver: web-1, web-2"
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Security, Severity::Info)
        );
        assert_eq!(details.key, "0b5c");
        assert_eq!(details.service.as_deref(), Some("ssh"));
        assert_eq!(details.labels["scenario"], "crowdsecurity/ssh-bf");
        assert_eq!(
            details.links[0].url,
            "https://app.crowdsec.net/cti/192.0.2.7"
        );
    }

    #[test]
    fn says_what_was_done() {
        let decision = |kind: &str, value: &str| json!({"type": kind, "value": value});
        for (changes, title, severity) in [
            (
                json!({"simulated": true}),
                "192.0.2.7 would have been banned: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": null}),
                "192.0.2.7 was not blocked: ssh-bf",
                Severity::Warning,
            ),
            (
                json!({"decisions": null, "simulated": true}),
                "192.0.2.7 was not blocked: ssh-bf",
                Severity::Warning,
            ),
            (
                json!({"decisions": [decision("captcha", "192.0.2.7")]}),
                "192.0.2.7 was given captcha: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": [decision("ban", "192.0.2.0/24")]}),
                "192.0.2.0/24 was banned: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": [decision("ban", "192.0.2.1"), decision("ban", "192.0.2.2")],
                       "scenario": "import a/b.txt: 2 IPs", "source": {"scope": "", "value": ""}}),
                "2 addresses were banned: import a/b.txt: 2 IPs",
                Severity::Info,
            ),
        ] {
            let details = with(changes);
            assert_eq!(
                (details.title.as_str(), details.severity),
                (title, severity)
            );
        }
    }

    #[test]
    fn the_service_is_the_website_if_there_is_one() {
        let events = json!([{"meta": [{"key": "service", "value": "http"}]},
                            {"meta": [{"key": "target_fqdn", "value": "shop.example.com"}]}]);
        let details = with(json!({"events": events}));
        assert_eq!(details.service.as_deref(), Some("shop.example.com"));
    }

    #[test]
    fn without_a_uuid_each_attack_is_another() {
        let first = with(json!({"uuid": ""}));
        let second = with(json!({"uuid": null, "start_at": "2026-01-02T00:00:00Z"}));
        assert_eq!(
            first.key,
            "crowdsecurity/ssh-bf/192.0.2.7/2026-01-01T00:00:00Z"
        );
        assert_ne!(first.key, second.key);
    }

    #[test]
    fn needs_little_and_refuses_the_rest() {
        assert_eq!(
            told(json!({"scenario": "a/b"})).title,
            "Somebody was not blocked: b"
        );
        assert_eq!(parse(b"[]", None), Ok(vec![]));
        for body in ["{}", "[{}]", "<HTTP_body>"] {
            assert!(parse(body.as_bytes(), None).is_err(), "{body}");
        }
    }
}
