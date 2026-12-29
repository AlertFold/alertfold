//! Gatus' `custom` alerting. Its body is a template that does not escape what
//! it fills in, so JSON would break on some errors and lose the alert. This
//! reads `name=value` lines instead, and `errors`, which goes last, may have
//! any number of them.

use std::collections::HashMap;

use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;

use super::{SourceError, about_url, server_is_down};
use crate::{
    checks::{Check, Condition, Reading},
    samples::Sample,
    subjects,
};

const MAX_WHY: usize = 500;

/// What its API says of a website.
#[derive(Debug, Deserialize)]
pub struct Endpoint {
    #[serde(default)]
    name: String,
    #[serde(default)]
    group: String,
    pub key: String,
    /// Null if there is none.
    results: Option<Vec<Outcome>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Outcome {
    success: bool,
    timestamp: Timestamp,
    /// In nanoseconds.
    #[serde(default)]
    duration: i64,
    errors: Option<Vec<String>>,
    condition_results: Option<Vec<Met>>,
}

#[derive(Debug, Deserialize)]
struct Met {
    condition: String,
    success: bool,
}

impl Endpoint {
    pub fn count(&self) -> usize {
        self.results.as_ref().map_or(0, Vec::len)
    }

    pub fn oldest(&self) -> Option<Timestamp> {
        let all = self.results.iter().flatten();
        all.map(|result| result.timestamp).min()
    }

    /// As one of the copies of a source says it.
    pub fn read(self, copy: &str) -> Reading {
        let mut results = self.results.unwrap_or_default();
        results.sort_by_key(|result| result.timestamp);
        let last = results
            .last()
            .and_then(|last| last.condition_results.as_ref());
        let conditions = last.into_iter().flatten().map(|met| Condition {
            text: met.condition.clone(),
            ok: met.success,
        });
        Reading {
            missing: Vec::new(),
            conditions: vec![(copy.to_owned(), conditions.collect())],
            site: self.key,
            name: self.name,
            team: self.group,
            checks: results
                .into_iter()
                .map(|result| result.read(copy))
                .collect(),
            certificate_until: None,
        }
    }
}

impl Outcome {
    fn read(self, copy: &str) -> Check {
        let why = if self.success {
            String::new()
        } else {
            let errors = self.errors.unwrap_or_default();
            let failed = self.condition_results.unwrap_or_default().into_iter();
            let failed = failed.filter(|met| !met.success).map(|met| met.condition);
            // With an error nothing was answered, and every condition fails.
            let why = if errors.is_empty() {
                failed.collect::<Vec<_>>().join(", ")
            } else {
                errors.join("\n")
            };
            why.chars().take(MAX_WHY).collect()
        };
        Check {
            at: self.timestamp,
            copy: copy.to_owned(),
            ok: self.success,
            took: self.duration / 1_000_000,
            why,
        }
    }
}

/// Until when each certificate is good, by the key of its website. Only its metrics say it.
pub fn certificates(metrics: &str, now: Timestamp) -> HashMap<String, Timestamp> {
    let samples = metrics.lines().filter_map(Sample::parse);
    samples
        .filter(|sample| sample.name == "gatus_results_certificate_expiration_seconds")
        .filter_map(|mut sample| {
            let left = SignedDuration::try_from_secs_f64(sample.value).ok()?;
            Some((sample.labels.remove("key")?, now.checked_add(left).ok()?))
        })
        .collect()
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let body = String::from_utf8_lossy(body);
    let (head, errors) = match body.split_once("\nerrors=") {
        Some((head, errors)) => (head, errors.trim()),
        None => (&*body, ""),
    };
    let field = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(key, _)| key.trim() == name)
            .map(|(_, value)| value.trim())
            .filter(|value| !value.is_empty())
    };
    let missing = |name| SourceError::Malformed(format!("there is no {name}= line"));

    let name = field("name").ok_or_else(|| missing("name"))?;
    let group = field("group").unwrap_or_default();
    // A probe name tells apart several Gatus that share a source.
    let key = [field("probe").unwrap_or_default(), group, name].join("/");

    match field("status").ok_or_else(|| missing("status"))? {
        "RESOLVED" => Ok(vec![Event::resolved(key)]),
        "TRIGGERED" => {
            // Gatus does escape the quotes.
            let errors = errors.replace("\\\"", "\"");
            let summary: Vec<_> = [field("description").unwrap_or_default(), &errors]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
            let mut details = Details::new(
                key,
                default.unwrap_or(Nature::Outage),
                Severity::Critical,
                format!("{name} is failing"),
            )
            .summary(summary.join("\n"))
            .service(name)
            .link("Endpoint", field("url").unwrap_or_default());
            // That of a DNS endpoint is only who it asks, and has no scheme.
            if let Some(url) = field("url").filter(|url| url.contains("://")) {
                details = about_url(details, url);
                let ping = |(scheme, _): (&str, &str)| scheme.eq_ignore_ascii_case("icmp");
                if subjects::scheme(url).is_some_and(ping) {
                    details = server_is_down(details);
                }
            }
            for label in ["group", "probe"] {
                if let Some(value) = field(label) {
                    details = details.label(label, value);
                }
            }
            Ok(vec![Event::Firing(details.clamp())])
        }
        other => Err(SourceError::Malformed(format!("unknown status {other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::SubjectKind;

    use super::*;

    /// What Gatus 5.38.0 answers.
    const STATUSES: &str = r#"[{"name":"Broken","group":"Apps","key":"apps_broken","results":[
        {"hostname":"localhost","duration":594208,"errors":["Get \"http://localhost:9999/\": dial tcp [::1]:9999: connect: connection refused"],"conditionResults":[{"condition":"[STATUS] (0) == 200","success":false}],"success":false,"timestamp":"2026-12-28T23:43:08.199191134Z"}]},
        {"name":"Shop","group":"Apps","key":"apps_shop","results":[
        {"status":200,"duration":468000000,"conditionResults":[{"condition":"[STATUS] == 200","success":true}],"success":true,"timestamp":"2026-12-28T23:43:07.982176092Z"},
        {"status":503,"duration":32000000,"conditionResults":[{"condition":"[STATUS] (503) == 200","success":false},{"condition":"[RESPONSE_TIME] < 500","success":true}],"success":false,"timestamp":"2026-12-28T23:43:12.98076072Z"}]},
        {"name":"New","key":"_new","results":[]}]"#;

    #[test]
    fn its_api_says_how_each_website_is() {
        let all: Vec<Endpoint> = serde_json::from_str(STATUSES).unwrap();
        let read: Vec<_> = all.into_iter().map(|one| one.read("a")).collect();
        let [broken, shop, new] = &read[..] else {
            panic!("{read:?}")
        };
        assert!(broken.checks[0].why.contains("connection refused"));
        assert_eq!(
            (shop.site.as_str(), shop.team.as_str()),
            ("apps_shop", "Apps")
        );
        assert_eq!((shop.checks[0].ok, shop.checks[0].took), (true, 468));
        assert_eq!(shop.checks[1].why, "[STATUS] (503) == 200");
        let met: Vec<_> = shop.conditions[0].1.iter().map(|one| one.ok).collect();
        assert_eq!(met, [false, true]);
        assert!(new.checks.is_empty() && new.team.is_empty());
    }

    #[test]
    fn its_metrics_say_until_when_a_certificate_is_good() {
        let metrics = "# HELP gatus_results_certificate_expiration_seconds Until it expires\n\
            gatus_results_certificate_expiration_seconds{group=\"Apps\",key=\"apps_shop\",\
            name=\"Shop\",type=\"HTTP\"} 7.776e+06\n\
            gatus_results_total{key=\"apps_shop\"} 5\n";
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let found = certificates(metrics, now);
        assert_eq!(found.len(), 1);
        assert_eq!(found["apps_shop"].duration_since(now).as_hours(), 90 * 24);
    }

    #[test]
    fn what_answers_without_a_page_is_also_a_server() {
        for (url, expected) in [
            ("https://shop.example.com", vec![SubjectKind::Site]),
            ("wss://shop.example.com", vec![SubjectKind::Site]),
            ("HTTPS://shop.example.com", vec![SubjectKind::Site]),
            (
                "wsman://db-1.example.com",
                vec![SubjectKind::Server, SubjectKind::Site],
            ),
            (
                "tcp://db-1.example.com:5432",
                vec![SubjectKind::Server, SubjectKind::Site],
            ),
            ("1.1.1.1", vec![]),
        ] {
            let body = format!("status=TRIGGERED\nname=a\nurl={url}\nerrors=");
            let events = parse(body.as_bytes(), None).unwrap();
            let [Event::Firing(details)] = &events[..] else {
                panic!("{events:?}")
            };
            let kinds: Vec<_> = details.about.iter().map(|about| about.kind).collect();
            assert_eq!(kinds, expected, "{url}");
        }
    }

    #[test]
    fn only_a_ping_says_that_the_server_is_down() {
        for (url, down) in [
            ("icmp://db-1.example.com", true),
            ("ICMP://192.0.2.1", true),
            ("tcp://db-1.example.com:5432", false),
            ("https://shop.example.com", false),
        ] {
            let body = format!("status=TRIGGERED\nname=a\nurl={url}\nerrors=");
            let events = parse(body.as_bytes(), None).unwrap();
            let [Event::Firing(details)] = &events[..] else {
                panic!("{events:?}")
            };
            assert_eq!(details.labels.contains_key("down"), down, "{url}");
        }
    }

    #[test]
    fn reads_a_failure_with_awkward_errors() {
        let body = "status=TRIGGERED\nprobe=monitor-1\ngroup=Public\nname=Shop=1\n\
                    url=https://shop.example.com\ndescription=\n\
                    errors=Get \\\"https://shop.example.com\\\": \\ timeout\nname=not this";
        let [Event::Firing(details)] = &parse(body.as_bytes(), None).unwrap()[..] else {
            panic!()
        };
        assert_eq!(details.key, "monitor-1/Public/Shop=1");
        assert_eq!(
            details.summary,
            "Get \"https://shop.example.com\": \\ timeout\nname=not this"
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Outage, Severity::Critical)
        );
        assert_eq!(details.links[0].url, "https://shop.example.com");
    }

    #[test]
    fn the_end_has_the_same_key() {
        let body = "status=RESOLVED\nprobe=monitor-1\ngroup=Public\nname=Shop=1\nerrors=";
        assert_eq!(
            parse(body.as_bytes(), None).unwrap(),
            [Event::resolved("monitor-1/Public/Shop=1")]
        );
    }

    #[test]
    fn a_template_that_was_not_filled_in_is_refused() {
        let body = "status=[ALERT_TRIGGERED_OR_RESOLVED]\nname=x";
        assert!(parse(body.as_bytes(), None).is_err());
        assert!(parse(b"status=TRIGGERED", None).is_err());
    }
}
