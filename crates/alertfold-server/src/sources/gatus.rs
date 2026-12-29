//! Gatus' `custom` alerting. Its body is a template that does not escape what
//! it fills in, so JSON would break on some errors and lose the alert. This
//! reads `name=value` lines instead, and `errors`, which goes last, may have
//! any number of them.

use alertfold_sdk::{Details, Event, Nature, Severity};

use super::{SourceError, about_url, server_is_down};
use crate::subjects;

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
