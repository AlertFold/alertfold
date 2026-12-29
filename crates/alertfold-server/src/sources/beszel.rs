//! Beszel, through the generic webhook of Shoutrrr. All it says is a title and
//! a message meant for people, so what happened is read from the title.

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;
use serde::Deserialize;

use super::{SourceError, server_is_down};

/// What it measures, as its titles say it. The longest first where one is the
/// end of another.
const METRICS: [&str; 12] = [
    "CPU I/O Wait",
    "CPU Steal Time",
    "CPU",
    "GPU",
    "memory",
    "disk usage",
    "bandwidth",
    "temperature",
    "15m load",
    "5m load",
    "1m load",
    "battery",
];

#[derive(Deserialize)]
struct Payload {
    title: String,
    #[serde(default)]
    message: String,
}

/// What a title says.
#[derive(Debug, PartialEq)]
struct Said<'a> {
    state: State,
    /// The same when it starts and when it ends.
    problem: String,
    system: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Started(Nature, Severity),
    Ended,
    /// Beszel does not tell when it ends.
    Once(Nature, Severity),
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
        SourceError::Malformed(format!("{error}: does the URL have template=json?"))
    })?;
    // Each channel has its own way to show how it is.
    let title = payload
        .title
        .trim_end_matches(|c: char| !c.is_ascii() && !c.is_alphanumeric() || c.is_whitespace());
    let (message, link) = match payload.message.rsplit_once("\n\n") {
        Some((message, link)) if link.starts_with("http") => (message, link),
        _ => (payload.message.as_str(), ""),
    };
    let message = message.trim();

    let said = read(title);
    // Two systems may have the same name, but not the same page.
    let id = link.rsplit_once("/system/").map_or("", |(_, id)| id);
    let key = format!("{id}/{}", said.problem);
    let (key, nature, severity, once) = match said.state {
        State::Ended => return Ok(vec![Event::resolved(key)]),
        State::Started(nature, severity) => (key, nature, severity, false),
        // Beszel sends it once for each of its users, and it may happen again.
        State::Once(nature, severity) => {
            let minute = now.strftime("%FT%H:%M");
            (format!("{key}/{minute}"), nature, severity, true)
        }
    };
    let mut details = Details::new(key, default.unwrap_or(nature), severity, title)
        .summary(if message == title { "" } else { message })
        .link("Beszel", link);
    if let Some(system) = said.system {
        details = details
            .service(system)
            .label("system", system)
            .about(SubjectKind::Server, system);
        if severity == Severity::Critical {
            details = server_is_down(details);
        }
    }
    let details = details.clamp();
    Ok(vec![if once {
        Event::Notice(details)
    } else {
        Event::Firing(details)
    }])
}

fn read(title: &str) -> Said<'_> {
    let said = |state, problem: String, system| Said {
        state,
        problem,
        system: Some(system),
    };
    let warning = State::Started(Nature::Degradation, Severity::Warning);
    let outage = State::Started(Nature::Outage, Severity::Critical);

    if let Some(rest) = title.strip_prefix("Connection to ") {
        if let Some(system) = rest.strip_suffix(" is down") {
            return said(outage, format!("{system} connection"), system);
        }
        if let Some(system) = rest.strip_suffix(" is up") {
            return said(State::Ended, format!("{system} connection"), system);
        }
    }
    for (end, above) in [(" above threshold", true), (" below threshold", false)] {
        let Some(what) = title.strip_suffix(end) else {
            continue;
        };
        let system = METRICS
            .iter()
            .find_map(|metric| what.strip_suffix(metric)?.strip_suffix(' '));
        // The battery is the only one that is bad when it is low.
        let bad = above != what.ends_with(" battery");
        return Said {
            state: if bad { warning } else { State::Ended },
            problem: what.to_owned(),
            system,
        };
    }
    if let Some(system) = title.strip_suffix(" containers are healthy") {
        return said(State::Ended, format!("{system} containers"), system);
    }
    if let Some(system) = unhealthy_containers(title) {
        return said(warning, format!("{system} containers"), system);
    }
    for (start, state) in [
        ("Failed services on ", warning),
        ("Services recovered on ", State::Ended),
    ] {
        if let Some(system) = title.strip_prefix(start) {
            return said(state, format!("{system} services"), system);
        }
    }
    let renewal = |severity| State::Started(Nature::Task, severity);
    let degraded = |severity| State::Once(Nature::Degradation, severity);
    // What is after the system tells apart its monitors, disks and pools.
    for (start, kind, state) in [
        ("Network monitor loss on ", "monitor", warning),
        ("Network monitor recovered on ", "monitor", State::Ended),
        (
            "Certificate expired on ",
            "certificate",
            renewal(Severity::Critical),
        ),
        (
            "Certificate expiring on ",
            "certificate",
            renewal(Severity::Warning),
        ),
        (
            "Certificate expiry recovered on ",
            "certificate",
            State::Ended,
        ),
        (
            "SMART warning on ",
            "SMART warning",
            degraded(Severity::Warning),
        ),
        (
            "SMART failure on ",
            "SMART failure",
            degraded(Severity::Critical),
        ),
    ] {
        if let Some(rest) = title.strip_prefix(start) {
            let system = rest.split_once(": ").map_or(rest, |(system, _)| system);
            return said(state, format!("{kind} {rest}"), system);
        }
    }
    if let Some((health, rest)) = title
        .strip_prefix("Storage pool ")
        .and_then(|rest| rest.split_once(" on "))
        && let Some((system, _)) = rest.split_once(": ")
    {
        // The others are worse: FAULTED, UNAVAIL, SUSPENDED...
        let severity = match health {
            "DEGRADED" => Severity::Warning,
            _ => Severity::Critical,
        };
        return said(degraded(severity), title.to_owned(), system);
    }
    if title == "Test Alert" {
        return Said {
            state: State::Once(Nature::Task, Severity::Info),
            problem: title.to_owned(),
            system: None,
        };
    }
    // From another version of Beszel. It is better told than lost.
    Said {
        state: degraded(Severity::Warning),
        problem: title.to_owned(),
        system: None,
    }
}

/// "Unhealthy container NAME on SYSTEM" or "3 unhealthy containers on SYSTEM".
fn unhealthy_containers(title: &str) -> Option<&str> {
    if let Some(rest) = title.strip_prefix("Unhealthy container ") {
        return rest.split_once(" on ").map(|(_, system)| system);
    }
    let (count, system) = title.split_once(" unhealthy containers on ")?;
    count.parse::<u32>().is_ok().then_some(system)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "https://beszel.example.com/system/abc123";

    fn at(title: &str, message: &str, link: &str, now: &str) -> Event {
        let body = serde_json::json!({"title": title, "message": format!("{message}\n\n{link}")});
        parse_at(body.to_string().as_bytes(), None, now.parse().unwrap())
            .unwrap()
            .remove(0)
    }

    fn told(title: &str) -> Event {
        at(title, "Details.", LINK, "2026-01-01T10:00:00Z")
    }

    /// Beszel lets a name have spaces, so it is not db-1 here.
    #[test]
    fn a_problem_ends_with_the_same_key() {
        use Nature::{Degradation, Outage, Task};
        use Severity::{Critical, Warning};
        for (start, end, nature, severity) in [
            (
                "Connection to db 1 is down 🔴",
                "Connection to db 1 is up ✅",
                Outage,
                Critical,
            ),
            (
                "db 1 CPU above threshold",
                "db 1 CPU below threshold",
                Degradation,
                Warning,
            ),
            (
                "db 1 CPU I/O Wait above threshold",
                "db 1 CPU I/O Wait below threshold",
                Degradation,
                Warning,
            ),
            (
                "db 1 15m load above threshold",
                "db 1 15m load below threshold",
                Degradation,
                Warning,
            ),
            (
                "db 1 battery below threshold",
                "db 1 battery above threshold",
                Degradation,
                Warning,
            ),
            (
                "Unhealthy container postgres on db 1 🔴",
                "db 1 containers are healthy ✅",
                Degradation,
                Warning,
            ),
            (
                "3 unhealthy containers on db 1 🔴",
                "db 1 containers are healthy ✅",
                Degradation,
                Warning,
            ),
            (
                "Failed services on db 1 🔴",
                "Services recovered on db 1 ✅",
                Degradation,
                Warning,
            ),
            (
                "Network monitor loss on db 1: shop.example.com:443",
                "Network monitor recovered on db 1: shop.example.com:443",
                Degradation,
                Warning,
            ),
            (
                "Certificate expiring on db 1: https://shop.example.com",
                "Certificate expiry recovered on db 1: https://shop.example.com",
                Task,
                Warning,
            ),
            (
                "Certificate expired on db 1: https://shop.example.com",
                "Certificate expiry recovered on db 1: https://shop.example.com",
                Task,
                Critical,
            ),
        ] {
            let Event::Firing(details) = told(start) else {
                panic!("{start}")
            };
            assert_eq!(told(end), Event::resolved(&details.key), "{end}");
            assert_eq!((details.nature, details.severity), (nature, severity));
            assert_eq!(details.service.as_deref(), Some("db 1"), "{start}");
            assert!(!details.title.contains('🔴'), "{}", details.title);
            assert_eq!(details.links[0].url, LINK);
        }
    }

    #[test]
    fn what_never_ends_is_a_notice() {
        for (title, severity) in [
            ("SMART warning on db 1: /dev/sda 🟠", Severity::Warning),
            ("SMART failure on db 1: /dev/sda 🔴", Severity::Critical),
            ("Storage pool DEGRADED on db 1: tank", Severity::Warning),
            ("Storage pool FAULTED on db 1: tank", Severity::Critical),
        ] {
            let Event::Notice(details) = told(title) else {
                panic!("{title}")
            };
            assert_eq!(details.severity, severity, "{title}");
            assert_eq!(details.service.as_deref(), Some("db 1"));
        }
        // For another user, and when it happens again.
        let title = "SMART failure on db 1: /dev/sda 🔴";
        let first = told(title);
        assert_eq!(
            first.key(),
            at(title, "", LINK, "2026-01-01T10:00:09Z").key()
        );
        assert_ne!(
            first.key(),
            at(title, "", LINK, "2026-01-02T10:00:00Z").key()
        );
    }

    #[test]
    fn systems_are_not_mixed_up() {
        let title = "db-1 CPU above threshold";
        let other = "https://beszel.example.com/system/def456";
        let now = "2026-01-01T10:00:00Z";
        assert_ne!(told(title).key(), at(title, "", other, now).key());
        // Without an address in its settings, Beszel has no links.
        assert_ne!(
            at("Connection to a is down 🔴", "", "", now).key(),
            at("Connection to b is down 🔴", "", "", now).key()
        );
    }

    #[test]
    fn the_message_does_not_repeat_the_title_or_the_link() {
        let now = "2026-01-01T10:00:00Z";
        let title = "Connection to db-1 is down";
        for (message, summary) in [
            ("Connection to db-1 is down ", ""),
            ("Unhealthy: a\n\nLogs", "Unhealthy: a\n\nLogs"),
        ] {
            let Event::Firing(details) = at(&format!("{title} 🔴"), message, LINK, now) else {
                panic!()
            };
            assert_eq!(
                (details.title.as_str(), &*details.summary),
                (title, summary)
            );
            assert_eq!(details.labels["down"], "server");
        }
        let Event::Firing(details) = at("db-1 CPU above threshold", "", LINK, now) else {
            panic!()
        };
        assert!(!details.labels.contains_key("down"));
    }

    #[test]
    fn what_it_does_not_know_is_told_as_it_comes() {
        for (title, severity) in [
            ("Test Alert", Severity::Info),
            ("Something new on web 🔴", Severity::Warning),
        ] {
            let Event::Notice(details) = told(title) else {
                panic!("{title}")
            };
            assert_eq!((details.severity, details.service), (severity, None));
        }
        // A metric it does not know still ends.
        let Event::Firing(details) = told("web fan speed above threshold") else {
            panic!()
        };
        assert_eq!(
            told("web fan speed below threshold"),
            Event::resolved(details.key)
        );
    }

    #[test]
    fn says_how_to_fix_the_url() {
        let Err(SourceError::Malformed(error)) = parse(b"Test Alert\n\nHello", None) else {
            panic!()
        };
        assert!(error.contains("template=json"), "{error}");
    }
}
