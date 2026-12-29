//! An action of fail2ban that runs curl. It sends a form, because curl can
//! escape one by itself and the lines of a log may have anything in them.

use std::collections::HashMap;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::SignedDuration;

use super::{
    SourceError,
    crowdsec::{Attack, Length, Outcome, Place, Tool},
};
use crate::incident::{self, Incident};

const FOR_GOOD: &str = "for good";
/// Instead of the seconds. Without it, the ones that have none would look like those
/// from before there was a label, which are read from the message.
const UNKNOWN: &str = "unknown";

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let form: HashMap<_, _> = form_urlencoded::parse(body).collect();
    let field = |name: &str| {
        form.get(name)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    };
    let needed = |name| {
        field(name).ok_or_else(|| SourceError::Malformed(format!("there is no {name} in the form")))
    };
    let (jail, ip) = (needed("jail")?, needed("ip")?);
    // Without it, an address would only be told the first time.
    let time = needed("time")?;
    let host = field("host");

    let title = match host {
        Some(host) => format!("{ip} was banned: {jail} on {host}"),
        None => format!("{ip} was banned: {jail}"),
    };
    let mut lines = Vec::new();
    if let Some(failures) = field("failures") {
        lines.push(format!("Failures: {failures}"));
    }
    let seconds = field("bantime").and_then(|time| time.parse::<f64>().ok());
    let seconds = seconds.filter(|seconds| seconds.is_finite());
    // Any time below zero is for good.
    let seconds = seconds.map(|seconds| (seconds.floor() as i64).max(-1));
    if let Some(seconds) = seconds {
        lines.push(if seconds < 0 {
            format!("Duration: {FOR_GOOD}")
        } else {
            format!("Duration: {}", incident::duration(seconds))
        });
    }
    lines.extend(field("matches").map(ToOwned::to_owned));

    let key = [host.unwrap_or_default(), jail, ip, time].join("/");
    let mut details = Details::new(
        key,
        default.unwrap_or(Nature::Security),
        Severity::Info,
        title,
    )
    .summary(lines.join("\n"))
    .service(jail)
    .label("ip", ip)
    .label("jail", jail)
    .label(
        "bantime",
        seconds.map_or_else(|| UNKNOWN.to_owned(), |seconds| seconds.to_string()),
    )
    .about(SubjectKind::Address, ip);
    if let Some(failures) = field("failures") {
        details = details.label("failures", failures);
    }
    if let Some(host) = host {
        details = details.label("host", host);
        // A range is not an address, and nothing else says that it is an attack.
        if ip.parse::<std::net::IpAddr>().is_ok() {
            details = details.about(SubjectKind::Server, host);
        }
    }
    Ok(vec![Event::Notice(details.clamp())])
}

/// What an incident of fail2ban tells about an attack. It does not know where the
/// address is from.
pub fn attack(incident: &Incident) -> Attack {
    let label = |name: &str| incident.labels.get(name).cloned();
    let (events, duration) = match label("bantime") {
        Some(bantime) => (label("failures"), seconds(&bantime)),
        None => before_labels(&incident.summary),
    };
    let host = label("host");
    let jail = label("jail").or(incident.service.clone());
    let target = host.as_ref().map(|host| match jail.as_deref() {
        // CrowdSec calls it like this, and it is the same one.
        Some("sshd") => format!("ssh on {host}"),
        _ => host.clone(),
    });
    Attack {
        tool: Tool::Fail2ban,
        address: label("ip"),
        rule: jail.unwrap_or_default(),
        country: None,
        network: None,
        spot: None,
        target,
        outcome: Outcome::Blocked,
        events: events.and_then(|count| count.parse().ok()),
        duration,
        place: host.map_or(Place::Somewhere, Place::On),
    }
}

/// Of the label.
fn seconds(text: &str) -> Option<Length> {
    let seconds = text.parse::<i64>().ok()?;
    Some(if seconds < 0 {
        Length::ForGood
    } else {
        Length::Of(SignedDuration::from_secs(seconds))
    })
}

/// Before there were labels for these, only the message had them. The logs come after
/// both, and may say anything, so one without the other is not enough.
fn before_labels(summary: &str) -> (Option<String>, Option<Length>) {
    let mut lines = summary.lines();
    let mut line = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
    let Some(failures) = line("Failures") else {
        return (None, None);
    };
    (Some(failures.to_owned()), line("Duration").and_then(length))
}

/// Of what `incident::duration` writes, such as "1d 0h".
fn length(text: &str) -> Option<Length> {
    if text == FOR_GOOD {
        return Some(Length::ForGood);
    }
    let mut seconds = 0_i64;
    for part in text.split(' ') {
        let (number, unit) = part.split_at_checked(part.len().checked_sub(1)?)?;
        let unit = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            _ => return None,
        };
        seconds = seconds.checked_add(number.parse::<i64>().ok()?.checked_mul(unit)?)?;
    }
    Some(Length::Of(SignedDuration::from_secs(seconds)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(body: &str) -> Details {
        match parse(body.as_bytes(), None).unwrap().remove(0) {
            Event::Notice(details) => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_a_ban() {
        let details = told(
            "host=edge-1&jail=sshd&ip=198.51.100.23&time=1767225600.5&failures=5&bantime=86400\
             &matches=Invalid%20user%20a%26b%3Dc%0AInvalid%20user%20%22%24%28x%29",
        );
        assert_eq!(details.title, "198.51.100.23 was banned: sshd on edge-1");
        assert_eq!(
            details.summary,
            "Failures: 5\nDuration: 1d 0h\nInvalid user a&b=c\nInvalid user \"$(x)"
        );
        assert_eq!(details.key, "edge-1/sshd/198.51.100.23/1767225600.5");
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Security, Severity::Info)
        );
    }

    #[test]
    fn keeps_how_long_it_is_as_it_was_told() {
        let bantime = |more: &str| {
            let details = told(&format!("jail=sshd&ip=198.51.100.23&time=1{more}"));
            details.labels["bantime"].clone()
        };
        for (told, kept) in [
            ("&bantime=90", "90"),
            ("&bantime=91800.7", "91800"),
            ("&bantime=-0.5", "-1"),
            ("&bantime=soon", UNKNOWN),
            ("&bantime=inf", UNKNOWN),
            // This is of the logs.
            ("&matches=Duration: for good", UNKNOWN),
        ] {
            assert_eq!(bantime(told), kept, "{told}");
        }
        let of = |seconds| Some(Length::Of(SignedDuration::from_secs(seconds)));
        assert_eq!(seconds("91800"), of(91_800));
        assert_eq!(seconds("-1"), Some(Length::ForGood));
        assert_eq!(seconds(UNKNOWN), None);
    }

    #[test]
    fn reads_those_from_before_the_labels() {
        let of = |summary| before_labels(summary);
        let day = Length::Of(SignedDuration::from_hours(24));
        let five = || Some("5".to_owned());
        assert_eq!(of("Failures: 5\nDuration: 1d 0h\nx"), (five(), Some(day)));
        assert_eq!(of("Failures: 5\nx\nDuration: 1d 0h"), (five(), None));
        assert_eq!(of("Duration: for good"), (None, None));
        assert_eq!(of(""), (None, None));
    }

    #[test]
    fn needs_little() {
        let details = told("jail=sshd&ip=2001:db8::1&time=1&host=&bantime=-1");
        assert_eq!(details.title, "2001:db8::1 was banned: sshd");
        assert_eq!(details.summary, "Duration: for good");
    }

    #[test]
    fn reads_how_long_it_is() {
        for seconds in [0, 59, 600, 3_600, 5_400, 86_400, 604_800, 90_000] {
            let found = length(&incident::duration(seconds));
            assert_eq!(found, Some(Length::Of(SignedDuration::from_secs(seconds))));
        }
        assert_eq!(length(FOR_GOOD), Some(Length::ForGood));
        for text in ["", "soon", "5", "d", "1é", "99999999999999999d"] {
            assert_eq!(length(text), None, "{text}");
        }
    }

    #[test]
    fn says_what_is_missing() {
        for (body, name) in [
            ("", "jail"),
            ("jail=sshd", "ip"),
            ("jail=sshd&ip=198.51.100.23&time=", "time"),
        ] {
            let Err(SourceError::Malformed(error)) = parse(body.as_bytes(), None) else {
                panic!("{body}")
            };
            assert!(error.contains(name), "{error}");
        }
    }
}
