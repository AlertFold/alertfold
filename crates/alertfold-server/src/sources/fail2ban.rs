//! An action of fail2ban that runs curl. It sends a form, because curl can
//! escape one by itself and the lines of a log may have anything in them.

use std::collections::HashMap;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::SignedDuration;

use super::{
    SourceError,
    crowdsec::{Attack, Length, Outcome, Tool},
};
use crate::incident::{self, Incident};

const FOR_GOOD: &str = "for good";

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
    if let Some(seconds) = field("bantime").and_then(|time| time.parse::<f64>().ok()) {
        lines.push(if seconds < 0.0 {
            format!("Duration: {FOR_GOOD}")
        } else {
            format!("Duration: {}", incident::duration(seconds as i64))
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
    .about(SubjectKind::Address, ip);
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
    // What comes after these is of the logs, and may say anything.
    let line = |name: &str| {
        let mut lines = incident.summary.lines().take(2);
        lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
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
        target,
        outcome: Outcome::Blocked,
        events: line("Failures").and_then(|count| count.parse().ok()),
        duration: line("Duration").and_then(length),
        only_on: host,
    }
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
