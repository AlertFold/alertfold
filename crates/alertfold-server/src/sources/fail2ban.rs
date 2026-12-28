//! An action of fail2ban that runs curl. It sends a form, because curl can
//! escape one by itself and the lines of a log may have anything in them.

use std::collections::HashMap;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};

use super::SourceError;
use crate::incident;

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
            "Duration: for good".to_owned()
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
