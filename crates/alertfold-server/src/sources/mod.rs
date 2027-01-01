//! One module per tool, each turning that tool's payload into events.

mod alertmanager;
mod beszel;
pub mod crowdsec;
pub mod diun;
pub mod fail2ban;
pub mod gatus;
pub mod github;
mod healthchecks;
mod jobs;
mod proxmox;
pub mod tls;
pub mod trivy;
mod uptimekuma;
pub mod watchtower;

use alertfold_sdk::{Details, Event, Nature, SubjectKind};

use crate::{
    settings::{Source, SourceKind},
    subjects,
};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("{0}")]
    Malformed(String),
    #[error("this source may not send {0} events")]
    NotAllowed(Nature),
}

impl From<serde_json::Error> for SourceError {
    fn from(error: serde_json::Error) -> Self {
        Self::Malformed(error.to_string())
    }
}

/// Reads what a source sent. One bad event refuses them all, so the sender
/// finds out. `github_event` is a header that only GitHub sends.
#[hotpath::measure]
pub fn parse(
    source: &Source,
    github_event: Option<&str>,
    body: &[u8],
) -> Result<Vec<Event>, SourceError> {
    let events = match source.kind {
        SourceKind::Events => events(body)?,
        SourceKind::Alertmanager => alertmanager::parse(body, source.nature)?,
        SourceKind::Gatus => gatus::parse(body, source.nature)?,
        SourceKind::Diun => diun::parse(body, source.nature)?,
        SourceKind::Trivy => trivy::parse(body, source.nature)?,
        SourceKind::Crowdsec => crowdsec::parse(body, source.nature)?,
        SourceKind::Fail2ban => fail2ban::parse(body, source.nature)?,
        SourceKind::Beszel => beszel::parse(body, source.nature)?,
        SourceKind::Jobs => jobs::parse(source, body)?,
        SourceKind::Healthchecks => {
            healthchecks::parse(body, source.nature, source.success_notices)?
        }
        SourceKind::UptimeKuma => uptimekuma::parse(body, source.nature)?,
        SourceKind::Watchtower => watchtower::parse(body, source.nature)?,
        SourceKind::Github => github::parse(github_event, body, source.nature)?,
        SourceKind::Tls => tls::parse(body, source.nature)?,
        SourceKind::Proxmox => proxmox::parse_pve(body, source.nature, source.success_notices)?,
        SourceKind::Pbs => proxmox::parse_pbs(body, source.nature, source.success_notices)?,
    };
    for event in &events {
        event
            .validate()
            .map_err(|e| SourceError::Malformed(e.to_string()))?;
        if let (Some(allowed), Event::Firing(details) | Event::Notice(details)) =
            (&source.allowed_natures, event)
            && !allowed.contains(&details.nature)
        {
            return Err(SourceError::NotAllowed(details.nature));
        }
    }
    Ok(events)
}

/// One event, or a list of them.
fn events(body: &[u8]) -> Result<Vec<Event>, SourceError> {
    if body.trim_ascii_start().starts_with(b"[") {
        Ok(serde_json::from_slice(body)?)
    } else {
        Ok(vec![serde_json::from_slice(body)?])
    }
}

/// About what answers in an address that is not of a page, such as "db-1.example.com".
/// It is a server, but others may ask the same name for its website.
fn about_host(details: Details, address: &str) -> Details {
    details
        .about(SubjectKind::Server, address)
        .about(SubjectKind::Site, address)
}

/// It is not something in the server that fails: the server itself does not answer.
fn server_is_down(details: Details) -> Details {
    details.label("down", "server")
}

/// About what is asked in a URL: a website, or else what answers there.
fn about_url(details: Details, url: &str) -> Details {
    let scheme = subjects::scheme(url).map(|(scheme, _)| scheme.to_lowercase());
    match scheme.as_deref() {
        None | Some("http" | "https" | "ws" | "wss") => details.about(SubjectKind::Site, url),
        Some(_) => about_host(details, url),
    }
}

/// "docker.io/library/nginx:1.30" is "nginx" and "1.30".
pub fn name_and_tag(image: &str) -> (&str, &str) {
    let (name, tag) = match image.rsplit_once(':') {
        // The colon of a port: registry:5000/name.
        Some((_, tag)) if tag.contains('/') => (image, ""),
        Some(both) => both,
        None => (image, ""),
    };
    let name = match name.split_once('/') {
        Some((registry, path)) if registry.contains(['.', ':']) || registry == "localhost" => path,
        _ => name,
    };
    (name.strip_prefix("library/").unwrap_or(name), tag)
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Severity;

    use super::*;

    fn source(allowed_natures: Option<Vec<Nature>>) -> Source {
        Source {
            name: "script".into(),
            kind: SourceKind::Events,
            token: "token".into(),
            nature: None,
            allowed_natures,
            success_notices: false,
            allowed_destinations: None,
            stale_after_hours: None,
            metrics_url: None,
            read: None,
            jobs: Vec::new(),
            checks: Vec::new(),
        }
    }

    const TASK: &str =
        r#"{"status":"firing","key":"k","nature":"task","severity":"info","title":"t"}"#;

    #[test]
    fn takes_one_or_several() {
        assert_eq!(
            parse(&source(None), None, TASK.as_bytes()).unwrap().len(),
            1
        );
        let several = format!(" [{TASK}, {{\"status\":\"resolved\",\"key\":\"k\"}}]");
        let events = parse(&source(None), None, several.as_bytes()).unwrap();
        assert_eq!(events[1], Event::resolved("k"));
        let Event::Firing(details) = &events[0] else {
            panic!()
        };
        assert_eq!(details.severity, Severity::Info);
    }

    #[test]
    fn refuses_what_it_may_not_send() {
        let result = parse(&source(Some(vec![Nature::Outage])), None, TASK.as_bytes());
        assert_eq!(result, Err(SourceError::NotAllowed(Nature::Task)));

        // Non-events sources also enforce allowed_natures, while resolved passes through.
        let mut hc = source(Some(vec![Nature::Outage]));
        hc.kind = SourceKind::Healthchecks;
        let down = br#"{"status":"down","exit_status":"1","check":{"name":"b","uuid":"u","channels":"a"}}"#;
        assert_eq!(
            parse(&hc, None, down),
            Err(SourceError::NotAllowed(Nature::Task))
        );
        let up =
            br#"{"status":"up","exit_status":"0","check":{"name":"b","uuid":"u","channels":"a"}}"#;
        assert_eq!(parse(&hc, None, up), Ok(vec![Event::resolved("u")]));
    }

    #[test]
    fn says_what_is_wrong() {
        for (body, expected) in [
            ("", "EOF"),
            (r#"{"status":"firing","key":"k"}"#, "missing field"),
            (r#"{"status":"resolved","key":""}"#, "key is empty"),
        ] {
            let Err(SourceError::Malformed(error)) = parse(&source(None), None, body.as_bytes())
            else {
                panic!("{body}")
            };
            assert!(error.contains(expected), "{error}");
        }
    }
}
