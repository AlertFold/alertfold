//! One module per tool, each turning that tool's payload into events.

mod alertmanager;
mod diun;
mod gatus;

use alertfold_sdk::{Event, Nature};

use crate::config::{Source, SourceKind};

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
/// finds out.
pub fn parse(source: &Source, body: &[u8]) -> Result<Vec<Event>, SourceError> {
    let events = match source.kind {
        SourceKind::Events => events(body)?,
        SourceKind::Alertmanager => alertmanager::parse(body, source.nature)?,
        SourceKind::Gatus => gatus::parse(body, source.nature)?,
        SourceKind::Diun => diun::parse(body, source.nature)?,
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

#[cfg(test)]
mod tests {
    use alertfold_sdk::Severity;

    use super::*;
    use crate::config::SecretRef;

    fn source(allowed_natures: Option<Vec<Nature>>) -> Source {
        Source {
            name: "script".into(),
            kind: SourceKind::Events,
            token: SecretRef::Env("X".into()),
            nature: None,
            allowed_natures,
            allowed_destinations: None,
        }
    }

    const TASK: &str =
        r#"{"status":"firing","key":"k","nature":"task","severity":"info","title":"t"}"#;

    #[test]
    fn takes_one_or_several() {
        assert_eq!(parse(&source(None), TASK.as_bytes()).unwrap().len(), 1);
        let several = format!(" [{TASK}, {{\"status\":\"resolved\",\"key\":\"k\"}}]");
        let events = parse(&source(None), several.as_bytes()).unwrap();
        assert_eq!(events[1], Event::resolved("k"));
        let Event::Firing(details) = &events[0] else {
            panic!()
        };
        assert_eq!(details.severity, Severity::Info);
    }

    #[test]
    fn refuses_what_it_may_not_send() {
        let result = parse(&source(Some(vec![Nature::Outage])), TASK.as_bytes());
        assert_eq!(result, Err(SourceError::NotAllowed(Nature::Task)));
    }

    #[test]
    fn says_what_is_wrong() {
        for (body, expected) in [
            ("", "EOF"),
            (r#"{"status":"firing","key":"k"}"#, "missing field"),
            (r#"{"status":"resolved","key":""}"#, "key is empty"),
        ] {
            let Err(SourceError::Malformed(error)) = parse(&source(None), body.as_bytes()) else {
                panic!("{body}")
            };
            assert!(error.contains(expected), "{error}");
        }
    }
}
