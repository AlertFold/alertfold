//! What a job says when it ends: which one it is, and how it went. That it says
//! nothing is seen in [`crate::jobs`].

use alertfold_sdk::{Details, Event, Nature};

use super::SourceError;
use crate::settings::Source;

/// The key of the event is the name of the job.
pub fn parse(source: &Source, body: &[u8]) -> Result<Event, SourceError> {
    let field = |name: &str| {
        form_urlencoded::parse(body)
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let missing = |name| SourceError::Malformed(format!("there is no {name}"));
    let name = field("job").ok_or_else(|| missing("job"))?;
    let job = source
        .jobs
        .iter()
        .find(|job| job.name == name)
        .ok_or_else(|| SourceError::Malformed(format!("there is no job called {name:?}")))?;
    // It has to say how it went, or a mistake in the script would say that it went
    // well.
    let status = field("status").ok_or_else(|| missing("status"))?;
    let how = match (&*status, status.parse::<i32>()) {
        ("ok", _) | (_, Ok(0)) => return Ok(Event::resolved(name)),
        ("failed", _) => None,
        (_, Ok(status)) => Some(format!("Exit status: {status}")),
        _ => {
            return Err(SourceError::Malformed(format!(
                "status is ok, failed or an exit status, and not {status:?}"
            )));
        }
    };
    let summary: Vec<_> = how.into_iter().chain(field("summary")).collect();
    Ok(Event::Firing(
        Details::new(
            &name,
            source.nature.unwrap_or(Nature::Task),
            job.severity,
            format!("{name} failed"),
        )
        .summary(summary.join("\n"))
        .service(&name)
        .clamp(),
    ))
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Severity;

    use super::*;

    fn told(body: &str) -> Result<Event, SourceError> {
        let source = toml::from_str::<Source<String>>(
            "name = \"cron\"\nkind = \"jobs\"\ntoken = \"\"\n\
             jobs = [{ name = \"backup-db-1\", max_silence = \"26h\", severity = \"critical\" }]",
        );
        let source = source
            .unwrap()
            .map(|token| Ok::<_, ()>(token.as_str().into()));
        parse(&source.unwrap(), body.as_bytes())
    }

    #[test]
    fn says_how_it_went() {
        for status in ["ok", "0"] {
            let end = told(&format!("job=backup-db-1&status={status}"));
            assert_eq!(end, Ok(Event::resolved("backup-db-1")));
        }
        for (status, summary) in [("failed", "no space"), ("2", "Exit status: 2\nno space")] {
            let body = format!("job=backup-db-1&status={status}&summary=no+space%0A");
            let Ok(Event::Firing(details)) = told(&body) else {
                panic!("{status}")
            };
            assert_eq!(details.key, "backup-db-1");
            assert_eq!(details.title, "backup-db-1 failed");
            assert_eq!(details.summary, summary);
            assert_eq!(
                (details.nature, details.severity),
                (Nature::Task, Severity::Critical)
            );
        }
    }

    #[test]
    fn a_mistake_is_not_a_good_report() {
        for (body, says) in [
            ("status=ok", "no job"),
            ("job=backup-db-2&status=ok", "backup-db-2"),
            ("job=backup-db-1", "no status"),
            ("job=backup-db-1&status=", "no status"),
            ("job=backup-db-1&status=$?", "exit status"),
        ] {
            let error = told(body).unwrap_err().to_string();
            assert!(error.contains(says), "{error}");
        }
    }
}
