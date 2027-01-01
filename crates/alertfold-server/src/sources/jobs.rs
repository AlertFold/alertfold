//! What a job says when it ends: which one it is, and how it went. That it says
//! nothing is seen in [`crate::jobs`].

use alertfold_sdk::{Details, Event, Nature, Severity};

use super::{SourceError, success_notice_key};
use crate::settings::Source;

/// The key of the event is the name of the job.
pub fn parse(source: &Source, emit_success: bool, body: &[u8]) -> Result<Vec<Event>, SourceError> {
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
    let nature = source.nature.unwrap_or(Nature::Task);
    let how = match (&*status, status.parse::<i32>()) {
        ("ok", _) | (_, Ok(0)) => {
            let mut events = vec![Event::resolved(&name)];
            if emit_success {
                let key = success_notice_key(&name);
                let mut details =
                    Details::new(key, nature, Severity::Info, format!("{name} succeeded"))
                        .service(&name);
                if let Some(summary) = field("summary") {
                    details = details.summary(summary);
                }
                events.push(Event::Notice(job.runs_on(details).clamp()));
            }
            return Ok(events);
        }
        ("failed", _) => None,
        (_, Ok(status)) => Some(format!("Exit status: {status}")),
        _ => {
            return Err(SourceError::Malformed(format!(
                "status is ok, failed or an exit status, and not {status:?}"
            )));
        }
    };
    let summary: Vec<_> = how.into_iter().chain(field("summary")).collect();
    let details = Details::new(&name, nature, job.severity, format!("{name} failed"))
        .summary(summary.join("\n"))
        .service(&name);
    Ok(vec![Event::Firing(job.runs_on(details).clamp())])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told_with(body: &str, success_notices: bool) -> Result<Vec<Event>, SourceError> {
        let source = toml::from_str::<Source<String>>(&format!(
            "name = \"cron\"\nkind = \"jobs\"\ntoken = \"\"\nsuccess_notices = {success_notices}\n\
             jobs = [{{ name = \"backup-db-1\", max_silence = \"26h\", severity = \"critical\" }}]"
        ));
        let source = source
            .unwrap()
            .map(|token| Ok::<_, ()>(token.as_str().into()));
        parse(&source.unwrap(), success_notices, body.as_bytes())
    }

    fn told(body: &str) -> Result<Vec<Event>, SourceError> {
        told_with(body, false)
    }

    #[test]
    fn says_how_it_went() {
        for status in ["ok", "0"] {
            let end = told(&format!("job=backup-db-1&status={status}"));
            assert_eq!(end, Ok(vec![Event::resolved("backup-db-1")]));
        }
        let with_notice = told_with("job=backup-db-1&status=ok&summary=done", true).unwrap();
        assert_eq!(with_notice.len(), 2);
        assert_eq!(with_notice[0], Event::resolved("backup-db-1"));
        let Event::Notice(notice) = &with_notice[1] else {
            panic!("expected notice");
        };
        assert!(notice.key.starts_with("backup-db-1/ok/"));
        assert_eq!(notice.nature, Nature::Task);
        assert_eq!(notice.severity, Severity::Info);
        assert_eq!(notice.title, "backup-db-1 succeeded");
        assert_eq!(notice.summary, "done");

        // Same-second successes produce distinct notice keys.
        let second = told_with("job=backup-db-1&status=ok", true).unwrap();
        assert_ne!(notice.key, second[1].key());

        // Long job names stay within the 512-char SDK key limit.
        let long_name = "a".repeat(500);
        let long_source = toml::from_str::<Source<String>>(&format!(
            "name = \"cron\"\nkind = \"jobs\"\ntoken = \"\"\nsuccess_notices = true\n\
             jobs = [{{ name = \"{long_name}\", max_silence = \"26h\" }}]"
        ))
        .unwrap()
        .map(|token| Ok::<_, ()>(token.as_str().into()))
        .unwrap();
        let long_events = parse(
            &long_source,
            true,
            format!("job={long_name}&status=ok").as_bytes(),
        )
        .unwrap();
        assert!(long_events[1].key().len() <= 512);
        assert!(long_events[1].key().contains("/ok/"));
        assert!(long_events[1].validate().is_ok());

        for (status, summary) in [("failed", "no space"), ("2", "Exit status: 2\nno space")] {
            let body = format!("job=backup-db-1&status={status}&summary=no+space%0A");
            let Event::Firing(details) = told(&body).unwrap().remove(0) else {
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
