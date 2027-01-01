//! Healthchecks' webhook: a job that did not run, or that said that it failed.
//! Its message is a template, which `docs/sources.md` gives.

use alertfold_sdk::{Details, Event, Nature, Severity};
use serde::Deserialize;

use super::{SourceError, success_notice_key};

#[derive(Deserialize)]
struct Payload {
    status: String,
    /// "-1" if there is none, also when the job did not run.
    #[serde(default)]
    exit_status: String,
    check: Check,
}

/// Whoever knows the `uuid` or the `ping_url` can say that the job ran, so
/// neither of them may be told.
#[derive(Deserialize)]
struct Check {
    name: String,
    uuid: String,
    #[serde(default)]
    desc: String,
    #[serde(default)]
    tags: String,
    last_ping: Option<jiff::Timestamp>,
    /// The integrations that it has.
    #[serde(default)]
    channels: String,
    #[serde(default)]
    update_url: String,
}

pub fn parse(
    body: &[u8],
    default: Option<Nature>,
    success_notices: bool,
) -> Result<Vec<Event>, SourceError> {
    let Payload {
        status,
        exit_status,
        check,
    } = serde_json::from_slice(body)?;
    let name = if check.name.is_empty() {
        "A check without a name"
    } else {
        &check.name
    };
    let nature = default.unwrap_or(Nature::Task);
    match status.as_str() {
        "up" => {
            let mut events = vec![Event::resolved(&check.uuid)];
            if success_notices {
                let key = success_notice_key(&check.uuid);
                let mut summary = vec![check.desc.as_str()];
                let last = check
                    .last_ping
                    .map(|at| format!("Last report: {}", at.strftime("%b %-d, %H:%M UTC")));
                if let Some(last) = &last {
                    summary.push(last);
                }
                summary.retain(|line| !line.is_empty());
                let mut details =
                    Details::new(key, nature, Severity::Info, format!("{name} is up"))
                        .summary(summary.join("\n"))
                        .service(name);
                if !check.tags.is_empty() {
                    details = details.label("tags", &check.tags);
                }
                if let Some((site, _)) = check.update_url.split_once("/api/") {
                    details = details.link("Healthchecks", site);
                }
                events.push(Event::Notice(details.clamp()));
            }
            return Ok(events);
        }
        "down" => {}
        other => return Err(SourceError::Malformed(format!("unknown status {other:?}"))),
    }
    let failed = exit_status
        .parse::<i32>()
        .is_ok_and(|exit_status| exit_status > 0);
    let title = if failed {
        format!("{name} failed")
    } else {
        // It does not say if it failed or did not run.
        format!("{name} is down")
    };
    let mut summary = vec![check.desc];
    if failed {
        summary.push(format!("Exit status: {exit_status}"));
    }
    summary.push(check.last_ping.map_or_else(
        || "It has never reported".to_owned(),
        |at| format!("Last report: {}", at.strftime("%b %-d, %H:%M UTC")),
    ));
    summary.retain(|line| !line.is_empty());
    let mut details = Details::new(check.uuid, nature, Severity::Warning, title)
        .summary(summary.join("\n"))
        .service(name);
    if !check.tags.is_empty() {
        details = details.label("tags", check.tags);
    }
    if let Some((site, _)) = check.update_url.split_once("/api/") {
        details = details.link("Healthchecks", site);
    }
    // Its test is a check that does not exist, and it never says that it ended.
    if check.name == "TEST" && check.channels.is_empty() {
        details.severity = Severity::Info;
        return Ok(vec![Event::Notice(details.clamp())]);
    }
    Ok(vec![Event::Firing(details.clamp())])
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ID: &str = "0000ace0-0000-0000-0000-000000000001";

    fn told_with(
        status: &str,
        exit_status: &str,
        changes: Value,
        success_notices: bool,
    ) -> Vec<Event> {
        let mut check = json!({"name": "Backup of db-1", "uuid": ID, "channels": "a",
            "last_ping": "2030-01-01T03:10:00+00:00",
            "ping_url": format!("https://healthchecks.example.com/ping/{ID}"),
            "update_url": format!("https://healthchecks.example.com/api/v3/checks/{ID}")});
        for (name, value) in changes.as_object().unwrap() {
            check[name] = value.clone();
        }
        let body = json!({"status": status, "exit_status": exit_status, "check": check});
        parse(body.to_string().as_bytes(), None, success_notices).unwrap()
    }

    fn told(status: &str, exit_status: &str, changes: Value) -> Event {
        told_with(status, exit_status, changes, false).remove(0)
    }

    fn firing(exit_status: &str, changes: Value) -> Details {
        match told("down", exit_status, changes) {
            Event::Firing(details) => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn says_what_it_knows() {
        let quiet = firing("-1", json!({"desc": "Every night", "tags": "backup"}));
        assert_eq!(quiet.title, "Backup of db-1 is down");
        assert_eq!(quiet.summary, "Every night\nLast report: Jan 1, 03:10 UTC");
        assert_eq!(quiet.labels["tags"], "backup");
        assert_eq!(
            (quiet.nature, quiet.severity),
            (Nature::Task, Severity::Warning)
        );
        let failed = firing("2", json!({}));
        assert_eq!(failed.title, "Backup of db-1 failed");
        assert!(failed.summary.starts_with("Exit status: 2\n"));
        let never = firing("-1", json!({"last_ping": null, "name": ""}));
        assert_eq!(never.title, "A check without a name is down");
        assert_eq!(never.summary, "It has never reported");
        assert_eq!(told("up", "0", json!({})), Event::resolved(ID));
    }

    #[test]
    fn nobody_is_told_how_to_ping() {
        let mut details = firing("1", json!({}));
        assert_eq!(details.links[0].url, "https://healthchecks.example.com");
        // It stays in the database.
        details.key.clear();
        assert!(!format!("{details:?}").contains(ID));

        let events = told_with("up", "0", json!({"tags": "backup"}), true);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], Event::resolved(ID));
        let Event::Notice(mut notice) = events[1].clone() else {
            panic!("expected notice");
        };
        assert_eq!(notice.nature, Nature::Task);
        assert_eq!(notice.severity, Severity::Info);
        assert_eq!(notice.title, "Backup of db-1 is up");
        assert_eq!(notice.labels["tags"], "backup");
        assert!(notice.key.starts_with(&format!("{ID}/ok/")));
        notice.key.clear();
        assert!(!format!("{notice:?}").contains(ID));

        let second = told_with("up", "0", json!({"tags": "backup"}), true);
        assert_ne!(events[1].key(), second[1].key());
    }

    #[test]
    fn a_test_is_not_a_problem() {
        let test = json!({"name": "TEST", "channels": ""});
        assert!(matches!(told("down", "-1", test), Event::Notice(_)));
        let real = json!({"name": "TEST"});
        assert!(matches!(told("down", "-1", real), Event::Firing(_)));
    }

    #[test]
    fn a_template_that_was_not_filled_in_is_refused() {
        let body = json!({"status": "$STATUS", "check": {"name": "a", "uuid": "b"}});
        assert!(parse(body.to_string().as_bytes(), None, false).is_err());
        assert!(parse(br#"{"status": "down", "check": $JSON}"#, None, false).is_err());
    }
}
