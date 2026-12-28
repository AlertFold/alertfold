//! GitHub's webhooks: the alerts of Dependabot, code scanning and secret
//! scanning, and the workflows that fail. It cannot send a token, but it signs
//! what it sends.

use std::borrow::Cow;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::Sha256;

use super::SourceError;
use crate::incident::Incident;

const WITHOUT_FIX: &str = "There is no fix yet";

#[derive(Deserialize)]
struct Repository {
    full_name: String,
    default_branch: String,
}

#[derive(Deserialize)]
struct Dependabot {
    action: String,
    alert: DependabotAlert,
    repository: Repository,
}

/// The one of `withdrawn` only says which one it is.
#[derive(Deserialize)]
struct DependabotAlert {
    number: u64,
    #[serde(default)]
    html_url: String,
    dependency: Option<Dependency>,
    security_advisory: Option<Advisory>,
    security_vulnerability: Option<Vulnerability>,
}

#[derive(Deserialize)]
struct Dependency {
    package: Package,
    #[serde(default)]
    manifest_path: String,
}

#[derive(Deserialize)]
struct Package {
    name: String,
}

#[derive(Deserialize)]
struct Advisory {
    ghsa_id: String,
    cve_id: Option<String>,
    summary: String,
    severity: String,
}

#[derive(Deserialize)]
struct Vulnerability {
    first_patched_version: Option<Patched>,
}

#[derive(Deserialize)]
struct Patched {
    identifier: String,
}

#[derive(Deserialize)]
struct CodeScanning {
    action: String,
    alert: CodeAlert,
    /// Empty when a person closes or reopens it.
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    repository: Repository,
}

#[derive(Deserialize)]
struct CodeAlert {
    number: u64,
    #[serde(default)]
    html_url: String,
    rule: Rule,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    description: String,
    severity: Option<String>,
    /// Only for the rules about security.
    security_severity_level: Option<String>,
}

#[derive(Deserialize)]
struct SecretScanning {
    action: String,
    alert: SecretAlert,
    repository: Repository,
}

/// Never the secret itself, if it ever comes.
#[derive(Deserialize)]
struct SecretAlert {
    number: u64,
    #[serde(default)]
    html_url: String,
    secret_type: Option<String>,
    secret_type_display_name: Option<String>,
    publicly_leaked: Option<bool>,
}

#[derive(Deserialize)]
struct Workflow {
    action: String,
    workflow_run: Run,
    repository: Repository,
}

#[derive(Deserialize)]
struct Run {
    workflow_id: u64,
    name: Option<String>,
    head_branch: Option<String>,
    head_repository: Option<HeadRepository>,
    /// Why it ran.
    event: String,
    conclusion: Option<String>,
    #[serde(default)]
    html_url: String,
    head_commit: Option<Commit>,
}

#[derive(Deserialize)]
struct HeadRepository {
    full_name: String,
}

#[derive(Deserialize)]
struct Commit {
    message: String,
}

/// Whether `signature`, from `X-Hub-Signature-256`, is of this body.
pub fn is_signed(secret: &str, signature: &str, body: &[u8]) -> bool {
    let Some(signature) = signature.strip_prefix("sha256=").and_then(bytes) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("any length");
    mac.update(body);
    mac.verify_slice(&signature).is_ok()
}

fn bytes(hex: &str) -> Option<Vec<u8>> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// `event` is what `X-GitHub-Event` says. What is not an alert is taken and
/// forgotten, because a webhook may send everything.
pub fn parse(
    event: Option<&str>,
    body: &[u8],
    default: Option<Nature>,
) -> Result<Vec<Event>, SourceError> {
    let event =
        event.ok_or_else(|| SourceError::Malformed("there is no X-GitHub-Event".to_owned()))?;
    let body = json(body);
    let told = match event {
        "dependabot_alert" => dependabot(read(&body)?),
        "code_scanning_alert" => code_scanning(read(&body)?),
        "secret_scanning_alert" => secret_scanning(read(&body)?),
        "workflow_run" => workflow(read(&body)?),
        _ => None,
    };
    Ok(told
        .map(|event| match (event, default) {
            (Event::Firing(details), Some(nature)) => Event::Firing(Details { nature, ..details }),
            (event, _) => event,
        })
        .into_iter()
        .collect())
}

/// Whether somebody can do something about it.
pub fn has_fix(incident: &Incident) -> bool {
    !incident.summary.lines().any(|line| line == WITHOUT_FIX)
}

fn read<T: DeserializeOwned>(body: &[u8]) -> Result<T, SourceError> {
    Ok(serde_json::from_slice(body)?)
}

/// GitHub sends a form with the JSON inside, unless it is told not to.
fn json(body: &[u8]) -> Cow<'_, [u8]> {
    if !body.starts_with(b"payload=") {
        return Cow::Borrowed(body);
    }
    form_urlencoded::parse(body)
        .next()
        .map_or(Cow::Borrowed(body), |(_, json)| {
            Cow::Owned(json.into_owned().into_bytes())
        })
}

fn dependabot(told: Dependabot) -> Option<Event> {
    let repository = &told.repository.full_name;
    let alert = told.alert;
    let key = format!("{repository}/dependabot/{}", alert.number);
    match told.action.as_str() {
        "created" | "reintroduced" | "reopened" | "auto_reopened" => {}
        "fixed" | "dismissed" | "auto_dismissed" | "withdrawn" => {
            return Some(Event::resolved(key));
        }
        _ => return None,
    }
    let package = alert
        .dependency
        .as_ref()
        .map_or("a dependency", |found| &found.package.name);
    let advisory = alert.security_advisory;
    let level = advisory.as_ref().map_or("", |found| &found.severity);
    let title = format!("{repository}: {level} vulnerability in {package}");
    let fix = alert
        .security_vulnerability
        .and_then(|found| found.first_patched_version)
        .map_or(WITHOUT_FIX.to_owned(), |fixed| {
            format!("Fixed in {}", fixed.identifier)
        });
    let summary = [
        advisory.as_ref().map(|found| found.summary.clone()),
        Some(fix),
        alert
            .dependency
            .map(|found| found.manifest_path)
            .filter(|path| !path.is_empty()),
    ];
    let mut details = Details::new(key, Nature::Vulnerability, severity(level), title)
        .summary(summary.into_iter().flatten().collect::<Vec<_>>().join("\n"))
        .service(repository)
        .about(SubjectKind::Repository, repository)
        .link("GitHub", alert.html_url);
    if let Some(found) = advisory {
        // Others may know it by any of the two.
        for name in found.cve_id.iter().chain([&found.ghsa_id]) {
            details = details.about(SubjectKind::Advisory, name);
        }
        details = details.label("advisory", found.cve_id.unwrap_or(found.ghsa_id));
    }
    Some(Event::Firing(details.clamp()))
}

fn code_scanning(told: CodeScanning) -> Option<Event> {
    let repository = told.repository;
    let git_ref = told.git_ref.unwrap_or_default();
    // The one of a pull request is told there, and may never be merged.
    let main = format!("refs/heads/{}", repository.default_branch);
    if !git_ref.is_empty() && git_ref != main {
        return None;
    }
    let repository = repository.full_name;
    let key = format!("{repository}/code-scanning/{}", told.alert.number);
    match told.action.as_str() {
        "created" | "reopened" | "reopened_by_user" | "appeared_in_branch" => {}
        "fixed" | "closed_by_user" => return Some(Event::resolved(key)),
        _ => return None,
    }
    let rule = told.alert.rule;
    let severity = match (rule.security_severity_level, rule.severity.as_deref()) {
        (Some(level), _) => severity(&level),
        (None, Some("error")) => Severity::Warning,
        (None, _) => Severity::Info,
    };
    let what = if rule.description.is_empty() {
        &rule.id
    } else {
        &rule.description
    };
    let details = Details::new(
        key,
        Nature::Vulnerability,
        severity,
        format!("{repository}: {what}"),
    )
    .summary("Found by code scanning")
    .service(&repository)
    .about(SubjectKind::Repository, &repository)
    .label("rule", &rule.id)
    .link("GitHub", told.alert.html_url);
    Some(Event::Firing(details.clamp()))
}

fn secret_scanning(told: SecretScanning) -> Option<Event> {
    let repository = told.repository.full_name;
    let alert = told.alert;
    let key = format!("{repository}/secret-scanning/{}", alert.number);
    let public = match told.action.as_str() {
        "created" | "reopened" => alert.publicly_leaked == Some(true),
        "publicly_leaked" => true,
        "resolved" => return Some(Event::resolved(key)),
        _ => return None,
    };
    let what = alert
        .secret_type_display_name
        .or(alert.secret_type)
        .unwrap_or_else(|| "unknown type".to_owned());
    let summary = if public {
        "Anyone can see it. Change it now: deleting it from the code is not enough."
    } else {
        "Change it: deleting it from the code is not enough."
    };
    let details = Details::new(
        key,
        Nature::Security,
        Severity::Critical,
        format!("{repository} has a secret in its code: {what}"),
    )
    .summary(summary)
    .service(&repository)
    .about(SubjectKind::Repository, &repository)
    .link("GitHub", alert.html_url);
    Some(Event::Firing(details.clamp()))
}

fn workflow(told: Workflow) -> Option<Event> {
    let run = told.workflow_run;
    let repository = told.repository;
    let branch = run.head_branch.unwrap_or_default();
    let is_ours = run
        .head_repository
        .is_none_or(|from| from.full_name == repository.full_name);
    // Whoever has a pull request sees there that it fails.
    if told.action != "completed"
        || branch != repository.default_branch
        || !is_ours
        || run.event.starts_with("pull_request")
    {
        return None;
    }
    let repository = repository.full_name;
    let key = format!("{repository}/workflow/{}", run.workflow_id);
    let how = match run.conclusion.as_deref() {
        Some("failure") => "failed",
        Some("timed_out") => "took too long",
        Some("startup_failure") => "could not start",
        Some("success") => return Some(Event::resolved(key)),
        // Cancelled, skipped... says nothing about whether it works.
        _ => return None,
    };
    let name = run.name.unwrap_or_else(|| "a workflow".to_owned());
    let commit = run
        .head_commit
        .and_then(|commit| commit.message.lines().next().map(ToOwned::to_owned))
        .unwrap_or_default();
    let details = Details::new(
        key,
        Nature::Task,
        Severity::Warning,
        format!("{repository}: {name} {how}"),
    )
    .summary(commit)
    .service(&repository)
    .about(SubjectKind::Repository, &repository)
    .label("branch", branch)
    .label("trigger", run.event)
    .link("GitHub", run.html_url);
    Some(Event::Firing(details.clamp()))
}

fn severity(level: &str) -> Severity {
    match level {
        "critical" => Severity::Critical,
        "high" => Severity::Warning,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn told(event: &str, mut body: Value) -> Option<Event> {
        body["repository"] = json!({"full_name": "acme/shop", "default_branch": "main"});
        let events = parse(Some(event), body.to_string().as_bytes(), None).unwrap();
        assert!(events.iter().all(|event| event.validate().is_ok()));
        events.into_iter().next()
    }

    fn firing(event: Option<Event>) -> Details {
        let Some(Event::Firing(details)) = event else {
            panic!("{event:?}")
        };
        details
    }

    fn dependabot(action: &str, severity: &str, fixed: Value) -> Option<Event> {
        let alert = json!({
            "number": 3, "html_url": "https://github.com/acme/shop/security/dependabot/3",
            "dependency": {"package": {"ecosystem": "npm", "name": "left-pad"},
                           "manifest_path": "web/package.json"},
            "security_advisory": {"ghsa_id": "GHSA-1", "cve_id": "CVE-2099-1",
                                  "summary": "Pads too much", "severity": severity},
            "security_vulnerability": {"first_patched_version": fixed}});
        told(
            "dependabot_alert",
            json!({"action": action, "alert": alert}),
        )
    }

    #[test]
    fn a_vulnerability_of_a_dependency() {
        let details = firing(dependabot("created", "high", json!({"identifier": "2.0"})));
        assert_eq!(details.title, "acme/shop: high vulnerability in left-pad");
        assert_eq!(
            details.summary,
            "Pads too much\nFixed in 2.0\nweb/package.json"
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Vulnerability, Severity::Warning)
        );
        assert_eq!(details.labels["advisory"], "CVE-2099-1");
        let names = details.about.iter();
        let names = names.filter(|one| one.kind == SubjectKind::Advisory);
        let names: Vec<_> = names.map(|one| one.value.as_str()).collect();
        assert_eq!(names, ["CVE-2099-1", "GHSA-1"]);
        for (level, severity) in [("critical", Severity::Critical), ("medium", Severity::Info)] {
            let details = firing(dependabot("reopened", level, Value::Null));
            assert_eq!(details.severity, severity);
            assert!(details.summary.contains("There is no fix yet"));
        }
        for action in ["fixed", "dismissed", "auto_dismissed"] {
            let end = dependabot(action, "high", Value::Null);
            assert_eq!(end, Some(Event::resolved(&details.key)), "{action}");
        }
        let withdrawn = json!({"action": "withdrawn", "alert": {"number": 3}});
        assert_eq!(
            told("dependabot_alert", withdrawn),
            Some(Event::resolved(&details.key))
        );
        assert_eq!(dependabot("assignees_changed", "high", Value::Null), None);
    }

    #[test]
    fn code_scanning_only_counts_in_the_main_branch() {
        let scan = |action: &str, git_ref: Value, rule: Value| {
            told(
                "code_scanning_alert",
                json!({"action": action, "ref": git_ref,
                       "alert": {"number": 5, "html_url": "https://github.com/a", "rule": rule}}),
            )
        };
        let rule = |severity: &str, level: Option<&str>| {
            json!({"id": "js/xss", "description": "Cross-site scripting",
                   "severity": severity, "security_severity_level": level})
        };
        let main = json!("refs/heads/main");
        let details = firing(scan(
            "created",
            main.clone(),
            rule("error", Some("critical")),
        ));
        assert_eq!(details.title, "acme/shop: Cross-site scripting");
        assert_eq!(details.severity, Severity::Critical);
        let merged = scan("appeared_in_branch", main.clone(), rule("error", None));
        assert_eq!(firing(merged).severity, Severity::Warning);
        let style = scan("created", main.clone(), rule("note", None));
        assert_eq!(firing(style).severity, Severity::Info);

        let end = Some(Event::resolved(&details.key));
        assert_eq!(scan("fixed", main, rule("error", None)), end);
        for nobody in [json!(""), Value::Null] {
            assert_eq!(scan("closed_by_user", nobody, rule("error", None)), end);
        }
        for action in ["created", "fixed"] {
            let other = json!("refs/pull/7/merge");
            assert_eq!(scan(action, other, rule("error", None)), None);
        }
    }

    #[test]
    fn a_secret_is_never_repeated() {
        let leak = |action: &str| {
            told(
                "secret_scanning_alert",
                json!({"action": action, "alert": {
                    "number": 8, "html_url": "https://github.com/a", "secret": "hunter2",
                    "secret_type": "acme_key", "secret_type_display_name": "Acme Key"}}),
            )
        };
        let details = firing(leak("created"));
        assert_eq!(
            details.title,
            "acme/shop has a secret in its code: Acme Key"
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Security, Severity::Critical)
        );
        assert!(!format!("{details:?}").contains("hunter2"));
        let public = firing(leak("publicly_leaked"));
        assert_eq!(public.key, details.key);
        assert!(public.summary.starts_with("Anyone can see it"));
        assert_eq!(leak("resolved"), Some(Event::resolved(details.key)));
        assert_eq!(leak("validated"), None);
    }

    fn run(changes: Value) -> Option<Event> {
        let mut run = json!({
            "workflow_id": 11, "name": "Release", "head_branch": "main", "event": "push",
            "conclusion": "failure", "html_url": "https://github.com/a",
            "head_repository": {"full_name": "acme/shop"},
            "head_commit": {"message": "Fix the cart\n\nIt was empty."}});
        for (name, value) in changes.as_object().unwrap() {
            run[name] = value.clone();
        }
        told(
            "workflow_run",
            json!({"action": "completed", "workflow_run": run}),
        )
    }

    #[test]
    fn a_workflow_fails_until_it_works() {
        let details = firing(run(json!({})));
        assert_eq!(details.title, "acme/shop: Release failed");
        assert_eq!(details.summary, "Fix the cart");
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Task, Severity::Warning)
        );
        let end = run(json!({"conclusion": "success", "event": "schedule"}));
        assert_eq!(end, Some(Event::resolved(details.key)));
    }

    #[test]
    fn other_runs_are_not_alerts() {
        for changes in [
            json!({"conclusion": "cancelled"}),
            json!({"conclusion": null}),
            json!({"head_branch": "feat/cart"}),
            json!({"event": "pull_request"}),
            // Somebody's fork, from a branch that is also called main.
            json!({"head_repository": {"full_name": "stranger/shop"}}),
        ] {
            assert_eq!(run(changes.clone()), None, "{changes}");
        }
    }

    #[test]
    fn takes_what_is_not_an_alert() {
        assert_eq!(told("ping", json!({"zen": "Design for failure."})), None);
        assert_eq!(told("star", json!({"action": "created"})), None);
        assert!(parse(None, b"{}", None).is_err());
        assert!(parse(Some("workflow_run"), b"{}", None).is_err());
    }

    #[test]
    fn reads_a_form_and_uses_the_nature_of_the_source() {
        let json = json!({"action": "created", "alert": {"number": 1},
                          "repository": {"full_name": "acme/api", "default_branch": "main"}});
        let form: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &json.to_string())
            .finish();
        let events = parse(
            Some("secret_scanning_alert"),
            form.as_bytes(),
            Some(Nature::Task),
        );
        let details = firing(events.unwrap().into_iter().next());
        assert_eq!(details.nature, Nature::Task);
    }

    #[test]
    fn checks_the_signature() {
        // The example of GitHub's documentation.
        let secret = "It's a Secret to Everybody";
        let signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(is_signed(secret, signature, b"Hello, World!"));
        assert!(!is_signed(secret, signature, b"Hello, world!"));
        assert!(!is_signed("another", signature, b"Hello, World!"));
        for wrong in ["", "sha256=", "sha256=7571", "sha256=ñ", &signature[7..]] {
            assert!(!is_signed(secret, wrong, b"Hello, World!"), "{wrong}");
        }
    }
}
