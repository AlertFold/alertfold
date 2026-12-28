//! Reports of Trivy: the vulnerabilities of a container image, and which of them
//! go away with an update.

use std::{cmp::Reverse, collections::BTreeMap};

use alertfold_sdk::{Details, Event, Nature, Severity, Subject, SubjectKind};
use serde::Deserialize;

use super::{SourceError, name_and_tag};
use crate::incident::Incident;

/// How many vulnerabilities a message names.
const NAMED: usize = 10;
/// How much of the name of an image goes in a title: what comes after says whether
/// there is a fix, and has to fit.
const MAX_NAME: usize = 150;
const WITHOUT_FIX: &str = " without a fix yet";

#[derive(Deserialize)]
#[serde(untagged)]
enum Payload {
    /// What runs, next to what could run instead. Without an update there is
    /// nothing to do about it.
    Compared {
        current: Report,
        update: Option<Report>,
    },
    Alone(Report),
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Report {
    artifact_name: String,
    /// Not there if somebody only says that an image is gone.
    #[serde(default)]
    artifact_type: Option<String>,
    #[serde(default)]
    metadata: Option<Metadata>,
    /// Not there when nothing was found.
    #[serde(default)]
    results: Option<Vec<Found>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Metadata {
    #[serde(default)]
    image_config: Option<ImageConfig>,
}

#[derive(Deserialize)]
struct ImageConfig {
    #[serde(default)]
    config: Option<Built>,
}

/// What its Dockerfile left in it.
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Built {
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Found {
    #[serde(default)]
    vulnerabilities: Option<Vec<Vulnerability>>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Vulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    #[serde(default)]
    pkg_name: String,
    #[serde(default)]
    fixed_version: String,
    #[serde(default)]
    severity: Level,
    #[serde(default)]
    title: String,
    #[serde(default, rename = "PrimaryURL")]
    url: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Level {
    #[default]
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    const WORST_FIRST: [(Self, &str); 5] = [
        (Self::Critical, "critical"),
        (Self::High, "high"),
        (Self::Medium, "medium"),
        (Self::Low, "low"),
        (Self::Unknown, "unknown"),
    ];

    fn severity(self) -> Severity {
        match self {
            Self::Critical => Severity::Critical,
            Self::High => Severity::Warning,
            _ => Severity::Info,
        }
    }
}

impl Report {
    /// The image, and where its code is, if whoever built it says so. Or the
    /// repository, if that is what it looked at.
    fn about(&self) -> Vec<Subject> {
        let kind = self.artifact_type.as_deref().unwrap_or_default();
        let is_address = self.artifact_name.contains("://");
        if kind == "repository" && is_address {
            return vec![Subject {
                kind: SubjectKind::Repository,
                value: self.artifact_name.clone(),
            }];
        }
        if !matches!(kind, "" | "container_image") {
            return Vec::new();
        }
        let metadata = self.metadata.as_ref();
        let image = metadata.and_then(|metadata| metadata.image_config.as_ref());
        let built = image.and_then(|image| image.config.as_ref());
        let labels = built.and_then(|built| built.labels.as_ref());
        let code = labels.and_then(|labels| labels.get("org.opencontainers.image.source"));
        let image = (SubjectKind::Image, &self.artifact_name);
        let code = code.map(|code| (SubjectKind::Repository, code));
        std::iter::once(image)
            .chain(code)
            .map(|(kind, value)| Subject {
                kind,
                value: value.clone(),
            })
            .collect()
    }

    /// Each one once, though several packages may have it, the worst first.
    fn vulnerabilities(&self) -> Vec<Vulnerability> {
        let mut unique = BTreeMap::<&str, Vulnerability>::new();
        for found in self
            .results
            .iter()
            .flatten()
            .filter_map(|found| found.vulnerabilities.as_ref())
            .flatten()
        {
            unique
                .entry(&found.id)
                .and_modify(|known| {
                    known.severity = known.severity.max(found.severity);
                    // It is only gone when every package has it fixed.
                    if found.fixed_version.is_empty() {
                        known.fixed_version.clear();
                    }
                })
                .or_insert_with(|| found.clone());
        }
        let mut all: Vec<_> = unique.into_values().collect();
        all.sort_by_key(|vulnerability| Reverse(vulnerability.severity));
        all
    }
}

/// Two problems for each image: what can be fixed now, and what cannot. The
/// second one is only information, so that a route can leave it out.
pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let nature = default.unwrap_or(Nature::Vulnerability);
    // An untagged enum does not say what is wrong.
    let payload = serde_json::from_slice(body).map_err(|error| {
        if error.is_data() {
            SourceError::Malformed("not a JSON report of Trivy".to_owned())
        } else {
            error.into()
        }
    })?;
    let (current, update) = match payload {
        Payload::Compared { current, update } => (current, Some(update)),
        Payload::Alone(report) => (report, None),
    };
    let image = current.artifact_name.split('@').next().unwrap_or_default();
    let (name, tag) = name_and_tag(image);
    let what = format!("{name} {tag}");
    let what = short(what.trim_end());
    // The same image in another version is the same problem.
    let key = image
        .strip_suffix(tag)
        .unwrap_or(image)
        .trim_end_matches(':');

    let left: Option<Vec<_>> = update
        .as_ref()
        .and_then(Option::as_ref)
        .map(Report::vulnerabilities);
    let (fixed, known): (Vec<_>, Vec<_>) =
        current
            .vulnerabilities()
            .into_iter()
            .partition(|found| match (&update, &left) {
                (None, _) => !found.fixed_version.is_empty(),
                (Some(_), Some(left)) => left.iter().all(|other| other.id != found.id),
                (Some(_), None) => false,
            });

    let newer = update.flatten().map(|update| {
        let image = update.artifact_name.split('@').next().unwrap_or_default();
        name_and_tag(image).1.to_owned()
    });
    let title = match &newer {
        None => format!("{what}: {} with a fix", count(&fixed)),
        Some(newer) if newer == tag => format!("{what} was rebuilt and fixes {}", count(&fixed)),
        Some(newer) => format!("{what}: {newer} fixes {}", count(&fixed)),
    };
    let severity = fixed
        .first()
        .map_or(Severity::Info, |worst| worst.severity.severity());
    let without = format!("{what}: {}{WITHOUT_FIX}", count(&known));
    let about = current.about();
    Ok(vec![
        event(
            key.to_owned(),
            nature,
            severity,
            title,
            image,
            &about,
            &fixed,
        ),
        event(
            format!("{key}#known"),
            nature,
            Severity::Info,
            without,
            image,
            &about,
            &known,
        ),
    ])
}

/// The end of a long name, which is what tells it from others.
fn short(name: &str) -> String {
    match name.char_indices().rev().nth(MAX_NAME - 1) {
        Some((at, _)) if at > 0 => format!("…{}", &name[at..]),
        _ => name.to_owned(),
    }
}

/// Whether an update takes away what an alert says.
pub fn has_fix(incident: &Incident) -> bool {
    !incident.title.ends_with(WITHOUT_FIX)
}

fn event(
    key: String,
    nature: Nature,
    severity: Severity,
    title: String,
    image: &str,
    about: &[Subject],
    vulnerabilities: &[Vulnerability],
) -> Event {
    if vulnerabilities.is_empty() {
        return Event::resolved(key);
    }
    let mut lines: Vec<_> = vulnerabilities
        .iter()
        .take(NAMED)
        .map(|found| {
            let about = if found.title.is_empty() {
                &found.pkg_name
            } else {
                &found.title
            };
            format!("{} {about}", found.id).trim_end().to_owned()
        })
        .collect();
    if let Some(more @ 1..) = vulnerabilities.len().checked_sub(NAMED) {
        lines.push(format!("and {more} more"));
    }
    let mut details = Details::new(key, nature, severity, title)
        .summary(lines.join("\n"))
        .service(image);
    for found in vulnerabilities.iter().take(3) {
        details = details.link(&found.id, &found.url);
    }
    details.about = about.to_vec();
    // The worst first, in case there are too many.
    for found in vulnerabilities {
        details = details.about(SubjectKind::Advisory, &found.id);
    }
    Event::Firing(details.clamp())
}

/// "2 critical and 5 high vulnerabilities".
fn count(vulnerabilities: &[Vulnerability]) -> String {
    let counts: Vec<_> = Level::WORST_FIRST
        .into_iter()
        .filter_map(|(level, name)| {
            let count = vulnerabilities
                .iter()
                .filter(|found| found.severity == level)
                .count();
            (count > 0).then(|| format!("{count} {name}"))
        })
        .collect();
    let noun = if vulnerabilities.len() == 1 {
        "vulnerability"
    } else {
        "vulnerabilities"
    };
    match counts.split_last() {
        Some((last, [])) => format!("{last} {noun}"),
        Some((last, rest)) => format!("{} and {last} {noun}", rest.join(", ")),
        None => format!("0 {noun}"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// (id, severity, version with the fix)
    fn report(image: &str, found: &[(&str, &str, &str)]) -> Value {
        let found: Vec<_> = found
            .iter()
            .map(|(id, severity, fixed)| {
                json!({"VulnerabilityID": id, "PkgName": "lib", "Severity": severity,
                       "FixedVersion": fixed, "Title": "lib: overflow",
                       "PrimaryURL": format!("https://example.com/{id}")})
            })
            .collect();
        json!({"SchemaVersion": 2, "ArtifactName": image, "ArtifactType": "container_image",
               "Results": [{"Target": "os"}, {"Target": "app", "Vulnerabilities": found}]})
    }

    fn told(body: &Value) -> [Event; 2] {
        parse(body.to_string().as_bytes(), None)
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn firing(event: &Event) -> &Details {
        let Event::Firing(details) = event else {
            panic!("{event:?}")
        };
        details
    }

    #[test]
    fn what_is_null_is_as_if_it_was_not_there() {
        for changes in [
            json!({"ArtifactType": null, "Metadata": null}),
            json!({"Metadata": {"ImageConfig": null}}),
            json!({"Metadata": {"ImageConfig": {"config": null}}}),
        ] {
            let mut body = report("acme/shop:2.4.1", &[("CVE-1", "HIGH", "2")]);
            for (name, value) in changes.as_object().unwrap() {
                body[name] = value.clone();
            }
            let events = parse(body.to_string().as_bytes(), None).unwrap();
            let about = events.iter().find_map(|event| match event {
                Event::Firing(details) => Some(&details.about),
                _ => None,
            });
            assert_eq!(about.unwrap()[0].kind, SubjectKind::Image, "{changes}");
        }
    }

    #[test]
    fn tells_what_an_update_fixes() {
        let current = report(
            "acme/shop:2.4.1@sha256:abc",
            &[
                ("CVE-1", "HIGH", "2"),
                ("CVE-2", "CRITICAL", ""),
                ("CVE-3", "HIGH", "2"),
            ],
        );
        // The library of CVE-3 has a fix, but the update does not have it.
        let update = report(
            "acme/shop:2.5.0",
            &[("CVE-3", "HIGH", "2"), ("CVE-4", "HIGH", "")],
        );
        let [fixed, known] = told(&json!({"current": current, "update": update}));
        let fixed = firing(&fixed);
        assert_eq!(
            fixed.title,
            "acme/shop 2.4.1: 2.5.0 fixes 1 critical and 1 high vulnerabilities"
        );
        assert_eq!(fixed.summary, "CVE-2 lib: overflow\nCVE-1 lib: overflow");
        assert_eq!(
            (fixed.key.as_str(), fixed.severity),
            ("acme/shop", Severity::Critical)
        );
        assert_eq!(fixed.nature, Nature::Vulnerability);
        assert_eq!(fixed.links.len(), 2);
        let known = firing(&known);
        assert_eq!(
            known.title,
            "acme/shop 2.4.1: 1 high vulnerability without a fix yet"
        );
        assert_eq!(
            (known.key.as_str(), known.severity),
            ("acme/shop#known", Severity::Info)
        );
    }

    #[test]
    fn an_update_that_fixes_nothing_is_not_an_alert() {
        let image = report(
            "registry.example.com:5000/shop:1.0.0",
            &[("CVE-1", "CRITICAL", "2")],
        );
        for update in [image.clone(), Value::Null] {
            let [fixed, known] = told(&json!({"current": image, "update": update}));
            assert_eq!(fixed, Event::resolved("registry.example.com:5000/shop"));
            assert_eq!(firing(&known).severity, Severity::Info);
        }
    }

    #[test]
    fn it_ends_with_the_update() {
        let [fixed, known] = told(&json!({"ArtifactName": "nginx:1.30.9"}));
        assert_eq!(fixed, Event::resolved("nginx"));
        assert_eq!(known, Event::resolved("nginx#known"));
    }

    #[test]
    fn a_report_alone_goes_by_the_fixed_version() {
        let [fixed, known] = told(&report(
            "nginx:1.30.9",
            &[("CVE-1", "HIGH", "2"), ("CVE-2", "LOW", "")],
        ));
        assert_eq!(
            firing(&fixed).title,
            "nginx 1.30.9: 1 high vulnerability with a fix"
        );
        assert_eq!(firing(&fixed).severity, Severity::Warning);
        assert_eq!(
            firing(&known).title,
            "nginx 1.30.9: 1 low vulnerability without a fix yet"
        );
    }

    #[test]
    fn says_when_it_is_a_rebuild() {
        let current = report("nginx:1.30.9", &[("CVE-1", "HIGH", "2")]);
        let update = report("nginx:1.30.9@sha256:new", &[]);
        let [fixed, _] = told(&json!({"current": current, "update": update}));
        assert_eq!(
            firing(&fixed).title,
            "nginx 1.30.9 was rebuilt and fixes 1 high vulnerability"
        );
    }

    #[test]
    fn counts_each_one_once_and_names_the_first() {
        let found: Vec<_> = (0..12).map(|n| format!("CVE-{n}")).collect();
        let mut all: Vec<_> = found.iter().map(|id| (id.as_str(), "HIGH", "2")).collect();
        all.extend(all.clone());
        let [fixed, _] = told(&report("shop:2.4.1", &all));
        let fixed = firing(&fixed);
        assert_eq!(
            fixed.title,
            "shop 2.4.1: 12 high vulnerabilities with a fix"
        );
        assert!(fixed.summary.ends_with("\nand 2 more"), "{}", fixed.summary);
    }

    #[test]
    fn refuses_what_is_not_a_report() {
        for body in ["{}", "[]", r#"{"current": {}}"#] {
            assert_eq!(
                parse(body.as_bytes(), None),
                Err(SourceError::Malformed(
                    "not a JSON report of Trivy".to_owned()
                ))
            );
        }
    }
}
