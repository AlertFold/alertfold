//! What the page to try messages asks for. It keeps nothing: what is written there
//! goes to the configuration by hand.

use std::{
    collections::BTreeMap,
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use alertfold_sdk::{Details, Event, Link, Nature, Severity, Subject};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tracing::{error, info};

use crate::{
    app::App,
    channels::{
        Channel, Given,
        template::{self, Drawn, Format, Templates},
    },
    incident::{Incident, Silence, Status},
    web,
};

/// Whoever sees the page can press the button.
const BETWEEN_TESTS: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Try {
    destination: String,
    /// A real alert, instead of an example of this nature and severity.
    #[cfg_attr(test, ts(type = "number | null"))]
    incident: Option<i64>,
    nature: Nature,
    severity: Severity,
    status: Status,
    /// Without it, the one of the configuration.
    template: Option<String>,
    /// The same, for a channel that has it apart.
    subject: Option<String>,
    #[serde(default)]
    values: Values,
}

/// What somebody wrote over the values of the alert. The rest stay as they are.
/// Empty is as if the alert did not have it.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS), ts(optional_fields))]
struct Values {
    title: Option<String>,
    summary: Option<String>,
    service: Option<String>,
    source: Option<String>,
    labels: Option<BTreeMap<String, String>>,
    links: Option<Vec<Link>>,
    about: Option<Vec<Subject>>,
    #[cfg_attr(test, ts(optional, type = "number"))]
    count: Option<i64>,
    #[cfg_attr(test, ts(optional, type = "number"))]
    episode: Option<i64>,
    // Text, to be able to say which one is wrong.
    recurring_since: Option<String>,
    first_seen: Option<String>,
    last_seen: Option<String>,
    resolved_at: Option<String>,
    acknowledged_by: Option<String>,
    silenced_by: Option<String>,
    silenced_until: Option<String>,
}

impl Try {
    fn given(&self) -> Given<'_> {
        Given {
            template: self.template.as_deref(),
            subject: self.subject.as_deref(),
        }
    }
}

impl Values {
    fn write(self, incident: &mut Incident) -> Result<(), String> {
        // With the limits of a real one, but only for what is written here.
        let mut details = Details::new("x", incident.nature, incident.severity, "x");
        if let Some(title) = self.title {
            details.title.clone_from(&title);
            incident.title = title;
        }
        if let Some(summary) = self.summary {
            details.summary.clone_from(&summary);
            incident.summary = summary;
        }
        if let Some(service) = self.service {
            details.service = Some(service.clone());
            incident.service = some(service);
        }
        if let Some(labels) = self.labels {
            details.labels.clone_from(&labels);
            incident.labels = labels;
        }
        if let Some(links) = self.links {
            details.links.clone_from(&links);
            incident.links = links;
        }
        if let Some(about) = self.about {
            details.about.clone_from(&about);
            incident.about = about;
        }
        Event::Notice(details)
            .validate()
            .map_err(|error| error.to_string())?;

        if let Some(source) = self.source {
            incident.source = source;
        }
        if let Some(count) = self.count {
            incident.count = count;
        }
        if let Some(episode) = self.episode {
            incident.episode = episode;
        }
        if let Some(text) = self.recurring_since {
            incident.recurring_since = time("recurring_since", &text)?;
        }
        if let Some(text) = self.first_seen {
            incident.first_seen = time("first_seen", &text)?;
        }
        if let Some(text) = self.last_seen {
            incident.last_seen = time("last_seen", &text)?;
        }
        if incident.status == Status::Resolved {
            incident.resolved_at = Some(match self.resolved_at {
                Some(text) => time("resolved_at", &text)?,
                None => incident.resolved_at.unwrap_or(incident.last_seen),
            });
        }
        if let Some(who) = self.acknowledged_by {
            incident.acknowledged_by = some(who);
        }
        if let Some(by) = self.silenced_by {
            incident.silenced = some(by).map(|by| Silence {
                by,
                until: incident.silenced.take().and_then(|before| before.until),
            });
        }
        if let (Some(text), Some(silence)) = (self.silenced_until, &mut incident.silenced) {
            silence.until = some(text)
                .map(|text| time("silenced.until", &text))
                .transpose()?;
        }
        Ok(())
    }
}

fn some(text: String) -> Option<String> {
    (!text.trim().is_empty()).then_some(text)
}

fn time(name: &str, text: &str) -> Result<Timestamp, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{name} is not a time such as 2030-01-31T08:30:00Z"))
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Preview {
    message: Written,
    /// If the channel has it apart.
    subject: Option<Written>,
    /// The table of the channel in the configuration.
    table: &'static str,
    format: Format,
    /// Whether the first line is the title.
    titled: bool,
    /// The formats that its messages can have.
    tags: &'static [&'static str],
    nature: Nature,
    /// What each variable is worth.
    #[cfg_attr(test, ts(as = "template::Variables<'static>"))]
    values: serde_json::Value,
}

/// A template, and what it makes.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Written {
    template: String,
    /// What to write in the configuration.
    config: String,
    /// The first line, if the channel shows it apart. HTML, as `text`.
    title: Option<String>,
    /// HTML, unless the format is JSON: only the tags that the channel takes.
    text: Option<String>,
    error: Option<String>,
}

impl Written {
    fn new(templates: &Templates, incident: &Incident, given: Option<&str>) -> Self {
        let template = given.unwrap_or_else(|| templates.source(incident.nature));
        let (drawn, error) = match templates.preview(incident, Some(template)) {
            Ok(drawn) => (Some(drawn), None),
            Err(error) => (None, Some(error)),
        };
        let (title, text) = drawn.map(|Drawn { title, text, .. }| (title, text)).unzip();
        Self {
            template: template.to_owned(),
            config: quote(template),
            title: title.filter(|title| !title.is_empty()),
            text,
            error,
        }
    }
}

pub async fn preview(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(mut given): Json<Try>,
) -> Response {
    let (channel, incident) = match prepare(&app, &headers, &mut given).await {
        Ok(both) => both,
        Err(refusal) => return refusal,
    };
    let Some(templates) = channel.templates() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let dialect = templates.dialect();
    let given = given.given();
    let subjects = channel.subjects();
    Json(Preview {
        message: Written::new(templates, &incident, given.template),
        subject: subjects.map(|own| Written::new(own, &incident, given.subject)),
        table: dialect.table,
        format: dialect.format,
        titled: dialect.titled,
        tags: dialect.rules.tags,
        nature: incident.nature,
        values: template::values(&incident),
    })
    .into_response()
}

pub async fn send(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(mut given): Json<Try>,
) -> Response {
    let (channel, incident) = match prepare(&app, &headers, &mut given).await {
        Ok(both) => both,
        Err(refusal) => return refusal,
    };
    {
        let mut last = app.last_test.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|last| last.elapsed() < BETWEEN_TESTS) {
            return (StatusCode::TOO_MANY_REQUESTS, "wait a moment").into_response();
        }
        *last = Some(Instant::now());
    }
    match channel.send_test(&incident, given.given()).await {
        Ok(()) => {
            info!(destination = given.destination, "sent a test");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => (StatusCode::BAD_GATEWAY, error.to_string()).into_response(),
    }
}

async fn prepare(
    app: &App,
    headers: &HeaderMap,
    given: &mut Try,
) -> Result<(Arc<dyn Channel>, Incident), Response> {
    if web::is_from_another_site(headers) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    let missing = |what: &'static str| (StatusCode::NOT_FOUND, what).into_response();
    let channel = app
        .settings
        .destinations
        .iter()
        .position(|destination| destination.name == given.destination)
        .and_then(|index| app.channels.get(index))
        .ok_or_else(|| missing("there is no such destination"))?;
    let mut incident = match given.incident {
        None => Incident::example(given.nature, given.severity),
        Some(id) => match app.store.incident(id).await {
            Ok(Some(incident)) => incident,
            Ok(None) => return Err(missing("that alert is no longer kept")),
            Err(error) => {
                error!(%error, "cannot read an alert");
                return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
        },
    };
    incident.link_to_page(app.settings.page.as_deref());
    if incident.links.is_empty() && given.incident.is_none() {
        // To see what links look like.
        incident.links.push(Link {
            title: "Example link".to_owned(),
            url: "https://example.com".to_owned(),
        });
    }
    incident.status = given.status;
    if given.status != Status::Resolved {
        incident.returned_as = None;
    }
    incident.resolved_at = match given.status {
        Status::Resolved => incident.resolved_at,
        Status::Open | Status::Notice => None,
    };
    std::mem::take(&mut given.values)
        .write(&mut incident)
        .map_err(|error| (StatusCode::UNPROCESSABLE_ENTITY, error).into_response())?;
    Ok((Arc::clone(channel), incident))
}

/// As a TOML string, in several lines if it can be.
fn quote(template: &str) -> String {
    let odd = |c: char| c.is_control() && c != '\n' && c != '\t';
    if template.contains("'''") || template.ends_with('\'') || template.contains(odd) {
        toml::Value::from(template).to_string()
    } else {
        format!("'''\n{template}'''")
    }
}

/// For the pages.
#[cfg(test)]
pub fn types(config: &ts_rs::Config) -> [String; 6] {
    use ts_rs::TS;
    [
        template::Variables::decl(config),
        Values::decl(config),
        Try::decl(config),
        Format::decl(config),
        Written::decl(config),
        Preview::decl(config),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variable_can_be_seen_and_added() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../web/src/components/playground-values.tsx"
        );
        let page = std::fs::read_to_string(path).unwrap();
        for name in template::VARIABLES {
            // In a row of its own, or in the list of those that are worked out.
            let shown = page.contains(&format!("{{ name: '{name}',"))
                || page.contains(&format!("\n    name: '{name}',"))
                || page.contains(&format!("\n  '{name}',\n"));
            assert!(shown, "{name}");
        }
    }

    #[test]
    fn what_is_copied_means_the_same() {
        for template in [
            "{{ title }}\n<b>{{ summary }}</b>",
            "\n\\ \"both\" 'kinds'",
            "a ''' b",
            "it's",
            "\r\n\u{7}",
            "",
        ] {
            let table: toml::Table =
                toml::from_str(&format!("template = {}", quote(template))).unwrap();
            assert_eq!(table["template"].as_str(), Some(template));
        }
    }
}
