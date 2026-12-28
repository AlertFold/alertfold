//! The page to try messages. It keeps nothing: what is written there goes to
//! the configuration by hand.

use std::{
    collections::BTreeMap,
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use alertfold_sdk::{Details, Event, Link, Nature, Severity, Subject, SubjectKind};
use askama::Template;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use tracing::{error, info};

use crate::{
    app::App,
    channels::{Channel, telegram::template},
    incident::{Incident, Silence, Status},
    modules,
    store::{Filter, StoreError},
    web,
};

/// Real alerts to choose from, open and closed.
const MAX_REAL: u32 = 20;
/// Whoever sees the page can press the button.
const BETWEEN_TESTS: Duration = Duration::from_secs(2);

/// Its scripts are Alertfold's own, and only talk to it.
const POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; \
                      font-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; \
                      frame-ancestors 'none'";

#[derive(Template)]
#[template(path = "playground.html")]
struct Page<'a> {
    destinations: Vec<&'a str>,
    natures: Vec<(&'static str, &'static str)>,
    real: Vec<Incident>,
    crowdsec: bool,
    demo: bool,
}

pub async fn index(State(app): State<Arc<App>>) -> Response {
    let html = match page(&app).await {
        Ok(page) => page.render().map_err(|e| e.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match html {
        Ok(html) => {
            let headers = [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_SECURITY_POLICY, POLICY),
            ];
            (headers, Html(html)).into_response()
        }
        Err(error) => {
            error!(error, "cannot show the playground");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn script() -> impl IntoResponse {
    javascript(include_str!("../templates/playground.js"))
}

/// Of all the pages, and not only of this one.
pub async fn theme() -> impl IntoResponse {
    javascript(include_str!("../templates/theme.js"))
}

pub async fn editor() -> impl IntoResponse {
    javascript(include_str!("../templates/editor.js"))
}

pub async fn markup() -> impl IntoResponse {
    javascript(include_str!("../templates/markup.js"))
}

fn javascript(code: &'static str) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        code,
    )
}

async fn page(app: &App) -> Result<Page<'_>, StoreError> {
    let mut real = Vec::new();
    for open in [true, false] {
        let filter = Filter::default();
        real.extend(app.store.incidents(open, filter, MAX_REAL).await?);
    }
    Ok(Page {
        destinations: app
            .settings
            .destinations
            .iter()
            .map(|destination| destination.name.as_str())
            .collect(),
        natures: Nature::ALL
            .iter()
            .map(|&nature| (nature.as_str(), web::title(nature)))
            .collect(),
        real,
        crowdsec: !modules::sources(&app.settings).is_empty(),
        demo: app.settings.demo,
    })
}

#[derive(Deserialize)]
pub struct Try {
    destination: String,
    /// A real alert, instead of an example of this nature and severity.
    incident: Option<i64>,
    nature: Nature,
    severity: Severity,
    status: Status,
    /// Without it, the one of the configuration.
    template: Option<String>,
    #[serde(default)]
    values: Values,
}

/// What somebody wrote over the values of the alert. The rest stay as they are.
/// Empty is as if the alert did not have it.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Values {
    title: Option<String>,
    summary: Option<String>,
    service: Option<String>,
    source: Option<String>,
    labels: Option<BTreeMap<String, String>>,
    links: Option<Vec<Link>>,
    about: Option<Vec<Subject>>,
    count: Option<i64>,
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
struct Preview {
    /// The one used, if this channel has templates.
    template: Option<String>,
    /// HTML if there is a template: only the tags that Telegram takes.
    text: Option<String>,
    error: Option<String>,
    /// What to write in the configuration.
    config: Option<String>,
    nature: Nature,
    /// What each variable is worth.
    values: serde_json::Value,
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
    let own = channel.template(incident.nature);
    let template = own.map(|own| given.template.unwrap_or_else(|| own.to_owned()));
    let (text, error) = match channel.preview(&incident, template.as_deref()) {
        Ok(text) => (Some(text), None),
        Err(error) => (None, Some(error)),
    };
    Json(Preview {
        config: template.as_deref().map(quote),
        template,
        text,
        error,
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
    match channel
        .send_test(&incident, given.template.as_deref())
        .await
    {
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
        None => example(given.nature, given.severity),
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

fn example(nature: Nature, severity: Severity) -> Incident {
    let (service, title, summary) = match nature {
        Nature::Outage => (
            "shop",
            "Shop is failing",
            "The page answered 502 three times",
        ),
        Nature::Degradation => ("api", "API is slow", "Half of the requests take over 2 s"),
        Nature::Security => (
            "edge-1",
            "Many failed sign-ins",
            "120 in 5 minutes from 198.51.100.23",
        ),
        Nature::Vulnerability => ("shop", "CVE-2099-0001 in openssl", "Fixed in 3.0.99"),
        Nature::Update => ("postgres", "postgres 99.1 is out", "You have 99.0"),
        Nature::Task => (
            "backup-1",
            "Backup failed",
            "The disk is full & nothing was <kept>",
        ),
    };
    let now = Timestamp::now();
    let first_seen = now
        .checked_sub(SignedDuration::from_mins(12))
        .unwrap_or(now);
    Incident {
        id: 0,
        source: "example".to_owned(),
        status: Status::Open,
        nature,
        severity,
        title: title.to_owned(),
        summary: summary.to_owned(),
        service: Some(service.to_owned()),
        labels: [("team".to_owned(), "platform".to_owned())].into(),
        links: Vec::new(),
        about: vec![Subject {
            kind: SubjectKind::Server,
            value: "app-1".to_owned(),
        }],
        count: 3,
        episode: 1,
        reminder: None,
        recurring_since: first_seen,
        returned_as: None,
        first_seen,
        last_seen: now,
        resolved_at: None,
        acknowledged_by: None,
        silenced: None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variable_can_be_seen_and_added() {
        let page = include_str!("../templates/playground.html");
        for name in template::VARIABLES {
            assert!(page.contains(&format!("\"{name}\"")), "{name}");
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
