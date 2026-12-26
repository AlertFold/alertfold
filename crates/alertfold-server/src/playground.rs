//! The page to try messages. It keeps nothing: what is written there goes to
//! the configuration by hand.

use std::{
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use alertfold_sdk::{Link, Nature, Severity};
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
    channels::Channel,
    incident::{Incident, Status},
    store::{Filter, StoreError},
    web,
};

/// Real alerts to choose from, open and closed.
const MAX_REAL: u32 = 20;
/// Whoever sees the page can press the button.
const BETWEEN_TESTS: Duration = Duration::from_secs(2);

/// Its script is the only one there is, and only talks to Alertfold.
const POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; \
                      connect-src 'self'; form-action 'none'; base-uri 'none'; \
                      frame-ancestors 'none'";

#[derive(Template)]
#[template(path = "playground.html")]
struct Page<'a> {
    destinations: Vec<&'a str>,
    natures: Vec<(&'static str, &'static str)>,
    real: Vec<Incident>,
    variables: &'static [&'static str],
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
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../templates/playground.js"),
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
        variables: &crate::channels::telegram::template::VARIABLES,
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
}

pub async fn preview(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(given): Json<Try>,
) -> Response {
    let (channel, incident) = match prepare(&app, &headers, &given).await {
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
    })
    .into_response()
}

pub async fn send(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(given): Json<Try>,
) -> Response {
    let (channel, incident) = match prepare(&app, &headers, &given).await {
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
    given: &Try,
) -> Result<(Arc<dyn Channel>, Incident), Response> {
    // Another website open in the same browser cannot use this one. The JSON
    // already stops it; this is for proxies that answer to everybody.
    let from = headers
        .get("sec-fetch-site")
        .and_then(|from| from.to_str().ok());
    if from.is_some_and(|from| from != "same-origin") {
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
    incident.resolved_at = match given.status {
        Status::Resolved => incident.resolved_at.or(Some(incident.last_seen)),
        Status::Open | Status::Notice => None,
    };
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
            "vpn",
            "Many failed sign-ins",
            "120 in 5 minutes from one address",
        ),
        Nature::Vulnerability => ("web", "CVE-2099-0001 in openssl", "Fixed in 3.0.99"),
        Nature::Update => ("postgres", "postgres 99.1 is out", "You have 99.0"),
        Nature::Task => (
            "backup",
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
        count: 3,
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
