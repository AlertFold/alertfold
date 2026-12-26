//! The page that shows what is going on. It only reads.

use std::sync::Arc;

use alertfold_sdk::{Nature, Severity};
use askama::Template;
use axum::{
    extract::{Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Deserialize;
use tracing::error;

use crate::{
    app::App,
    channels::telegram::onboarding::{self, Links},
    incident::{Incident, Status, duration},
    store::{Filter, StoreError},
};

const MAX_OPEN: u32 = 500;
const MAX_RECENT: u32 = 100;

#[derive(Deserialize)]
pub struct Params {
    /// Anything unknown is as if it was not there.
    nature: Option<String>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct Page {
    natures: Vec<NatureTile>,
    filtered: bool,
    open_total: usize,
    worst: &'static str,
    open: Vec<Row>,
    recent: Vec<Row>,
    sources: Vec<SourceRow>,
    destinations: Vec<DestinationRow>,
}

struct NatureTile {
    name: &'static str,
    title: &'static str,
    count: usize,
    worst: &'static str,
    selected: bool,
}

struct Row {
    incident: Incident,
    nature: &'static str,
    /// The CSS class: the severity, or "resolved".
    tone: &'static str,
    when: String,
    exact: String,
    lasted: Option<String>,
}

struct SourceRow {
    name: String,
    last: Option<String>,
}

struct DestinationRow {
    name: String,
    waiting: i64,
    error: Option<String>,
    /// Whoever opens one gets the alerts.
    links: Option<Links>,
}

pub async fn index(State(app): State<Arc<App>>, Query(params): Query<Params>) -> Response {
    let nature = params.nature.and_then(|nature| nature.parse().ok());
    let html = match page(&app, nature).await {
        Ok(page) => page.render().map_err(|e| e.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match html {
        Ok(html) => ([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response(),
        Err(error) => {
            error!(error, "cannot show the page");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../templates/style.css"),
    )
}

async fn page(app: &App, nature: Option<Nature>) -> Result<Page, StoreError> {
    let now = Timestamp::now();
    let filter = |open, nature| Filter {
        open,
        nature,
        min_severity: None,
    };
    let open = app.store.incidents(filter(true, None), MAX_OPEN).await?;
    let recent = app
        .store
        .incidents(filter(false, nature), MAX_RECENT)
        .await?;

    let natures = Nature::ALL
        .iter()
        .map(|&each| {
            let of_this = || open.iter().filter(move |incident| incident.nature == each);
            NatureTile {
                name: each.as_str(),
                title: title(each),
                count: of_this().count(),
                worst: worst(of_this()),
                selected: nature == Some(each),
            }
        })
        .collect();

    let mut sources = Vec::new();
    for source in &app.settings.sources {
        let last = app.store.last_event(&source.name).await?;
        sources.push(SourceRow {
            name: source.name.clone(),
            last: last.map(|at| ago(at, now)),
        });
    }
    let mut destinations = Vec::new();
    for (destination, channel) in app.settings.destinations.iter().zip(&app.channels) {
        let health = app.store.health(&destination.name).await?;
        let links = if app.access.password.is_none() {
            None
        } else {
            onboarding::links(&app.store, &destination.name).await?
        };
        destinations.push(DestinationRow {
            name: destination.name.clone(),
            waiting: health.waiting,
            error: health.last_error.or_else(|| channel.problem()),
            links,
        });
    }

    Ok(Page {
        natures,
        filtered: nature.is_some(),
        open_total: open.len(),
        worst: worst(open.iter()),
        open: open
            .into_iter()
            .filter(|incident| nature.is_none_or(|nature| incident.nature == nature))
            .map(|incident| row(incident, now))
            .collect(),
        recent: recent
            .into_iter()
            .map(|incident| row(incident, now))
            .collect(),
        sources,
        destinations,
    })
}

fn row(incident: Incident, now: Timestamp) -> Row {
    let at = if incident.status == Status::Open {
        incident.first_seen
    } else {
        incident.last_seen
    };
    Row {
        nature: title(incident.nature),
        tone: match incident.status {
            Status::Resolved => "resolved",
            Status::Open | Status::Notice => incident.severity.as_str(),
        },
        when: ago(at, now),
        exact: at.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
        lasted: incident.duration(),
        incident,
    }
}

fn worst<'a>(incidents: impl Iterator<Item = &'a Incident>) -> &'static str {
    incidents
        .map(|incident| incident.severity)
        .max()
        .map_or("none", Severity::as_str)
}

pub fn title(nature: Nature) -> &'static str {
    match nature {
        Nature::Outage => "Outages",
        Nature::Degradation => "Degradation",
        Nature::Security => "Security",
        Nature::Vulnerability => "Vulnerabilities",
        Nature::Update => "Updates",
        Nature::Task => "Tasks",
    }
}

fn ago(at: Timestamp, now: Timestamp) -> String {
    format!("{} ago", duration(now.as_second() - at.as_second()))
}
