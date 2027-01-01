//! What the pages read. It changes nothing.

use std::sync::Arc;

use alertfold_sdk::{Nature, Severity};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::{
    actions::MAX_BULK_IDS,
    app::App,
    channels::telegram::onboarding::{self, Links},
    incident::{Change, Incident, Related, Silence, Span, Status},
    jobs, modules,
    settings::{Place, SourceKind},
    store::{CopyState, Filter, Page, Sort, SortBy, StoreError, Tally},
};

const MAX_INCIDENTS: u32 = 500;
/// In characters. A list has one line for it, or two.
const MAX_ROW_SUMMARY: usize = 300;
const MAX_SPANS: u32 = 5_000;
const MAX_DAYS: u32 = 366;

/// How everything is, whatever the filter.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Overview {
    tallies: Vec<Tally>,
    sources: Vec<SourceState>,
    destinations: Vec<DestinationState>,
    retention_days: u32,
    /// Whether some source says how the websites are.
    websites: bool,
    /// Where the servers are, as in the configuration.
    places: Vec<Place>,
    /// The pages say that nothing is real.
    demo: bool,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct SourceState {
    name: String,
    #[cfg_attr(test, ts(type = "string | null"))]
    last_event_at: Option<Timestamp>,
    /// None if it is no longer in the configuration.
    kind: Option<SourceKind>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct DestinationState {
    name: String,
    #[cfg_attr(test, ts(type = "number"))]
    waiting: i64,
    error: Option<String>,
    /// Whoever opens one gets the alerts. Only if the web has a password.
    links: Option<Links>,
}

/// An alert in a list, without what only its own page shows.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct AlertRow {
    #[cfg_attr(test, ts(type = "number"))]
    id: i64,
    source: String,
    status: Status,
    nature: Nature,
    severity: Severity,
    title: String,
    /// Only how it begins.
    summary: String,
    service: Option<String>,
    #[cfg_attr(test, ts(type = "number"))]
    count: i64,
    #[cfg_attr(test, ts(type = "string"))]
    first_seen: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    last_seen: Timestamp,
    #[cfg_attr(test, ts(type = "string | null"))]
    resolved_at: Option<Timestamp>,
    returned_as: Option<Severity>,
    acknowledged_by: Option<String>,
    silenced: Option<Silence>,
}

impl From<Incident> for AlertRow {
    fn from(incident: Incident) -> Self {
        let mut summary = incident.summary;
        if let Some((end, _)) = summary.char_indices().nth(MAX_ROW_SUMMARY) {
            summary.truncate(end);
        }
        Self {
            id: incident.id,
            source: incident.source,
            status: incident.status,
            nature: incident.nature,
            severity: incident.severity,
            title: incident.title,
            summary,
            service: incident.service,
            count: incident.count,
            first_seen: incident.first_seen,
            last_seen: incident.last_seen,
            resolved_at: incident.resolved_at,
            returned_as: incident.returned_as,
            acknowledged_by: incident.acknowledged_by,
            silenced: incident.silenced,
        }
    }
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct IncidentPage {
    incident: Incident,
    /// Without what happened before Alertfold kept it.
    changes: Vec<Change>,
    /// What each copy of its source says, while it is open. None if they have no names.
    copies: Vec<CopyState>,
    related: Related,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct History {
    #[cfg_attr(test, ts(type = "string"))]
    from: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    to: Timestamp,
    spans: Vec<Span>,
    /// There were too many, and the oldest are not here.
    truncated: bool,
}

#[derive(Deserialize)]
pub struct IncidentsQuery {
    open: bool,
    limit: Option<u32>,
    #[serde(default)]
    skip: u32,
    sort: Option<SortBy>,
    #[serde(default)]
    descending: bool,
    /// Only what a list shows of each one.
    #[serde(default)]
    rows: bool,
    #[serde(default)]
    selection: bool,
    server: Option<String>,
    software: Option<String>,
    app: Option<String>,
    status: Option<Status>,
    nature: Option<Nature>,
    severity: Option<Severity>,
    source: Option<String>,
    acknowledged: Option<bool>,
    silenced: Option<bool>,
    /// Without the sources that have a page of their own.
    #[serde(default)]
    general: bool,
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    days: u32,
    server: Option<String>,
    software: Option<String>,
    app: Option<String>,
    status: Option<Status>,
    nature: Option<Nature>,
    severity: Option<Severity>,
    source: Option<String>,
    acknowledged: Option<bool>,
    silenced: Option<bool>,
    /// Without the sources that have a page of their own.
    #[serde(default)]
    general: bool,
}

pub async fn overview(State(app): State<Arc<App>>) -> Response {
    answer(read_overview(&app).await.map(Some))
}

pub async fn alert_tallies(State(app): State<Arc<App>>) -> Response {
    answer(app.store.alert_tallies().await.map(Some))
}

pub async fn incidents(
    State(app): State<Arc<App>>,
    Query(query): Query<IncidentsQuery>,
) -> Response {
    let filter = Filter {
        server: query.server,
        software: query.software,
        app: query.app,
        status: query.status,
        nature: query.nature,
        severity: query.severity,
        source: query.source,
        acknowledged: query.acknowledged,
        silenced: query.silenced,
        except: except(&app, query.general),
    };
    if query.selection {
        if !query.open {
            return StatusCode::BAD_REQUEST.into_response();
        }
        // Fetch one extra ID to detect overflow without returning a partial selection.
        return selection_response(app.store.selection(filter, MAX_BULK_IDS + 1).await);
    }
    let limit = query.limit.unwrap_or(MAX_INCIDENTS).min(MAX_INCIDENTS);
    let descending = query.descending;
    let page = Page {
        sort: query.sort.map(|by| Sort { by, descending }),
        skip: query.skip,
        limit,
    };
    let found = app.store.page(query.open, filter, page).await;
    if query.rows {
        let rows = |found: Vec<_>| found.into_iter().map(AlertRow::from).collect::<Vec<_>>();
        return answer(found.map(|found| Some(rows(found))));
    }
    answer(found.map(Some))
}

fn selection_response(ids: Result<Vec<i64>, StoreError>) -> Response {
    match ids {
        Ok(ids) if ids.len() > MAX_BULK_IDS as usize => {
            StatusCode::PAYLOAD_TOO_LARGE.into_response()
        }
        result => answer(result.map(Some)),
    }
}

pub async fn incident(State(app): State<Arc<App>>, Path(id): Path<i64>) -> Response {
    let read = async {
        let Some(incident) = app.store.incident(id).await? else {
            return Ok(None);
        };
        let changes = app.store.changes(id).await?;
        let copies = app.store.copies(id).await?;
        let related = app.store.related(id).await?;
        Ok(Some(IncidentPage {
            incident,
            changes,
            copies,
            related,
        }))
    };
    answer(read.await)
}

pub async fn history(State(app): State<Arc<App>>, Query(query): Query<HistoryQuery>) -> Response {
    let to = Timestamp::now();
    let from = before(to, query.days);
    let filter = Filter {
        server: query.server,
        software: query.software,
        app: query.app,
        status: query.status,
        nature: query.nature,
        severity: query.severity,
        source: query.source,
        acknowledged: query.acknowledged,
        silenced: query.silenced,
        except: except(&app, query.general),
    };
    let spans = app.store.spans(from, filter, MAX_SPANS + 1).await;
    answer(spans.map(|mut spans| {
        let truncated = spans.len() > MAX_SPANS as usize;
        spans.truncate(MAX_SPANS as usize);
        Some(History {
            from,
            to,
            spans,
            truncated,
        })
    }))
}

fn except(app: &App, general: bool) -> Vec<String> {
    if general {
        modules::sources(&app.settings)
    } else {
        Vec::new()
    }
}

/// Some days before, one at least.
pub fn before(now: Timestamp, days: u32) -> Timestamp {
    let hours = i64::from(days.clamp(1, MAX_DAYS)) * 24;
    now.checked_sub(SignedDuration::from_hours(hours))
        .unwrap_or(Timestamp::MIN)
}

async fn read_overview(app: &App) -> Result<Overview, StoreError> {
    let tallies = app.store.tallies().await?;
    // Those of the configuration, and those that were in it.
    let mut names: Vec<&str> = app.settings.sources.iter().map(|s| &*s.name).collect();
    for tally in &tallies {
        if !names.contains(&&*tally.source) {
            names.push(&tally.source);
        }
    }
    let mut sources = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        let source = app.settings.sources.get(index);
        sources.push(SourceState {
            name: name.to_owned(),
            last_event_at: match source {
                Some(source) if source.kind == SourceKind::Jobs => {
                    jobs::last_report(&*app.store, source).await?
                }
                _ => app.store.last_event(name).await?,
            },
            kind: source.map(|source| source.kind),
        });
    }
    let mut destinations = Vec::new();
    for (destination, channel) in app.settings.destinations.iter().zip(&app.channels) {
        let health = app.store.health(&destination.name).await?;
        let links = if app.access.password.is_none() {
            None
        } else {
            onboarding::links(&*app.store, &destination.name).await?
        };
        destinations.push(DestinationState {
            name: destination.name.clone(),
            waiting: health.waiting,
            error: health.last_error.or_else(|| channel.problem()),
            links,
        });
    }
    Ok(Overview {
        tallies,
        sources,
        destinations,
        retention_days: app.settings.retention_days,
        websites: modules::websites::is_shown(app),
        places: app.settings.places.clone(),
        demo: app.settings.demo,
    })
}

pub fn answer<T: Serialize>(read: Result<Option<T>, StoreError>) -> Response {
    let headers = [(header::CACHE_CONTROL, "no-store")];
    match read {
        Ok(Some(value)) => (headers, Json(value)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            error!(%error, "cannot read for the pages");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::{Link, Subject, SubjectKind};
    use ts_rs::{Config, TS};

    use super::*;
    use crate::actions::Act;
    use crate::incident::{ChangeKind, Relative, Relatives};
    use crate::playground;

    #[test]
    fn selections_are_complete_or_rejected() {
        let limit = MAX_BULK_IDS as usize;
        assert_eq!(
            selection_response(Ok(vec![1; limit])).status(),
            StatusCode::OK
        );
        assert_eq!(
            selection_response(Ok(vec![1; limit + 1])).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn a_row_has_only_how_the_message_begins() {
        let of = |summary: String| {
            let example = Incident::example(Nature::Task, Severity::Info);
            AlertRow::from(Incident { summary, ..example }).summary
        };
        assert_eq!(of("ñ".repeat(900)), "ñ".repeat(MAX_ROW_SUMMARY));
        assert_eq!(of("short".into()), "short");
    }

    /// The pages are checked against these types, so they cannot be old.
    #[test]
    fn the_types_of_the_pages_are_up_to_date() {
        let config = Config::default();
        let types = [
            Nature::decl(&config),
            Severity::decl(&config),
            Status::decl(&config),
            Link::decl(&config),
            SubjectKind::decl(&config),
            Subject::decl(&config),
            Silence::decl(&config),
            Incident::decl(&config),
            AlertRow::decl(&config),
            ChangeKind::decl(&config),
            Change::decl(&config),
            Relative::decl(&config),
            Relatives::decl(&config),
            Related::decl(&config),
            CopyState::decl(&config),
            IncidentPage::decl(&config),
            Span::decl(&config),
            History::decl(&config),
            Tally::decl(&config),
            crate::store::AlertTally::decl(&config),
            Links::decl(&config),
            SourceKind::decl(&config),
            SourceState::decl(&config),
            DestinationState::decl(&config),
            Place::decl(&config),
            Overview::decl(&config),
            Act::decl(&config),
        ]
        .into_iter()
        .chain(modules::software::types(&config))
        .chain(modules::attacks::types(&config))
        .chain(modules::websites::types(&config))
        .chain(modules::crowdsec::health::types(&config))
        .chain(playground::types(&config));
        let mut text = "// Made from the Rust types. To make it again:\n\
                        // UPDATE_TYPES=1 cargo test -p alertfold types_of_the_pages\n"
            .to_owned();
        for decl in types {
            text.push_str(&format!("\nexport {decl}\n"));
        }
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/src/lib/types.ts");
        if std::env::var_os("UPDATE_TYPES").is_some() {
            std::fs::write(path, &text).unwrap();
        }
        let kept = std::fs::read_to_string(path).unwrap_or_default();
        assert!(kept == text, "run this test with UPDATE_TYPES=1");
    }
}
