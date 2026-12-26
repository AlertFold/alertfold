//! The page that shows what is going on. It only reads.

use std::sync::Arc;

use alertfold_sdk::{Nature, Severity};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Deserialize;
use tracing::error;

use crate::{
    app::App,
    channels::telegram::{
        buttons::silenced,
        onboarding::{self, Links},
    },
    incident::{Incident, Status, duration},
    store::{Filter, StoreError, Tally},
};

const MAX_OPEN: u32 = 500;
const MAX_RECENT: u32 = 100;
const POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; \
                      form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

/// What the address asks for. Anything unknown is as if it was not there.
#[derive(Deserialize)]
pub struct Params {
    status: Option<String>,
    nature: Option<String>,
    severity: Option<String>,
    source: Option<String>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct Page {
    facets: Vec<Facet>,
    filtered: bool,
    /// Whatever the filter is.
    open_total: usize,
    worst: &'static str,
    /// Whether the filter leaves room for each of the two lists.
    may_be_open: bool,
    may_be_recent: bool,
    open: Vec<Row>,
    open_count: usize,
    recent: Vec<Group>,
    recent_shown: usize,
    recent_count: usize,
    destinations: Vec<DestinationRow>,
}

#[derive(Template)]
#[template(path = "alert.html")]
struct AlertPage {
    row: Option<Row>,
    retention_days: u32,
}

/// One of the things to filter by.
struct Facet {
    title: &'static str,
    choices: Vec<Choice>,
}

struct Choice {
    label: String,
    /// Where it takes: to choose it or, if it is chosen, to stop.
    href: String,
    selected: bool,
    /// How many there would be, with the rest of the filter as it is.
    count: usize,
    open: usize,
    worst: &'static str,
    note: Option<String>,
}

/// Those of about the same time.
struct Group {
    title: &'static str,
    rows: Vec<Row>,
}

struct Row {
    title: String,
    /// Only if the title does not say it already.
    service: Option<String>,
    incident: Incident,
    nature: &'static str,
    /// The CSS class: the severity, or "resolved".
    tone: &'static str,
    when: String,
    first: String,
    last: String,
    ended: Option<String>,
    silenced: Option<String>,
}

struct DestinationRow {
    name: String,
    waiting: i64,
    error: Option<String>,
    /// Whoever opens one gets the alerts.
    links: Option<Links>,
}

pub async fn index(State(app): State<Arc<App>>, Query(params): Query<Params>) -> Response {
    show(StatusCode::OK, page(&app, params).await)
}

/// One alert, however old it is.
pub async fn alert(State(app): State<Arc<App>>, Path(id): Path<String>) -> Response {
    let found = match id.parse() {
        Ok(id) => app.store.incident(id).await,
        Err(_) => Ok(None),
    };
    let status = match found {
        Ok(None) => StatusCode::NOT_FOUND,
        _ => StatusCode::OK,
    };
    let page = found.map(|incident| AlertPage {
        row: incident.map(|incident| row(incident, Timestamp::now())),
        retention_days: app.settings.retention_days,
    });
    show(status, page)
}

fn show(status: StatusCode, page: Result<impl Template, StoreError>) -> Response {
    let html = match page {
        Ok(page) => page.render().map_err(|e| e.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match html {
        Ok(html) => {
            let headers = [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_SECURITY_POLICY, POLICY),
            ];
            (status, headers, Html(html)).into_response()
        }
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

pub async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../templates/index.js"),
    )
}

async fn page(app: &App, params: Params) -> Result<Page, StoreError> {
    let now = Timestamp::now();
    let tallies = app.store.tallies().await?;
    // Those of the configuration, and those that were in it.
    let mut sources: Vec<&str> = app.settings.sources.iter().map(|s| &*s.name).collect();
    for tally in &tallies {
        if !sources.contains(&&*tally.source) {
            sources.push(&tally.source);
        }
    }
    let filter = Filter {
        status: params
            .status
            .and_then(|text| Status::ALL.iter().copied().find(|s| s.as_str() == text)),
        nature: params.nature.and_then(|text| text.parse().ok()),
        severity: params.severity.and_then(|text| text.parse().ok()),
        source: params.source.filter(|name| sources.contains(&&**name)),
    };

    let mut by_source = Vec::new();
    for &name in &sources {
        let last = app.store.last_event(name).await?;
        let mut choice = choice(&tallies, &filter, name, name.to_owned(), |f| &mut f.source);
        choice.note = Some(last.map_or("nothing yet".to_owned(), |at| ago(at, now)));
        by_source.push(choice);
    }
    let facets = vec![
        Facet {
            title: "Status",
            choices: Status::ALL
                .iter()
                .map(|&s| choice(&tallies, &filter, status_title(s), s, |f| &mut f.status))
                // The label says it already.
                .map(|choice| Choice { open: 0, ..choice })
                .collect(),
        },
        Facet {
            title: "Category",
            choices: Nature::ALL
                .iter()
                .map(|&n| choice(&tallies, &filter, title(n), n, |f| &mut f.nature))
                .collect(),
        },
        Facet {
            title: "Severity",
            choices: Severity::ALL
                .iter()
                .rev()
                .map(|&s| choice(&tallies, &filter, severity_title(s), s, |f| &mut f.severity))
                .collect(),
        },
        Facet {
            title: "Source",
            choices: by_source,
        },
    ];

    let open = app.store.incidents(true, filter.clone(), MAX_OPEN).await?;
    let recent = app
        .store
        .incidents(false, filter.clone(), MAX_RECENT)
        .await?;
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

    let everything = Filter::default();
    let (count, open_count, _) = summary(&tallies, &filter);
    let (_, open_total, worst) = summary(&tallies, &everything);
    Ok(Page {
        facets,
        filtered: !query(&filter).is_empty(),
        open_total,
        worst,
        may_be_open: filter.status.is_none_or(|status| status == Status::Open),
        may_be_recent: filter.status != Some(Status::Open),
        open: open.into_iter().map(|i| row(i, now)).collect(),
        open_count,
        recent_shown: recent.len(),
        recent: groups(recent, now),
        recent_count: count - open_count,
        destinations,
    })
}

/// One value of the field of the filter that `field` gives.
fn choice<T: Clone + PartialEq>(
    tallies: &[Tally],
    filter: &Filter,
    label: &str,
    value: T,
    field: impl Fn(&mut Filter) -> &mut Option<T>,
) -> Choice {
    let mut chosen = filter.clone();
    let before = field(&mut chosen).replace(value.clone());
    let selected = before == Some(value);
    let (count, open, worst) = summary(tallies, &chosen);
    if selected {
        *field(&mut chosen) = None;
    }
    Choice {
        label: label.to_owned(),
        href: format!("/{}", query(&chosen)),
        selected,
        count,
        open,
        worst,
        note: None,
    }
}

/// How many match, how many of them are open, and the worst of these.
fn summary(tallies: &[Tally], filter: &Filter) -> (usize, usize, &'static str) {
    let (mut count, mut open, mut worst) = (0, 0, None);
    for tally in tallies.iter().filter(|tally| {
        filter.status.is_none_or(|status| tally.status == status)
            && filter.nature.is_none_or(|nature| tally.nature == nature)
            && filter.severity.is_none_or(|s| tally.severity == s)
            && filter.source.as_ref().is_none_or(|s| tally.source == *s)
    }) {
        count += tally.count;
        if tally.status == Status::Open {
            open += tally.count;
            worst = worst.max(Some(tally.severity));
        }
    }
    (count, open, worst.map_or("none", Severity::as_str))
}

/// "?nature=task&source=backups", or nothing. No value needs escaping: the names
/// of sources are letters, digits, - and _.
fn query(filter: &Filter) -> String {
    let parts: Vec<_> = [
        ("status", filter.status.map(Status::as_str)),
        ("nature", filter.nature.map(Nature::as_str)),
        ("severity", filter.severity.map(Severity::as_str)),
        ("source", filter.source.as_deref()),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some(format!("{name}={}", value?)))
    .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// By age and not by day: the server does not know the time zone of who reads.
fn groups(recent: Vec<Incident>, now: Timestamp) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for incident in recent {
        let title = match now.as_second() - incident.last_seen.as_second() {
            ..3_600 => "Last hour",
            3_600..86_400 => "Last 24 hours",
            86_400..604_800 => "Last 7 days",
            _ => "Older",
        };
        let row = row(incident, now);
        match groups.last_mut() {
            Some(group) if group.title == title => group.rows.push(row),
            _ => groups.push(Group {
                title,
                rows: vec![row],
            }),
        }
    }
    groups
}

fn row(incident: Incident, now: Timestamp) -> Row {
    let at = if incident.status == Status::Open {
        incident.first_seen
    } else {
        incident.last_seen
    };
    let exact = |at: Timestamp| at.strftime("%Y-%m-%d %H:%M:%S UTC").to_string();
    Row {
        title: short_digests(&incident.title),
        service: incident
            .service
            .as_deref()
            .filter(|service| !incident.title.contains(service))
            .map(short_digests),
        nature: title(incident.nature),
        tone: match incident.status {
            Status::Resolved => "resolved",
            Status::Open | Status::Notice => incident.severity.as_str(),
        },
        when: ago(at, now),
        first: exact(incident.first_seen),
        last: exact(incident.last_seen),
        silenced: incident.silenced.as_ref().map(silenced),
        ended: match (incident.quiet(), incident.duration()) {
            (Some(quiet), _) => Some(format!("Closed: no news of it for {quiet}")),
            (None, duration) => duration.map(|duration| format!("Resolved after {duration}")),
        },
        incident,
    }
}

/// "app@sha256:0123abcd…": nobody reads the other 56 digits.
fn short_digests(text: &str) -> String {
    const MARK: &str = "sha256:";
    let mut short = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(MARK) {
        let (before, digest) = rest.split_at(at + MARK.len());
        let digits = digest.bytes().take_while(u8::is_ascii_hexdigit).count();
        short.push_str(before);
        if digits == 64 {
            short.push_str(&digest[..8]);
            short.push('…');
        } else {
            short.push_str(&digest[..digits]);
        }
        rest = &digest[digits..];
    }
    short + rest
}

fn status_title(status: Status) -> &'static str {
    match status {
        Status::Open => "Open",
        Status::Resolved => "Resolved",
        Status::Notice => "Notices",
    }
}

fn severity_title(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tally(status: Status, nature: Nature, severity: Severity, source: &str) -> Tally {
        Tally {
            status,
            nature,
            severity,
            source: source.to_owned(),
            count: 2,
        }
    }

    #[test]
    fn a_choice_keeps_the_rest_of_the_filter() {
        let tallies = [
            tally(Status::Open, Nature::Outage, Severity::Warning, "gatus"),
            tally(
                Status::Resolved,
                Nature::Outage,
                Severity::Critical,
                "gatus",
            ),
            tally(Status::Notice, Nature::Update, Severity::Info, "diun"),
        ];
        let filter = Filter {
            source: Some("gatus".to_owned()),
            nature: Some(Nature::Outage),
            ..Filter::default()
        };
        let nature = |value| choice(&tallies, &filter, "", value, |f| &mut f.nature);

        let outage = nature(Nature::Outage);
        assert!(outage.selected);
        assert_eq!(outage.href, "/?source=gatus");
        assert_eq!((outage.count, outage.open, outage.worst), (4, 2, "warning"));

        let update = nature(Nature::Update);
        assert!(!update.selected);
        assert_eq!(update.href, "/?nature=update&source=gatus");
        assert_eq!((update.count, update.open, update.worst), (0, 0, "none"));
    }

    #[test]
    fn only_whole_digests_are_cut() {
        let digest = "0123456789abcdef".repeat(4);
        assert_eq!(
            short_digests(&format!("New image a/b:1@sha256:{digest} é")),
            "New image a/b:1@sha256:01234567… é"
        );
        for same in ["sha256:abc", "nothing", "sha256:", ""] {
            assert_eq!(short_digests(same), same);
        }
    }
}
