//! How the websites are, also while nothing is wrong: what each source that checks them
//! says, together, and next to their alerts.

pub mod reader;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use alertfold_sdk::Severity;
use axum::{
    extract::{Path, Query, State},
    response::Response,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use self::reader::{Problem, Reader};
use crate::{
    api,
    app::App,
    checks::{Condition, HOUR, Minutes, Parts, Seen, Totals, hour},
    incident::{Incident, Status},
    store::StoreError,
};

/// How many hours each part of the bars has, and how many there are, for some days.
const BARS: &[(u32, u32, usize)] = &[(1, 1, 24), (7, 6, 28), (30, 24, 30), (90, 72, 30)];
/// The same for the page of one, where there is more room.
const LINES: &[(u32, u32, usize)] = &[(1, 1, 24), (7, 1, 168), (30, 6, 120), (90, 24, 90)];
const MAX_FAILURES: u32 = 50;
/// Most tools wait for some checks to fail before they send an alert.
const UNTOLD: SignedDuration = SignedDuration::from_mins(15);

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct WebsitesPage {
    /// When each part begins, and when the last one ends.
    #[cfg_attr(test, ts(type = "Array<string>"))]
    parts: Vec<Timestamp>,
    watchers: Vec<Watcher>,
    /// What is wrong first, and then by group and name.
    websites: Vec<Website>,
}

/// A source that is read.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Watcher {
    source: String,
    /// Where it checks from.
    place: String,
    /// Where people open it.
    open: Option<String>,
    #[cfg_attr(test, ts(type = "string | null"))]
    read_at: Option<Timestamp>,
    #[serde(skip)]
    whole_at: Option<Timestamp>,
    /// How many programs answer for it.
    copies: usize,
    problems: Vec<Problem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
enum WebsiteState {
    Down,
    /// Only some of the places reach it.
    Partial,
    Up,
    /// Nobody has checked it for a while.
    Unknown,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Website {
    id: String,
    name: String,
    /// Empty if it is in none.
    group: String,
    state: WebsiteState,
    /// Since when it is down, if it is.
    #[cfg_attr(test, ts(type = "string | null"))]
    since: Option<Timestamp>,
    views: Vec<WebsiteView>,
    /// One for each part of the page.
    parts: Vec<Part>,
    /// All the parts together.
    total: Part,
    #[cfg_attr(test, ts(type = "string | null"))]
    certificate_until: Option<Timestamp>,
    certificate_soon: bool,
    /// The worst that is open.
    alert: Option<OpenAlert>,
    /// It has been down for a while, and no alert says so.
    untold: bool,
}

/// How a place sees it.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct WebsiteView {
    source: String,
    /// None if it is not known now.
    up: Option<bool>,
    #[cfg_attr(test, ts(type = "string | null"))]
    checked_at: Option<Timestamp>,
    #[cfg_attr(test, ts(type = "string | null"))]
    since: Option<Timestamp>,
    #[cfg_attr(test, ts(type = "number | null"))]
    took: Option<i64>,
    /// What went wrong, as the tool says it.
    why: String,
    conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "WebsitePart"))]
struct Part {
    /// Minutes in which something is known.
    #[cfg_attr(test, ts(type = "number"))]
    known: i64,
    /// Those in which some place reached it.
    #[cfg_attr(test, ts(type = "number"))]
    up: i64,
    #[cfg_attr(test, ts(type = "number"))]
    checks: i64,
    #[cfg_attr(test, ts(type = "number"))]
    ok: i64,
    /// In milliseconds, of the checks that went well.
    #[cfg_attr(test, ts(type = "number | null"))]
    average: Option<i64>,
    #[cfg_attr(test, ts(type = "number | null"))]
    slowest: Option<i64>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct OpenAlert {
    #[cfg_attr(test, ts(type = "number"))]
    id: i64,
    severity: Severity,
    title: String,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct WebsitePage {
    #[cfg_attr(test, ts(type = "Array<string>"))]
    parts: Vec<Timestamp>,
    watchers: Vec<Watcher>,
    website: Website,
    lines: Vec<Line>,
    /// Its alerts, the latest first.
    alerts: Vec<Told>,
    /// The checks that went wrong, of those that are kept one by one.
    failures: Vec<Failed>,
}

/// What a place saw in each part.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "WebsiteLine"))]
struct Line {
    source: String,
    parts: Vec<Part>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "WebsiteAlert"))]
struct Told {
    #[cfg_attr(test, ts(type = "number"))]
    id: i64,
    source: String,
    title: String,
    severity: Severity,
    status: Status,
    #[cfg_attr(test, ts(type = "string"))]
    from: Timestamp,
    #[cfg_attr(test, ts(type = "string | null"))]
    to: Option<Timestamp>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "FailedCheck"))]
struct Failed {
    #[cfg_attr(test, ts(type = "string"))]
    at: Timestamp,
    source: String,
    copy: String,
    why: String,
}

#[derive(Deserialize)]
pub struct Asked {
    #[serde(default = "one")]
    days: u32,
}

fn one() -> u32 {
    1
}

/// The page is there if a source is read. None is if somebody hid it.
pub fn is_shown(app: &App) -> bool {
    !app.readers.is_empty()
}

pub async fn page(State(app): State<Arc<App>>, Query(asked): Query<Asked>) -> Response {
    api::answer(read_all(&app, asked.days, Timestamp::now()).await.map(Some))
}

pub async fn site(
    State(app): State<Arc<App>>,
    Path(site): Path<String>,
    Query(asked): Query<Asked>,
) -> Response {
    api::answer(read_one(&app, site, asked.days, Timestamp::now()).await)
}

async fn read_all(app: &App, days: u32, now: Timestamp) -> Result<WebsitesPage, StoreError> {
    let span = Span::new(BARS, days, now);
    // First, so that what they have read is in the rest.
    let watchers = watchers(app);
    if watchers.is_empty() {
        return Ok(WebsitesPage {
            parts: span.starts(),
            watchers,
            websites: Vec::new(),
        });
    }
    let parts = app
        .store
        .site_parts(None, span.from, span.hours, span.count);
    let parts = parts.await?;
    let seen = current(&watchers, app.store.sites().await?);
    let open = app.store.current(names(app), now).await?;
    let sum = Sum {
        app,
        parts: &parts,
        count: span.count,
        incidents: &open,
        repeated: &repeated(&seen),
        now,
    };
    let mut websites: Vec<_> = seen.values().map(|seen| sum.website(seen)).collect();
    websites.sort_by(|a, b| {
        let first = |website: &Website| match website.state {
            WebsiteState::Down | WebsiteState::Partial => website.state,
            _ => WebsiteState::Up,
        };
        (first(a), &a.group, &a.name).cmp(&(first(b), &b.group, &b.name))
    });
    Ok(WebsitesPage {
        parts: span.starts(),
        watchers,
        websites,
    })
}

async fn read_one(
    app: &App,
    site: String,
    days: u32,
    now: Timestamp,
) -> Result<Option<WebsitePage>, StoreError> {
    let watchers = watchers(app);
    if watchers.is_empty() {
        return Ok(None);
    }
    let mut all = current(&watchers, app.store.sites().await?);
    let repeated = repeated(&all);
    let Some(seen) = all.remove(&site) else {
        return Ok(None);
    };
    let span = Span::new(LINES, days, now);
    let parts = app
        .store
        .site_parts(Some(site.clone()), span.from, span.hours, span.count)
        .await?;
    let incidents = app.store.current(names(app), span.from).await?;
    let sources: Vec<_> = seen.iter().map(|one| one.source.clone()).collect();
    let failures = app.store.failures(&site, &sources, MAX_FAILURES).await?;
    let sum = Sum {
        app,
        parts: &parts,
        count: span.count,
        incidents: &incidents,
        repeated: &repeated,
        now,
    };
    let lines = seen.iter().map(|one| Line {
        source: one.source.clone(),
        parts: (0..span.count)
            .map(|part| {
                let which = (site.clone(), one.source.clone(), part);
                let totals = parts.checks.get(&which).copied().unwrap_or_default();
                Part::new(Minutes::default(), totals)
            })
            .collect(),
    });
    let alerts = incidents
        .iter()
        .filter(|incident| is_about(incident, &seen, &repeated));
    let alerts = alerts.map(|incident| Told {
        id: incident.id,
        source: incident.source.clone(),
        title: incident.title.clone(),
        severity: incident.severity,
        status: incident.status,
        from: incident.first_seen,
        to: incident.resolved_at,
    });
    Ok(Some(WebsitePage {
        parts: span.starts(),
        watchers,
        lines: lines.collect(),
        alerts: alerts.collect(),
        failures: failures
            .into_iter()
            .map(|one| Failed {
                at: one.at,
                source: one.source,
                copy: one.copy,
                why: one.why,
            })
            .collect(),
        website: sum.website(&seen),
    }))
}

/// Some equal parts of time. The last one is not over.
struct Span {
    from: Timestamp,
    hours: u32,
    count: usize,
}

impl Span {
    /// The shortest that has all these days.
    fn new(known: &[(u32, u32, usize)], days: u32, now: Timestamp) -> Self {
        let found = known.iter().find(|(of, ..)| *of >= days);
        let (_, hours, count) = found.or(known.last()).copied().unwrap_or((1, 1, 24));
        let length = i64::from(hours) * HOUR * i64::try_from(count).unwrap_or(1);
        let from = hour(now.as_millisecond()) + HOUR - length;
        Self {
            from: Timestamp::from_millisecond(from).unwrap_or(now),
            hours,
            count,
        }
    }

    fn starts(&self) -> Vec<Timestamp> {
        let size = SignedDuration::from_hours(i64::from(self.hours));
        std::iter::successors(Some(self.from), |at| at.checked_add(size).ok())
            .take(self.count + 1)
            .collect()
    }
}

fn names(app: &App) -> Vec<String> {
    app.readers
        .iter()
        .map(|reader| reader.source.clone())
        .collect()
}

fn watchers(app: &App) -> Vec<Watcher> {
    let watcher = |reader: &Arc<Reader>| {
        let state = reader.state();
        Watcher {
            source: reader.source.clone(),
            place: reader.place().to_owned(),
            open: reader.settings.open.clone(),
            read_at: state.read_at,
            whole_at: state.whole_at,
            copies: state.copies,
            problems: state.problems,
        }
    };
    app.readers.iter().map(watcher).collect()
}

/// By website, what each source that is read now says of it, in the order of the
/// configuration. Without those that a source no longer checks. `watchers` are from
/// before `all`, or what was read in between would seem old.
fn current(watchers: &[Watcher], all: Vec<Seen>) -> BTreeMap<String, Vec<Seen>> {
    let mut found: BTreeMap<String, Vec<Seen>> = BTreeMap::new();
    for watcher in watchers {
        let its = all.iter().filter(|seen| seen.source == watcher.source);
        // The last time that all of it was read: it is kept some websites at a time, and a
        // copy that does not answer may have others. But not for ever: only what was still
        // there a day before the last time, also if by then it says that there are none.
        let day = its.clone().map(|seen| seen.read_at).max();
        let day = day.max(watcher.read_at);
        let day = day.and_then(|last| last.checked_sub(SignedDuration::from_hours(24)).ok());
        let last = watcher.whole_at.max(day);
        // The store only keeps milliseconds.
        let last = last.map(Timestamp::as_millisecond);
        for seen in its.filter(|seen| Some(seen.read_at.as_millisecond()) >= last) {
            found
                .entry(seen.site.clone())
                .or_default()
                .push(seen.clone());
        }
    }
    found
}

/// The names that a source gives to more than one website, each in its group.
type Repeated = BTreeSet<(String, String)>;

fn repeated(all: &BTreeMap<String, Vec<Seen>>) -> Repeated {
    let mut once = BTreeSet::new();
    let names = all.values().flatten();
    let names = names.map(|seen| (seen.source.clone(), seen.name.clone()));
    names.filter(|name| !once.insert(name.clone())).collect()
}

/// Whether an alert is about the website, as some source sees it.
fn is_about(incident: &Incident, seen: &[Seen], repeated: &Repeated) -> bool {
    let group = incident.labels.get("group");
    seen.iter().any(|seen| {
        seen.source == incident.source
            && incident.service.as_ref() == Some(&seen.name)
            && is_of_group(group, seen, repeated)
    })
}

/// An alert may not say its group, but then it is not of a website if it could be of another.
fn is_of_group(group: Option<&String>, seen: &Seen, repeated: &Repeated) -> bool {
    let name = (seen.source.clone(), seen.name.clone());
    match group {
        Some(group) => *group == seen.team,
        None => seen.team.is_empty() || !repeated.contains(&name),
    }
}

impl Part {
    fn new(minutes: Minutes, totals: Totals) -> Self {
        Self {
            known: minutes.known,
            up: minutes.up,
            checks: totals.checks,
            ok: totals.ok,
            average: (totals.ok > 0).then(|| totals.took / totals.ok),
            slowest: (totals.ok > 0).then_some(totals.slowest),
        }
    }
}

struct Sum<'a> {
    app: &'a App,
    parts: &'a Parts,
    count: usize,
    incidents: &'a [Incident],
    repeated: &'a Repeated,
    now: Timestamp,
}

impl Sum<'_> {
    /// What all the sources that check it say. There is one at least.
    fn website(&self, seen: &[Seen]) -> Website {
        let first = &seen[0];
        let views: Vec<_> = seen.iter().map(|seen| self.view(seen)).collect();
        let known: Vec<bool> = views.iter().filter_map(|view| view.up).collect();
        let state = match (known.contains(&true), known.contains(&false)) {
            (true, true) => WebsiteState::Partial,
            (true, false) => WebsiteState::Up,
            (false, true) => WebsiteState::Down,
            (false, false) => WebsiteState::Unknown,
        };
        let is_down = state == WebsiteState::Down;
        // Until then some place reached it, also one that no longer says how it is. One that
        // never did may have started while it was down already.
        let lasts = seen.iter().filter_map(|seen| seen.last.as_ref());
        let until = lasts
            .filter_map(|last| Some(last.up_until(last.reached?)))
            .max();
        let failing = views.iter().filter(|view| view.up == Some(false));
        let since = failing.filter_map(|view| view.since).min();
        let since = since.max(until).filter(|_| is_down);

        let (mut minutes, mut totals) = (Minutes::default(), Totals::default());
        let mut parts = Vec::with_capacity(self.count);
        for part in 0..self.count {
            let which = (first.site.clone(), part);
            let known = self.parts.minutes.get(&which).copied().unwrap_or_default();
            let mut all = Totals::default();
            for one in seen {
                let which = (first.site.clone(), one.source.clone(), part);
                if let Some(some) = self.parts.checks.get(&which) {
                    add(&mut all, some);
                }
            }
            minutes.known += known.known;
            minutes.up += known.up;
            add(&mut totals, &all);
            parts.push(Part::new(known, all));
        }

        let open = self.incidents.iter().filter(|incident| {
            incident.status == Status::Open && is_about(incident, seen, self.repeated)
        });
        let alert = open.max_by_key(|incident| incident.severity);
        let certificate_until = seen.iter().filter_map(|seen| seen.certificate_until).min();
        let warning = self.app.settings.pages.certificate_warning.duration();
        Website {
            id: first.site.clone(),
            name: first.name.clone(),
            group: first.team.clone(),
            state,
            since,
            views,
            parts,
            total: Part::new(minutes, totals),
            certificate_until,
            certificate_soon: certificate_until
                .is_some_and(|until| until.duration_since(self.now) <= warning),
            untold: alert.is_none()
                && since.is_some_and(|since| self.now.duration_since(since) > UNTOLD),
            alert: alert.map(|incident| OpenAlert {
                id: incident.id,
                severity: incident.severity,
                title: incident.title.clone(),
            }),
        }
    }

    fn view(&self, seen: &Seen) -> WebsiteView {
        let last = seen.last.as_ref();
        let mut readers = self.app.readers.iter();
        let reader = readers.find(|reader| reader.source == seen.source);
        let every = reader.map_or(Duration::ZERO, |reader| reader.settings.every.duration());
        let fresh = last.filter(|last| last.is_fresh(self.now, every));
        WebsiteView {
            source: seen.source.clone(),
            up: fresh.map(|last| last.ok),
            checked_at: last.map(|last| last.at),
            since: fresh.map(|last| last.since),
            took: fresh.and_then(|last| last.took),
            why: fresh.map(|last| last.why.clone()).unwrap_or_default(),
            conditions: seen.conditions.clone(),
        }
    }
}

fn add(all: &mut Totals, some: &Totals) {
    all.checks += some.checks;
    all.ok += some.ok;
    all.took += some.took;
    all.slowest = all.slowest.max(some.slowest);
}

/// For the pages.
#[cfg(test)]
pub fn types(config: &ts_rs::Config) -> Vec<String> {
    use ts_rs::TS;
    vec![
        Condition::decl(config),
        WebsiteState::decl(config),
        Problem::decl(config),
        Watcher::decl(config),
        WebsiteView::decl(config),
        Part::decl(config),
        OpenAlert::decl(config),
        Website::decl(config),
        WebsitesPage::decl(config),
        Line::decl(config),
        Told::decl(config),
        Failed::decl(config),
        WebsitePage::decl(config),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_two_groups_is_not_one_website() {
        let seen = |site: &str, name: &str, team: &str| {
            let seen = Seen {
                site: site.into(),
                source: "eu".into(),
                name: name.into(),
                team: team.into(),
                read_at: Timestamp::UNIX_EPOCH,
                last: None,
                conditions: Vec::new(),
                certificate_until: None,
            };
            (site.to_owned(), vec![seen])
        };
        let all = [
            seen("_shop", "Shop", ""),
            seen("live_shop", "Shop", "Live"),
            seen("live_mail", "Mail", "Live"),
        ];
        let all: BTreeMap<_, _> = all.into();
        let repeated = repeated(&all);
        let is_of = |group: Option<&str>| {
            let group = group.map(str::to_owned);
            let found = all
                .iter()
                .filter(|(_, seen)| is_of_group(group.as_ref(), &seen[0], &repeated));
            found.map(|(site, _)| site.as_str()).collect::<Vec<_>>()
        };
        // Only one of the shops has no group, and there is only one mail.
        assert_eq!(is_of(None), ["_shop", "live_mail"]);
        assert_eq!(is_of(Some("Live")), ["live_mail", "live_shop"]);
    }

    #[test]
    fn what_no_program_checks_any_more_is_gone_in_a_day() {
        let at = |hour: i64| Timestamp::from_second(hour * 3600).unwrap();
        let seen = |hour| Seen {
            site: "a".into(),
            source: "eu".into(),
            name: "a".into(),
            team: String::new(),
            read_at: at(hour),
            last: None,
            conditions: Vec::new(),
            certificate_until: None,
        };
        let is_there = |read_at, whole_at| {
            let watcher = Watcher {
                source: "eu".into(),
                place: "eu".into(),
                open: None,
                read_at,
                whole_at,
                copies: 1,
                problems: Vec::new(),
            };
            !current(&[watcher], vec![seen(10)]).is_empty()
        };
        // It answers, and says that there is nothing.
        assert!(is_there(Some(at(34)), Some(at(10))));
        assert!(!is_there(Some(at(35)), Some(at(10))));
        // Nobody answers, or nobody has been asked yet.
        assert!(is_there(Some(at(10)), Some(at(10))));
        assert!(is_there(None, None));
    }
}
