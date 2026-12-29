//! Tells of attacks without a message for each: what was blocked goes in one a day, and
//! when there are many more than usual of a type there is an alert, which Alertfold
//! opens and closes as if it was one more source.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp, ToSpan, civil::Date, tz::TimeZone};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{info, warn};

use super::{EXAMPLE, Found, Outcome, tool};
use crate::{
    app::App,
    grouping::Attacks,
    incident::{Incident, Status},
    store::{Filter, Routed, StoreError, Tells, ToldMany},
};

/// Who tells of them. The name of a source cannot have a slash, so it is of nobody else.
pub const SOURCE: &str = "alertfold/attacks";
const EVERY: Duration = Duration::from_secs(15);
/// What it looks at each time is a bit more, so that nothing is left in between.
const LATELY: SignedDuration = SignedDuration::from_secs(20);
/// The messages of what goes on change at most this often.
const CHANGES: SignedDuration = SignedDuration::from_secs(60);

/// After a day, how long it waits for what was still being written.
const LATE: SignedDuration = SignedDuration::from_mins(1);
/// In this time there have to be many addresses.
const WINDOW: SignedDuration = SignedDuration::from_mins(15);
/// It is over after this long without that many.
const CALM: SignedDuration = SignedDuration::from_mins(60);
const HISTORY: SignedDuration = SignedDuration::from_hours(7 * 24);
const DAYS: i64 = 7;
const DAY: SignedDuration = SignedDuration::from_hours(24);
const LEAST: usize = 10;
/// With less than a day of history nobody knows what is usual.
const LEAST_AT_FIRST: usize = 20;
const TIMES_USUAL: f64 = 4.0;

const MAX_TYPES: usize = 10;
const MAX_NAMES: usize = 3;
const MAX_ID: usize = 300;
/// Since when there are so many, also before this one took the place of another.
const BEGAN: &str = "began";
const SOURCES: &str = "sources";
const OF_DAY: &str = "day";
/// How many a day had, blocked or not.
const ATTACKS: &str = "attacks";

/// Whether somebody attacked, and it was not only a test nor a list that was imported.
pub fn is_attack(details: &Details) -> bool {
    details.labels.contains_key("ip")
        && details.labels.get("scenario").map(String::as_str) != Some(EXAMPLE)
        // Without a type it would be in no summary.
        && super::kind(&details.labels).is_some()
}

/// Whether something stopped it, or would have.
pub fn is_blocked(details: &Details) -> bool {
    details.severity == Severity::Info
}

/// Destinations that hear of attacks from the same sources.
pub struct Audience {
    /// All of one nature.
    pub sources: BTreeSet<String>,
    pub nature: Nature,
    pub destinations: Vec<Listens>,
}

pub struct Listens {
    pub name: String,
    pub can_edit: bool,
    pub how: Attacks,
}

impl Audience {
    /// The name of a source cannot have a slash.
    fn id(&self) -> String {
        let sources: Vec<_> = self.sources.iter().map(String::as_str).collect();
        let sources = sources.join("/");
        // In a label it would be cut, and then it would be of nobody.
        if sources.chars().count() > MAX_ID {
            let digest = Sha256::digest(sources);
            let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            // No name begins like this.
            return format!("/{digest}");
        }
        sources
    }

    fn hits<'a>(&self, hits: &'a VecDeque<(i64, Hit)>) -> Vec<&'a Hit> {
        let hits = hits.iter().map(|(_, hit)| hit);
        hits.filter(|hit| self.sources.contains(&hit.source))
            .collect()
    }

    /// Whether it hears of all that this was about, and of more: it is the same for it,
    /// since the configuration changed.
    fn continues(&self, app: &App, other: &Incident) -> bool {
        let Some(sources) = other.labels.get(SOURCES) else {
            return false;
        };
        let its: Vec<_> = app.settings.sources.iter().map(|one| &one.name).collect();
        // One that is not in the configuration any more does not matter.
        let mut left = sources
            .split('/')
            .filter(|one| its.iter().any(|name| name == one));
        let first = left.next();
        *sources != self.id()
            && first.is_some_and(|one| self.sources.contains(one))
            && left.all(|one| self.sources.contains(one))
    }

    fn names(&self) -> Vec<String> {
        self.destinations
            .iter()
            .map(|one| one.name.clone())
            .collect()
    }

    /// What is told to it says of whom it is.
    fn says(&self, details: Details) -> Details {
        let mut details = details.label(SOURCES, self.id()).clamp();
        details.nature = self.nature;
        details
    }
}

/// Takes it from those that may not hear of its sources any more, or do not want to.
async fn withdraw(app: &App, one: &Incident) -> Result<(), StoreError> {
    app.store
        .only_for(for_whom(app, one).into_iter().collect())
        .await
}

/// Who may still hear of it.
fn for_whom(app: &App, one: &Incident) -> Option<(i64, Vec<String>)> {
    let sources = one.labels.get(SOURCES)?;
    let wants = |how| match how {
        Attacks::Each => false,
        Attacks::Daily => true,
        Attacks::Surges => !one.labels.contains_key(OF_DAY),
    };
    let names = if sources.starts_with('/') {
        let audiences = app.audiences(one.severity);
        let its = audiences.iter().find(|audience| audience.id() == *sources);
        let its = its.map(|audience| audience.destinations.as_slice());
        let its = its.unwrap_or_default().iter();
        its.filter(|to| wants(to.how))
            .map(|to| to.name.clone())
            .collect()
    } else {
        let sources: Vec<_> = sources.split('/').collect();
        app.may_hear(&sources, one.severity, one.nature, wants)
    };
    Some((one.id, names))
}

/// It is over, and that makes no sound: who cannot edit does not hear of it. One that
/// still waits for the message has to know what happened.
async fn end(app: &App, surge: &Incident, now: Timestamp) -> Result<(), StoreError> {
    if let Some((id, names)) = for_whom(app, surge) {
        let told = app.store.told_many(vec![id], names.clone()).await?;
        let waits = |name: &str| told.iter().any(|one| one.waits && one.destination == name);
        let names = names.into_iter();
        let names = names.filter(|name| app.can_edit(name) || waits(name));
        app.store.only_for(vec![(id, names.collect())]).await?;
    }
    let (Some(sources), Some(kind)) = (surge.labels.get(SOURCES), surge.labels.get("attack"))
    else {
        return Ok(());
    };
    let key = key_of(sources, kind);
    let end = vec![routed(Event::Resolved { key }, Vec::new())];
    app.store.ingest(SOURCE, end, now).await?;
    app.ring();
    Ok(())
}

/// Before anything is sent: the configuration may be another one since the last time.
/// All that is kept, as it may have been waiting for as long.
pub async fn withdraw_all(app: &App) -> Result<(), StoreError> {
    let sources = vec![SOURCE.to_owned()];
    let all = app.store.heard(sources, Timestamp::UNIX_EPOCH).await?;
    let each = all.iter().filter_map(|one| for_whom(app, one)).collect();
    app.store.only_for(each).await
}

fn routed(event: Event, destinations: Vec<String>) -> Routed {
    Routed {
        copy: None,
        event,
        hosts: Default::default(),
        destinations,
    }
}

struct Hit {
    source: String,
    at: Timestamp,
    kind: String,
    address: String,
    outcome: Outcome,
    target: Option<String>,
    country: Option<String>,
}

/// The attacks of the last days, so that not all of them are read each time.
#[derive(Default)]
pub struct Watch {
    /// The oldest first.
    hits: VecDeque<(i64, Hit)>,
    read_until: Option<Timestamp>,
    /// The last day in which each destination heard of those that were over.
    told: HashMap<String, Date>,
    /// It looked once since it started. Before that, what did not change may still have to
    /// reach somebody: the configuration may be another one.
    looked: bool,
}

impl Watch {
    async fn read(&mut self, app: &App, now: Timestamp, zone: &TimeZone) -> Result<(), StoreError> {
        // The first day is whole, so that nothing is missing in what it says.
        // By the calendar: a week is an hour longer if the clocks change.
        let first = zone.to_datetime(now).date().saturating_sub(DAYS.days());
        let first = zone.to_timestamp(first.at(0, 0, 0, 0));
        let first = first.unwrap_or(now - HISTORY - DAY);
        let sources = app.settings.sources.iter();
        let tools: HashMap<_, _> = sources
            .filter_map(|source| Some((source.name.clone(), tool(source.kind)?)))
            .collect();
        // Once more those of the last minute: one may have been on its way.
        let from = match self.read_until {
            Some(until) => until - LATE,
            None => first,
        };
        let names = tools.keys().cloned().collect();
        // Also those that say something else since, however old they are. Not all that are
        // still open: many are never closed.
        let new = app.store.heard(names, from).await?;
        let sorted = new.is_empty();
        // Those that were there may say something else now.
        let again: BTreeSet<_> = new.iter().map(|incident| incident.id).collect();
        self.hits.retain(|(id, _)| !again.contains(id));
        for incident in new {
            let (id, Some(tool)) = (incident.id, tools.get(&incident.source)) else {
                continue;
            };
            let Some(kind) = super::kind(&incident.labels) else {
                continue;
            };
            if !incident.labels.contains_key("ip") {
                continue;
            }
            let source = incident.source.clone();
            let Found { at, attack, .. } = Found::read(incident, *tool);
            let Some(address) = attack.address.filter(|_| attack.rule != EXAMPLE) else {
                continue;
            };
            let hit = Hit {
                source,
                at,
                kind,
                address,
                outcome: attack.outcome,
                target: attack.target,
                country: attack.country,
            };
            self.hits.push_back((id, hit));
        }
        // The oldest first, also if one was written after others that came later.
        if !sorted {
            let hits = self.hits.make_contiguous();
            hits.sort_by_key(|(id, hit)| (hit.at, *id));
        }
        self.read_until = Some(now);
        while self.hits.front().is_some_and(|(_, hit)| hit.at < first) {
            self.hits.pop_front();
        }
        Ok(())
    }

    /// Looks at the attacks, and tells what has to be told.
    pub async fn look(
        &mut self,
        app: &App,
        now: Timestamp,
        zone: &TimeZone,
    ) -> Result<(), StoreError> {
        self.read(app, now, zone).await?;
        self.surges(app, now).await?;
        if has_sources(app) {
            self.days(app, now, zone).await?;
        }
        self.looked = true;
        Ok(())
    }

    async fn surges(&self, app: &App, now: Timestamp) -> Result<(), StoreError> {
        let of_attacks = Filter {
            source: Some(SOURCE.to_owned()),
            ..Filter::default()
        };
        let mut open = app.store.incidents(true, of_attacks, u32::MAX).await?;
        let before = open.clone();
        let mut audiences = app.audiences(Severity::Warning);
        if audiences.is_empty() {
            // It is in the page, even if nobody else hears of it.
            let sources = app.settings.sources.iter();
            let sources = sources.filter(|source| tool(source.kind).is_some());
            audiences.push(Audience {
                sources: sources.map(|source| source.name.clone()).collect(),
                nature: Nature::Security,
                destinations: Vec::new(),
            });
        }
        for audience in &audiences {
            let id = audience.id();
            let hits = audience.hits(&self.hits);
            let its: Vec<_> = open
                .extract_if(.., |surge| surge.labels.get(SOURCES) == Some(&id))
                .filter_map(|surge| Some((surge.labels.get("attack")?.clone(), surge)))
                .collect();
            let mut kinds: BTreeMap<&str, Vec<&Hit>> = BTreeMap::new();
            for (kind, _) in &its {
                kinds.insert(kind, Vec::new());
            }
            for &hit in &hits {
                kinds.entry(&hit.kind).or_default().push(hit);
            }
            let first = hits.first().map_or(now, |hit| hit.at.max(now - HISTORY));
            for (kind, hits) in kinds {
                let open = its.iter().find(|(of, _)| of == kind);
                let open = open.map(|(_, surge)| surge);
                let same = before.iter().filter(|surge| {
                    surge.labels.get("attack").map(String::as_str) == Some(kind)
                        && audience.continues(app, surge)
                });
                let same = same.collect();
                self.surge(app, audience, kind, (&hits, first), (open, same), now)
                    .await?;
            }
        }
        // The configuration changed, and nobody hears of the attacks of those sources.
        for surge in &open {
            end(app, surge, now).await?;
        }
        Ok(())
    }

    async fn surge(
        &self,
        app: &App,
        audience: &Audience,
        kind: &str,
        // Of this type, and when the first one was of any.
        (hits, first): (&[&Hit], Timestamp),
        // The one that there is, and those of before that it takes the place of.
        (open, same): (Option<&Incident>, Vec<&Incident>),
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let ids: Vec<_> = same.iter().map(|surge| surge.id).collect();
        let all: Vec<_> = open
            .iter()
            .map(|surge| surge.id)
            .chain(ids.clone())
            .collect();
        let told = if all.is_empty() {
            Vec::new()
        } else {
            app.store.told_many(all, audience.names()).await?
        };
        // What goes on: the one that there is, or those that somebody here heard of.
        let goes_on: Vec<_> = match open {
            Some(surge) => vec![surge],
            None => {
                let heard = |surge: &&Incident| told.iter().any(|one| one.incident == surge.id);
                same.into_iter().filter(heard).collect()
            }
        };
        let began = goes_on.iter().map(|surge| began_of(surge)).min();
        let began = began.unwrap_or(now);
        // Until when somebody was looking at it.
        let heard = goes_on.iter().map(|surge| surge.last_seen).max();
        let since = began.max(heard.unwrap_or(now) - CALM);
        let there_are = most(hits, now - LATELY, now);
        // Almost always, so what is usual does not have to be known.
        if goes_on.is_empty() && there_are < LEAST {
            return Ok(());
        }
        // That is not what is usual, unless it goes on for days.
        let recent = began.max(now - DAY);
        let usual = usual(hits, first, recent - WINDOW);
        let usual = (recent - DAY >= first).then_some(usual);
        let least = match usual {
            None => LEAST_AT_FIRST,
            Some(usual) => LEAST.max((usual * TIMES_USUAL).ceil() as usize),
        };
        if goes_on.is_empty() {
            if there_are < least {
                return Ok(());
            }
            info!(kind, addresses = there_are, ?usual, "many more attacks");
        } else if now - began >= CALM
            && (most(hits, now - CALM, now) < least || was_calm(hits, since, now, least))
        {
            // Those of before the configuration changed end with the ones that nobody hears.
            // If there are many again, they are others: the next time that it looks.
            if let Some(surge) = open {
                end(app, surge, now).await?;
            }
            return Ok(());
        }
        let peak = goes_on.iter().map(|surge| peak_of(surge)).max();
        let peak = peak.unwrap_or(0).max(there_are);
        let (wait, told): (Vec<_>, Vec<_>) = told.into_iter().partition(|one| one.waits);
        if !wait.is_empty() {
            let many = peak.max(least) as i64;
            app.store.count_again(wait, many, now).await?;
        }
        // Each one since it was told itself, whatever the others were told.
        let mut last: BTreeMap<&str, &ToldMany> = BTreeMap::new();
        for one in &told {
            let known = last.entry(&one.destination).or_insert(one);
            if one.at > known.at {
                *known = one;
            }
        }
        // Who is on it hears nothing new, and goes on counting for when they leave it.
        let on_it = |surge: &&Incident| surge.acknowledged_by.is_some() || surge.silenced.is_some();
        let on_it = goes_on.iter().any(on_it);
        let again = last.into_values();
        let again = again.filter(|one| !on_it && has_doubled(there_are, one, now));
        let again: Vec<_> = again.map(|one| one.destination.clone()).collect();
        let waits = self.looked && again.is_empty();
        if waits && open.is_some_and(|surge| now - surge.last_seen < CHANGES) {
            return Ok(());
        }
        let key = key_of(&audience.id(), kind);
        let details = surge_of(kind, hits, began, peak, usual);
        let details = audience.says(Details { key, ..details });
        if let Some(surge) = open {
            let same_text = (&details.title, &details.summary) == (&surge.title, &surge.summary);
            if waits && same_text {
                return Ok(());
            }
            withdraw(app, surge).await?;
        }
        if !again.is_empty() {
            info!(kind, addresses = there_are, "twice as many attacks");
        }
        let tells = Tells {
            // Who hears of it when it is almost over waits for as many as the others.
            many: there_are.max(least) as i64,
            again,
        };
        let event = routed(Event::Firing(details), audience.names());
        let store = &app.store;
        store.ingest_instead(SOURCE, event, ids, tells, now).await?;
        app.ring();
        Ok(())
    }

    /// What was blocked today, and in the days that are over since each one heard of them.
    async fn days(&mut self, app: &App, now: Timestamp, zone: &TimeZone) -> Result<(), StoreError> {
        let day_of_time = |at: Timestamp| zone.to_datetime(at).date();
        let today = day_of_time(now);
        // Those before this one are over.
        let current = day_of_time(now - LATE);
        let mark = |name: &str| format!("{SOURCE}/{name}");
        // Of all of them: one that starts to hear of days does not hear of the old ones.
        for destination in &app.settings.destinations {
            let name = &destination.name;
            if !self.told.contains_key(name) {
                let last = app.store.last_event(&mark(name)).await?;
                if last.is_none() {
                    app.store.ingest(&mark(name), Vec::new(), now).await?;
                }
                self.told
                    .insert(name.clone(), day_of_time(last.unwrap_or(now)));
            }
        }
        let since = now - HISTORY - DAY - DAY;
        let known = app.store.since(vec![SOURCE.to_owned()], since).await?;
        let mut changed = false;
        for audience in app.audiences(Severity::Info) {
            let id = audience.id();
            let mut days: BTreeMap<Date, Vec<&Hit>> = BTreeMap::new();
            for hit in audience.hits(&self.hits) {
                days.entry(day_of_time(hit.at)).or_default().push(hit);
            }
            let known: Vec<_> = known
                .iter()
                .filter(|one| one.status == Status::Notice)
                .filter_map(|one| Some((one.labels.get(OF_DAY)?.parse::<Date>().ok()?, one)))
                .collect();
            // Also those of which nothing is left.
            for (day, one) in &known {
                if one.labels.get(SOURCES) == Some(&id) {
                    days.entry(*day).or_default();
                }
            }
            for (day, all) in days {
                let of_day = || {
                    known
                        .iter()
                        .filter(|(of, _)| *of == day)
                        .map(|(_, one)| *one)
                };
                let before = of_day().find(|one| one.labels.get(SOURCES) == Some(&id));
                let had = before.and_then(|one| one.labels.get(ATTACKS)?.parse::<usize>().ok());
                // Some may have been cleaned up since. One that was not blocked after all
                // is still there.
                let kept = before.filter(|_| day < today && had.is_some_and(|had| had > all.len()));
                // If none was blocked after all, there is nothing to keep.
                let kept = kept.filter(|one| !one.summary.is_empty());
                let hits = all.iter().copied();
                let hits: Vec<_> = hits.filter(|hit| hit.outcome != Outcome::Allowed).collect();
                let nothing = hits.is_empty() && kept.is_none();
                if nothing && before.is_none() {
                    continue;
                }
                // A message that can change is there since the first attack of the day.
                let hears = |one: &&Listens| {
                    let owed = day < current && self.told.get(&one.name).is_some_and(|&t| t <= day);
                    let now = one.can_edit && day == today;
                    // Only who has it needs to know that there were none after all.
                    one.how == Attacks::Daily && (owed || now) && (one.can_edit || !nothing)
                };
                let to = audience.destinations.iter().filter(hears);
                let to: Vec<_> = to.map(|one| one.name.clone()).collect();
                if to.is_empty() {
                    continue;
                }
                let mut details = day_of(&id, day, &hits).label(ATTACKS, all.len().to_string());
                if let Some(one) = kept {
                    details.title = one.title.clone();
                    details.summary = one.summary.clone();
                    details = details.label(ATTACKS, had.unwrap_or_default().to_string());
                }
                let details = audience.says(details);
                if self.looked
                    && day == today
                    && before.is_some_and(|one| {
                        (&one.title, &one.summary) == (&details.title, &details.summary)
                            || now - one.last_seen < CHANGES
                    })
                {
                    continue;
                }
                if let Some(one) = before {
                    withdraw(app, one).await?;
                }
                let same = of_day().filter(|one| audience.continues(app, one));
                let same = same.map(|one| one.id).collect();
                let event = routed(Event::Notice(details), to);
                let store = &app.store;
                store
                    .ingest_instead(SOURCE, event, same, Tells::default(), now)
                    .await?;
                changed = true;
            }
        }
        if changed {
            app.ring();
        }
        // Last: if something fails, they are told the next time.
        for (name, told) in &mut self.told {
            if *told < current {
                // As late as what it says: it may start again before that day is over.
                app.store
                    .ingest(&mark(name), Vec::new(), now - LATE)
                    .await?;
                *told = current;
            }
        }
        Ok(())
    }
}

/// How many addresses there are in as long as `WINDOW`, as an average.
fn usual(hits: &[&Hit], from: Timestamp, to: Timestamp) -> f64 {
    let windows = (to - from).as_secs_f64() / WINDOW.as_secs_f64();
    if windows < 1.0 {
        return 0.0;
    }
    let mut seen = BTreeSet::new();
    for hit in hits.iter().filter(|hit| hit.at >= from && hit.at < to) {
        let window = (hit.at - from).as_secs() / WINDOW.as_secs();
        seen.insert((window, &hit.address));
    }
    seen.len() as f64 / windows
}

/// The most addresses that there were in a `WINDOW`, of those that end between these.
fn most(hits: &[&Hit], from: Timestamp, to: Timestamp) -> usize {
    let mut most = 0;
    windows(hits, from, to, |_, addresses| most = most.max(addresses));
    most
}

/// Whether there was an hour without so many before the last ones, while nobody looked: it
/// was off, or the whole computer was asleep.
fn was_calm(hits: &[&Hit], since: Timestamp, now: Timestamp, least: usize) -> bool {
    let (mut last, mut calm) = (since, false);
    windows(hits, since, now, |at, addresses| {
        if addresses >= least {
            // The first ones stay for as long as a window.
            calm |= at - last >= CALM + WINDOW;
            last = at;
        }
    });
    calm
}

/// How many addresses there are in each `WINDOW` that ends between these: at the first
/// moment, and with each attack.
fn windows(hits: &[&Hit], from: Timestamp, to: Timestamp, mut each: impl FnMut(Timestamp, usize)) {
    let first = hits.partition_point(|hit| hit.at <= from - WINDOW);
    let mut window: VecDeque<&Hit> = VecDeque::new();
    let mut addresses: HashMap<&str, usize> = HashMap::new();
    let (before, after): (Vec<&Hit>, Vec<&Hit>) = hits[first..]
        .iter()
        .take_while(|hit| hit.at <= to)
        .partition(|hit| hit.at <= from);
    for hit in before {
        window.push_back(hit);
        *addresses.entry(&hit.address).or_default() += 1;
    }
    each(from, addresses.len());
    for hit in after {
        while let Some(old) = window.pop_front_if(|old| old.at <= hit.at - WINDOW) {
            if let Some(times) = addresses.get_mut(old.address.as_str()) {
                *times -= 1;
                if *times == 0 {
                    addresses.remove(old.address.as_str());
                }
            }
        }
        window.push_back(hit);
        *addresses.entry(&hit.address).or_default() += 1;
        each(hit.at, addresses.len());
    }
}

fn addresses(hits: &[&Hit]) -> usize {
    let all: BTreeSet<_> = hits.iter().map(|hit| &hit.address).collect();
    all.len()
}

/// "1 address", "2 addresses".
fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

fn from_addresses(hits: &[&Hit]) -> String {
    let from = count(addresses(hits), "address", "addresses");
    format!("{} from {from}", hits.len())
}

/// The ones that there are more of, and how many.
fn top<'a>(names: impl Iterator<Item = &'a String>) -> Option<String> {
    let mut counts: BTreeMap<&String, usize> = BTreeMap::new();
    for name in names {
        *counts.entry(name).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let some = counts.iter().take(MAX_NAMES);
    let some: Vec<_> = some
        .map(|(name, count)| format!("{name} ({count})"))
        .collect();
    (!some.is_empty()).then(|| some.join(", "))
}

/// A type may have a slash, as the sources do: its length says where it ends.
fn key_of(sources: &str, kind: &str) -> String {
    format!("surge/{}/{kind}/{sources}", kind.len())
}

fn began_of(surge: &Incident) -> Timestamp {
    let began = surge.labels.get(BEGAN).and_then(|at| at.parse().ok());
    began.unwrap_or(surge.first_seen)
}

fn peak_of(surge: &Incident) -> usize {
    let peak = surge.labels.get("addresses");
    peak.and_then(|peak| peak.parse().ok()).unwrap_or(0)
}

/// Whether there are twice as many since it was told. Not at once: while it grows it
/// would double again and again.
fn has_doubled(there_are: usize, told: &ToldMany, now: Timestamp) -> bool {
    there_are as i64 >= told.many * 2 && now - told.at >= WINDOW
}

fn surge_of(
    kind: &str,
    hits: &[&Hit],
    began: Timestamp,
    peak: usize,
    usual: Option<f64>,
) -> Details {
    let hits: Vec<_> = hits
        .iter()
        .copied()
        .filter(|hit| hit.at > began - WINDOW)
        .collect();
    let open = hits.iter().filter(|hit| hit.outcome == Outcome::Allowed);
    let open = match open.count() {
        0 => String::new(),
        open => format!(", {open} not blocked"),
    };
    let usual = match usual {
        // Nobody knows yet.
        None => String::new(),
        Some(usual) if usual < 1.0 => ", usually less than 1".to_owned(),
        Some(usual) => format!(", usually {usual:.0}"),
    };
    let mut lines = vec![
        format!("At most in 15 minutes: {peak} addresses{usual}"),
        format!("Attacks: {}{open}", from_addresses(&hits)),
    ];
    for (name, all) in [
        (
            "Targets",
            top(hits.iter().filter_map(|hit| hit.target.as_ref())),
        ),
        (
            "Countries",
            top(hits.iter().filter_map(|hit| hit.country.as_ref())),
        ),
    ] {
        lines.extend(all.map(|all| format!("{name}: {all}")));
    }
    Details::new(
        kind,
        Nature::Security,
        Severity::Warning,
        format!("Many more attacks than usual: {kind}"),
    )
    .summary(lines.join("\n"))
    .service(kind)
    .label("attack", kind)
    .label("addresses", peak.to_string())
    .label(BEGAN, began.to_string())
}

fn day_of(sources: &str, day: Date, hits: &[&Hit]) -> Details {
    let mut kinds: BTreeMap<&str, Vec<&Hit>> = BTreeMap::new();
    for hit in hits {
        kinds.entry(&hit.kind).or_default().push(hit);
    }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by_key(|(_, hits)| std::cmp::Reverse(hits.len()));
    let some = kinds.iter().take(MAX_TYPES);
    let mut lines: Vec<_> = some
        .map(|(kind, hits)| format!("{kind}: {}", from_addresses(hits)))
        .collect();
    if kinds.len() > MAX_TYPES {
        let more = kinds.len() - MAX_TYPES;
        lines.push(format!("And {}", count(more, "other type", "other types")));
    }
    let simulated = hits.iter().filter(|hit| hit.outcome == Outcome::Simulated);
    let simulated = simulated.count();
    if simulated > 0 {
        lines.push(format!("Only simulated: {simulated}"));
    }
    Details::new(
        format!("day/{sources}/{day}"),
        Nature::Security,
        Severity::Info,
        format!(
            "Attacks blocked on {}: {}",
            day.strftime("%b %-d"),
            from_addresses(hits)
        ),
    )
    .summary(lines.join("\n"))
    .label(OF_DAY, day.to_string())
}

fn has_sources(app: &App) -> bool {
    let mut sources = app.settings.sources.iter();
    sources.any(|source| tool(source.kind).is_some())
}

pub async fn run(app: Arc<App>, mut stop: watch::Receiver<bool>) {
    let (mut watch, zone) = (Watch::default(), TimeZone::system());
    loop {
        match watch.look(&app, Timestamp::now(), &zone).await {
            // What was open from another configuration is closed, and there is no more.
            Ok(()) if !has_sources(&app) => return,
            Ok(()) => {}
            Err(error) => warn!(%error, "cannot look at the attacks"),
        }
        tokio::select! {
            () = tokio::time::sleep(EVERY) => {}
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Config, SecretRef},
        store::{Next, Sqlite, Store},
    };

    mod any_story;

    const START: i64 = 1_800_057_600;

    struct Story {
        app: Arc<App>,
        watch: Watch,
        attacks: usize,
        _stop: tokio::sync::watch::Sender<bool>,
    }

    fn at(minute: i64) -> Timestamp {
        Timestamp::from_second(START + minute * 60).unwrap()
    }

    impl Story {
        /// A chat and an email that hear of attacks in this way.
        async fn new(grouping: &str) -> Self {
            Self::with(["", ""], grouping).await
        }

        /// The same, with more about CrowdSec and fail2ban.
        async fn with(sources: [&str; 2], grouping: &str) -> Self {
            Self::on(Arc::new(Sqlite::in_memory().unwrap()), sources, grouping).await
        }

        async fn on(store: Arc<dyn Store>, sources: [&str; 2], grouping: &str) -> Self {
            Self::on_each(store, sources, [grouping, grouping]).await
        }

        /// The chat and the email do not hear of attacks in the same way.
        async fn on_each(store: Arc<dyn Store>, sources: [&str; 2], groupings: [&str; 2]) -> Self {
            let [crowdsec, fail2ban] = sources;
            let [chat, email] = groupings;
            let config = Config::parse(&format!(
                "[web]\nno_password = true\n\
                 [[sources]]\nname = \"crowdsec\"\nkind = \"crowdsec\"\ntoken = {{ env = \"A\" }}\n{crowdsec}\n\
                 [[sources]]\nname = \"fail2ban\"\nkind = \"fail2ban\"\ntoken = {{ env = \"B\" }}\n{fail2ban}\n\
                 [[destinations]]\nname = \"chat\"\n\
                 discord = {{ webhook_url = {{ env = \"C\" }} }}\n{chat}\n\
                 [[destinations]]\nname = \"email\"\n\
                 gotify = {{ url = \"http://127.0.0.1:9\", token = {{ env = \"D\" }} }}\n{email}\n"
            ));
            let secret = |secret: &SecretRef| {
                Ok(match format!("{secret:?}") {
                    a if a.contains("\"A\"") => "a-token-0123456789-0123456789-01234",
                    b if b.contains("\"B\"") => "b-token-0123456789-0123456789-01234",
                    c if c.contains("\"C\"") => "https://discord.com/api/webhooks/1/token",
                    _ => "token",
                }
                .into())
            };
            let config = config.unwrap().with_secrets(|one| secret(&one)).unwrap();
            // Its workers and this very job end at once.
            let (stop, stopped) = tokio::sync::watch::channel(true);
            let app = App::start(config.access, config.settings, store, &stopped).await;
            Self {
                app: app.unwrap().0,
                watch: Watch::default(),
                attacks: 0,
                _stop: stop,
            }
        }

        async fn attack(&mut self, minute: i64, address: &str, rule: &str, blocked: bool) {
            self.attacks += 1;
            let severity = if blocked {
                Severity::Info
            } else {
                Severity::Warning
            };
            let outcome = if blocked { "blocked" } else { "allowed" };
            let title = format!("{address} was attacking: {rule}");
            let key = format!("attack-{}", self.attacks);
            let details = Details::new(key, Nature::Security, severity, title)
                .label("ip", address)
                .label("scenario", format!("crowdsecurity/{rule}"))
                .label("outcome", outcome);
            let source = &self.app.settings.sources[0];
            let events = vec![Event::Notice(details)];
            self.app
                .ingest_at(source, events, at(minute))
                .await
                .unwrap();
        }

        async fn ban(&mut self, minute: i64, address: &str) {
            self.ban_at(at(minute), address).await;
        }

        async fn ban_at(&mut self, at: Timestamp, address: &str) {
            self.attacks += 1;
            let form = format!("jail=sshd&ip={address}&time={}&host=edge-1", self.attacks);
            let events = crate::sources::fail2ban::parse(form.as_bytes(), None).unwrap();
            let source = &self.app.settings.sources[1];
            self.app.ingest_at(source, events, at).await.unwrap();
        }

        /// The only one that has it, once its own jobs have ended.
        async fn settled(&self) {
            while Arc::strong_count(&self.app) > 1 {
                tokio::task::yield_now().await;
            }
        }

        /// It starts again, with this as the only destination of fail2ban.
        async fn restrict(&mut self, to: &str) {
            let only = format!("allowed_destinations = [\"{to}\"]");
            let attacks = self.attacks;
            *self = Self::on(Arc::clone(&self.app.store), ["", &only], BALANCED).await;
            self.attacks = attacks;
        }

        /// All that the next message of the chat says, new or not.
        async fn chat(&self, minute: i64) -> Option<String> {
            let rules = Arc::new(Default::default());
            let next = self.app.store.next_pending("chat", rules, at(minute));
            let Some(Next::One(one)) = next.await.unwrap() else {
                return None;
            };
            let told = self.app.store.delivered("chat", &one, vec!["m".into()]);
            told.await.unwrap();
            Some(format!("{}\n{}", one.incident.title, one.incident.summary))
        }

        /// It looks, and nothing is sent yet.
        async fn watch_at(&mut self, minute: i64) {
            let (watch, now) = (&mut self.watch, at(minute));
            watch.look(&self.app, now, &TimeZone::UTC).await.unwrap();
        }

        /// The titles that make a sound, or at least are a new message, in each one.
        async fn look(&mut self, minute: i64) -> [Vec<String>; 2] {
            self.watch_at(minute).await;
            [self.told(0, minute).await, self.told(1, minute).await]
        }

        async fn told(&self, which: usize, minute: i64) -> Vec<String> {
            let name = &self.app.settings.destinations[which].name;
            let grouping = self.app.settings.destinations[which].grouping.as_ref();
            let grouping = grouping.map(|g| g.rules(which == 0)).unwrap_or_default();
            let grouping = Arc::new(grouping);
            let store = &self.app.store;
            let mut told = Vec::new();
            loop {
                let next = store.next_pending(name, Arc::clone(&grouping), at(minute));
                match next.await.unwrap() {
                    None => return told,
                    Some(Next::One(one)) => {
                        if one.told.is_none() {
                            told.push(one.incident.title.clone());
                        }
                        store.delivered(name, &one, vec!["m".into()]).await.unwrap();
                    }
                    Some(Next::Group(group)) => {
                        if group.refs.is_empty() {
                            told.push(group.members[0].incident.title.clone());
                        }
                        let told = store.group_delivered(name, group, vec!["m".into()], at(minute));
                        told.await.unwrap();
                    }
                }
            }
        }

        async fn surge(&self) -> Option<Incident> {
            let open = self.app.store.incidents(true, Filter::default(), 9).await;
            open.unwrap().into_iter().next()
        }
    }

    const BALANCED: &str = "[destinations.grouping]";
    const SURGE: &str = "Many more attacks than usual: SSH";

    #[tokio::test]
    async fn what_was_blocked_is_one_message_a_day() {
        let mut story = Story::new(BALANCED).await;
        let day = "Attacks blocked on Jan 16: ";
        // It is the first message of the chat, and changes without a sound.
        story.attack(0, "192.0.2.1", "ssh-bf", true).await;
        let title = format!("{day}1 from 1 address");
        assert_eq!(story.look(0).await, [vec![title], vec![]]);
        story.ban(1, "192.0.2.1").await;
        story.attack(1, "192.0.2.2", "http-probing", true).await;
        // What nobody stopped is told at once.
        story.attack(2, "192.0.2.3", "ssh-bf", false).await;
        let open = "192.0.2.3 was attacking: ssh-bf";
        assert_eq!(story.look(2).await, [[open], [open]]);
        assert_eq!(story.look(600).await, [[""; 0]; 2]);
        // The email arrives when the day is over, and only once. It has what was written
        // when the next one had begun.
        assert_eq!(story.look(1_440).await, [[""; 0]; 2]);
        story.attack(1_439, "192.0.2.1", "ssh-bf", true).await;
        let title = format!("{day}4 from 2 addresses");
        assert_eq!(story.look(1_441).await, [vec![], vec![title.clone()]]);
        // Also after Alertfold starts again.
        story.watch = Watch::default();
        assert_eq!(story.look(1_442).await, [[""; 0]; 2]);
        let all = story.app.store.incidents(false, Filter::default(), 9).await;
        let all = all.unwrap();
        let day = all.iter().find(|one| one.title == title).unwrap();
        assert_eq!(day.summary, "SSH: 3 from 1 address\nWeb: 1 from 1 address");
        assert_eq!(day.source, SOURCE);
    }

    #[tokio::test]
    async fn each_one_hears_of_attacks_as_it_wants() {
        let loud = format!("{BALANCED}\npreset = \"loud\"");
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let each = "192.0.2.1 was attacking: ssh-bf";
        // Without grouping nothing changes.
        for (grouping, heard) in [("", vec![each]), (&loud, vec![each]), (&quiet, vec![])] {
            let mut story = Story::new(grouping).await;
            story.attack(0, "192.0.2.1", "ssh-bf", true).await;
            assert_eq!(story.look(0).await, [heard.clone(), heard], "{grouping}");
            assert_eq!(story.look(1_441).await, [[""; 0]; 2], "{grouping}");
        }
    }

    #[tokio::test]
    async fn nobody_hears_of_the_attacks_of_a_source_that_is_not_for_them() {
        let only = ["chat", "email"].map(|to| format!("allowed_destinations = [\"{to}\"]"));
        let mut story = Story::with([&only[0], &only[1]], BALANCED).await;
        // Both together would be enough.
        for n in 0..15 {
            story
                .attack(0, &format!("192.0.2.{n}"), "ssh-bf", true)
                .await;
            story.ban(0, &format!("198.51.100.{n}")).await;
        }
        let day = "Attacks blocked on Jan 16: ";
        let title = |n: u8| format!("{day}{n} from {n} addresses");
        assert_eq!(story.look(0).await, [vec![title(15)], vec![]]);
        for n in 15..20 {
            story
                .attack(1, &format!("192.0.2.{n}"), "ssh-bf", true)
                .await;
        }
        assert_eq!(story.look(1).await, [vec![SURGE.to_owned()], vec![]]);
        let surge = story.surge().await.unwrap();
        assert_eq!(surge.labels["addresses"], "20");
        // The email has only what fail2ban saw.
        assert_eq!(story.look(1_441).await[1], [title(15)]);
    }

    #[tokio::test]
    async fn who_may_not_hear_of_a_source_any_more_gets_nothing_new_of_it() {
        let mut story = Story::new(BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.attack(0, "192.0.2.1", "ssh-bf", true).await;
        let [chat, email] = story.look(0).await;
        assert_eq!((chat.len(), email.len()), (2, 1));
        story.restrict("email").await;
        // The day, and the alert when it changes and when there are twice as many.
        for n in 0..5 {
            story.ban(2, &format!("198.51.100.{n}")).await;
        }
        story
            .watch
            .look(&story.app, at(2), &TimeZone::UTC)
            .await
            .unwrap();
        story.told(1, 2).await;
        let surge = story.surge().await.unwrap();
        assert!(surge.summary.contains("25 addresses"), "{}", surge.summary);
        while let Some(told) = story.chat(2).await {
            assert!(
                told.starts_with("Attacks blocked on Jan 16: 1 from 1 address"),
                "{told}"
            );
        }
        for n in 0..50 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        story
            .watch
            .look(&story.app, at(17), &TimeZone::UTC)
            .await
            .unwrap();
        assert_eq!(story.told(1, 17).await, [SURGE]);
        assert_eq!(story.chat(17).await, None);
        // And the last of the day.
        story
            .watch
            .look(&story.app, at(1_441), &TimeZone::UTC)
            .await
            .unwrap();
        assert_eq!(story.told(1, 1_441).await.len(), 1);
        while let Some(told) = story.chat(1_441).await {
            assert!(!told.contains("SSH: 7"), "{told}");
        }
    }

    #[tokio::test]
    async fn what_was_waiting_is_not_told_to_who_may_not_hear_it_any_more() {
        let mut story = Story::new(BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        // It changes, and Alertfold stops before telling it.
        story.ban(2, "198.51.100.1").await;
        story
            .watch
            .look(&story.app, at(2), &TimeZone::UTC)
            .await
            .unwrap();
        story.restrict("email").await;
        assert_eq!(story.chat(3).await, None);
    }

    #[tokio::test]
    async fn what_waited_for_long_is_not_told_either() {
        let mut story = Story::new(BALANCED).await;
        // Of months ago, by the clock that it has when it starts.
        let old = -90 * 1_440;
        story.ban(old, "192.0.2.1").await;
        story
            .watch
            .look(&story.app, at(old), &TimeZone::UTC)
            .await
            .unwrap();
        story.restrict("email").await;
        assert_eq!(story.chat(1).await, None);
    }

    #[tokio::test]
    async fn who_does_not_want_it_any_more_gets_nothing_else_of_it() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        for (grouping, again) in [("", false), (&quiet, true)] {
            let mut story = Story::new(BALANCED).await;
            for n in 0..20 {
                story.ban(0, &format!("192.0.2.{n}")).await;
            }
            story.look(0).await;
            let (store, attacks) = (Arc::clone(&story.app.store), story.attacks);
            story = Story::on(store, ["", ""], grouping).await;
            story.attacks = attacks;
            for n in 0..40 {
                story.ban(16, &format!("198.51.100.{n}")).await;
            }
            for told in story.look(16).await {
                assert_eq!(told.contains(&SURGE.to_owned()), again, "{grouping}");
            }
            story.look(100).await;
            assert!(story.surge().await.is_none());
            assert_eq!(story.chat(100).await, None);
            // The day neither.
            story.look(1_441).await;
            assert_eq!(story.chat(1_441).await, None);
        }
    }

    #[tokio::test]
    async fn the_first_day_that_is_told_late_is_whole() {
        let mut story = Story::new(BALANCED).await;
        story.look(0).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.attack(1_000, "192.0.2.2", "ssh-bf", true).await;
        // It was off for a week, less some hours, and had said nothing of that day.
        story.watch = Watch::default();
        let title = "Attacks blocked on Jan 16: 2 from 2 addresses";
        assert_eq!(story.look(7 * 1_440 + 600).await, [[title], [title]]);
    }

    #[tokio::test]
    async fn a_day_says_all_that_it_had_after_a_cleanup() {
        let mut story = Story::new(BALANCED).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.attack(1_000, "192.0.2.2", "ssh-bf", true).await;
        story.look(1_000).await;
        assert_eq!(story.app.store.prune(at(500)).await.unwrap(), 1);
        story.watch = Watch::default();
        let title = "Attacks blocked on Jan 16: 2 from 2 addresses";
        assert_eq!(story.look(1_441).await, [vec![], vec![title.to_owned()]]);
    }

    #[tokio::test]
    async fn who_hears_of_more_sources_goes_on_with_the_same_message() {
        // The email always hears only of fail2ban, so there are two alerts.
        let sources = |crowdsec: &str| {
            let only = format!("allowed_destinations = [{crowdsec}]");
            [only, String::new()]
        };
        let none = sources("");
        let mut story = Story::with([&none[0], &none[1]], BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        assert_eq!(story.look(0).await[0].len(), 2);
        let (store, attacks) = (Arc::clone(&story.app.store), story.attacks);
        let chat = sources("\"chat\"");
        story = Story::on(store, [&chat[0], &chat[1]], BALANCED).await;
        story.attacks = attacks;
        story.attack(2, "198.51.100.1", "ssh-bf", true).await;
        // Nothing new, neither of the alert nor of the day.
        assert_eq!(story.look(2).await, [[""; 0]; 2]);
        for n in 0..40 {
            story.ban(17, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(17).await, [[SURGE], [SURGE]]);
    }

    #[tokio::test]
    async fn what_others_were_told_does_not_count() {
        // Only the chat hears of CrowdSec too.
        let chat = "allowed_destinations = [\"chat\"]";
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::with([chat, ""], &quiet).await;
        story.attack(-1_500, "192.0.2.200", "ssh-bf", true).await;
        story.ban(-1_500, "192.0.2.200").await;
        // It is usual for the chat, so the email hears first.
        for minute in (-1_500..0_i64).step_by(5) {
            for n in 0..2 {
                let address = format!("198.18.{}.{n}", minute.rem_euclid(200));
                story.attack(minute, &address, "ssh-bf", true).await;
            }
        }
        story.look(-20).await;
        for n in 0..14 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        assert_eq!(story.look(0).await, [vec![], vec![SURGE.to_owned()]]);
        for n in 0..26 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(16).await, [vec![SURGE.to_owned()], vec![]]);
        // Twice as many as the email was told, and not the chat.
        for n in 0..30 {
            story.ban(32, &format!("198.51.100.{n}")).await;
        }
        assert_eq!(story.look(32).await, [vec![], vec![SURGE.to_owned()]]);
    }

    #[tokio::test]
    async fn what_doubled_while_it_was_off_is_told_once() {
        let chat = "allowed_destinations = [\"chat\"]";
        let mut story = Story::with(["allowed_destinations = []", ""], BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        let (store, attacks) = (Arc::clone(&story.app.store), story.attacks);
        story = Story::on(store, [chat, ""], BALANCED).await;
        story.attacks = attacks;
        for n in 0..45 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(16).await, [[SURGE], [SURGE]]);
        for minute in [17, 25, 32] {
            assert_eq!(story.look(minute).await, [[""; 0]; 2]);
        }
    }

    #[tokio::test]
    async fn nobody_hears_of_a_day_without_any_after_a_cleanup() {
        let mut story = Story::new(BALANCED).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.look(1).await;
        story.attacks = 0;
        story.attack(3, "192.0.2.1", "ssh-bf", false).await;
        // What it says of the day is newer than the attack, so only the attack goes.
        story.look(6).await;
        assert_eq!(story.app.store.prune(at(4)).await.unwrap(), 1);
        story.watch = Watch::default();
        assert_eq!(story.look(1_441).await, [[""; 0]; 2]);
    }

    /// The chat hears of a surge of fail2ban, and then also of CrowdSec, where as many are
    /// usual.
    async fn goes_on_with_more(done: Option<crate::store::Action>) -> Story {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::with(["allowed_destinations = []", ""], &quiet).await;
        for minute in (-3_000..0_i64).step_by(3) {
            for n in 0..3 {
                let address = format!("198.18.{}.{n}", minute.rem_euclid(200));
                story.attack(minute, &address, "ssh-bf", true).await;
            }
        }
        for n in 0..25 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        assert_eq!(story.look(0).await, [[SURGE], [SURGE]]);
        if let Some(action) = done {
            let id = story.surge().await.unwrap().id;
            let target = crate::store::Target::Incident(id);
            let done = story.app.store.act(None, target, action, "Mira", at(1));
            assert!(done.await.unwrap());
        }
        let (store, attacks) = (Arc::clone(&story.app.store), story.attacks);
        story = Story::on(store, ["", ""], &quiet).await;
        story.attacks = attacks;
        story
    }

    #[tokio::test]
    async fn a_surge_goes_on_until_it_is_calm_whatever_else_is_heard() {
        let mut story = goes_on_with_more(None).await;
        let old = story.surge().await.unwrap();
        for minute in [2, 30, 59] {
            assert_eq!(story.look(minute).await, [[""; 0]; 2], "{minute}");
            let surge = story.surge().await.unwrap();
            assert_ne!(surge.id, old.id);
            assert_eq!(surge.labels[BEGAN], old.labels[BEGAN]);
        }
        story.look(80).await;
        assert!(story.surge().await.is_none());
    }

    /// It starts again with these sources.
    async fn again_with(story: Story, sources: [&str; 2], grouping: &str) -> Story {
        let (store, attacks) = (Arc::clone(&story.app.store), story.attacks);
        let mut story = Story::on(store, sources, grouping).await;
        story.attacks = attacks;
        story
    }

    const NOBODY: &str = "allowed_destinations = []";
    const EMAIL: &str = "allowed_destinations = [\"email\"]";

    #[tokio::test]
    async fn one_that_waits_by_itself_is_only_for_who_may_hear_of_it() {
        // Without grouping each attack is an alert like any other.
        let mut story = Story::new("").await;
        story.ban(0, "192.0.2.1").await;
        let story = again_with(story, ["", EMAIL], "").await;
        assert_eq!(story.told(0, 1).await, [""; 0]);
        assert_eq!(story.told(1, 1).await.len(), 1);
    }

    #[tokio::test]
    async fn each_one_counts_from_what_it_was_told_itself() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        // Also if it is the same surge, as nothing else changes for the others.
        for sources in [[NOBODY, ""], ["", ""]] {
            let mut story = Story::with([NOBODY, EMAIL], &quiet).await;
            for n in 0..20 {
                story.ban(0, &format!("192.0.2.{n}")).await;
            }
            assert_eq!(story.look(0).await, [vec![], vec![SURGE.to_owned()]]);
            let mut story = again_with(story, sources, &quiet).await;
            for n in 0..39 {
                story.ban(16, &format!("203.0.113.{n}")).await;
            }
            assert_eq!(story.look(16).await, [vec![SURGE.to_owned()], vec![]]);
            // Twice as many as the email was told, and one more than the chat was.
            story.ban(17, "203.0.113.39").await;
            assert_eq!(story.look(17).await, [vec![], vec![SURGE.to_owned()]]);
        }
    }

    #[tokio::test]
    async fn a_message_that_goes_on_does_not_put_off_the_next() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::with([NOBODY, ""], &quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        assert_eq!(story.look(0).await, [[SURGE], [SURGE]]);
        let mut story = again_with(story, ["", ""], &quiet).await;
        assert_eq!(story.look(14).await, [[""; 0]; 2]);
        for n in 0..40 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(16).await, [[SURGE], [SURGE]]);
    }

    #[tokio::test]
    async fn a_surge_that_is_over_is_not_told_to_who_did_not_hear_of_it() {
        for sources in [[NOBODY, ""], ["", ""]] {
            let mut story = Story::with([NOBODY, EMAIL], BALANCED).await;
            for n in 0..20 {
                story.ban(0, &format!("192.0.2.{n}")).await;
            }
            story.look(0).await;
            let quiet = format!("{BALANCED}\npreset = \"quiet\"");
            let mut story = again_with(story, sources, &quiet).await;
            assert_eq!(story.look(100).await, [[""; 0]; 2]);
            assert!(story.surge().await.is_none());
            assert_eq!(story.look(101).await, [[""; 0]; 2]);
        }
    }

    #[tokio::test]
    async fn who_hears_of_it_when_it_is_almost_over_does_not_hear_of_a_few_more() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::with([NOBODY, EMAIL], &quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        let mut story = again_with(story, [NOBODY, ""], &quiet).await;
        story.ban(20, "203.0.113.1").await;
        assert_eq!(story.look(20).await, [vec![SURGE.to_owned()], vec![]]);
        for n in 0..5 {
            story.ban(40, &format!("198.51.100.{n}")).await;
        }
        assert_eq!(story.look(40).await, [[""; 0]; 2]);
    }

    #[tokio::test]
    async fn what_is_usual_does_not_count_the_surge_when_another_takes_its_place() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::with([NOBODY, ""], &quiet).await;
        story.ban(-1_600, "192.0.2.200").await;
        for minute in 0..50 {
            for n in 0..60 {
                story.ban(minute, &format!("192.0.2.{n}")).await;
            }
            if minute == 0 {
                story.look(0).await;
            }
        }
        let mut story = again_with(story, ["", ""], &quiet).await;
        story.look(50).await;
        let surge = story.surge().await.unwrap();
        assert!(
            surge.summary.contains("usually less than 1"),
            "{}",
            surge.summary
        );
    }

    #[tokio::test]
    async fn the_end_of_a_surge_is_no_message() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        story
            .watch
            .look(&story.app, at(76), &TimeZone::UTC)
            .await
            .unwrap();
        assert!(story.surge().await.is_none());
        // The chat changes the one that it has, and the email cannot.
        assert!(story.chat(76).await.is_some());
        let next = story
            .app
            .store
            .next_pending("email", Arc::default(), at(76));
        assert!(next.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn who_leaves_it_hears_that_it_doubled() {
        use crate::store::{Action, Target};
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        let id = story.surge().await.unwrap().id;
        let store = Arc::clone(&story.app.store);
        let act = async |action| {
            let done = store.act(None, Target::Incident(id), action, "Mira", at(1));
            assert!(done.await.unwrap());
        };
        act(Action::Acknowledge).await;
        for n in 0..40 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(16).await, [[""; 0]; 2]);
        act(Action::Release).await;
        assert_eq!(story.look(17).await, [[SURGE], [SURGE]]);
        assert_eq!(story.look(18).await, [[""; 0]; 2]);
    }

    #[tokio::test]
    async fn one_that_was_late_counts_since_it_was_sent() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        // Nothing can be sent until minute 12.
        for minute in 0..12 {
            story
                .watch
                .look(&story.app, at(minute), &TimeZone::UTC)
                .await
                .unwrap();
        }
        assert_eq!(story.look(12).await, [[SURGE], [SURGE]]);
        for n in 0..40 {
            story.ban(16, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(16).await, [[""; 0]; 2]);
        assert_eq!(story.look(27).await, [[SURGE], [SURGE]]);
    }

    #[tokio::test]
    async fn after_an_hour_of_calm_while_it_was_off_it_is_another() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        let mut story = again_with(story, ["", ""], &quiet).await;
        for n in 0..20 {
            story.ban(100, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(100).await, [[""; 0]; 2]);
        assert_eq!(story.look(101).await, [[SURGE], [SURGE]]);
    }

    #[tokio::test]
    async fn after_a_calm_that_nobody_saw_a_restart_changes_nothing() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        // The computer was asleep, and Alertfold did not start again.
        for n in 0..40 {
            story.ban(300, &format!("203.0.113.{n}")).await;
        }
        assert_eq!(story.look(300).await, [[""; 0]; 2]);
        assert_eq!(story.look(301).await, [[SURGE], [SURGE]]);
        let mut story = again_with(story, ["", ""], &quiet).await;
        for minute in [305, 306, 310] {
            assert_eq!(story.look(minute).await, [[""; 0]; 2], "{minute}");
        }
    }

    #[tokio::test]
    async fn many_between_two_looks_are_seen() {
        let quiet = format!("{BALANCED}\npreset = \"quiet\"");
        let mut story = Story::new(&quiet).await;
        let second = |second: i64| Timestamp::from_second(START + second).unwrap();
        for n in 0..19 {
            story.ban_at(second(2), &format!("192.0.2.{n}")).await;
        }
        story
            .watch
            .look(&story.app, second(900), &TimeZone::UTC)
            .await
            .unwrap();
        assert!(story.surge().await.is_none());
        story.ban_at(second(901), "192.0.2.19").await;
        story
            .watch
            .look(&story.app, second(915), &TimeZone::UTC)
            .await
            .unwrap();
        assert!(story.surge().await.is_some());
    }

    #[tokio::test]
    async fn a_week_with_an_hour_more_has_all_its_days() {
        let madrid = TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        let time = |day: i8, hour: i8, minute: i8| {
            let time = jiff::civil::date(2027, 10, day).at(hour, minute, 0, 0);
            madrid.to_timestamp(time).unwrap()
        };
        let mut story = Story::new(BALANCED).await;
        story
            .watch
            .look(&story.app, time(24, 12, 0), &madrid)
            .await
            .unwrap();
        story.ban_at(time(24, 23, 50), "192.0.2.1").await;
        // The clocks change that night, and it was off until then.
        let mut story = again_with(story, ["", ""], BALANCED).await;
        let now = time(31, 23, 30);
        story.watch.look(&story.app, now, &madrid).await.unwrap();
        let minute = (now.as_second() - START) / 60;
        let day = "Attacks blocked on Oct 24: 1 from 1 address";
        assert_eq!(story.told(1, minute).await, [day]);
    }

    #[test]
    fn a_type_with_a_slash_is_not_another_source() {
        assert_ne!(key_of("a", "b/ftp"), key_of("a/b", "ftp"));
        assert_ne!(key_of("b", "ftp/a"), key_of("a/b", "ftp"));
    }

    #[tokio::test]
    async fn a_blocked_attack_without_a_type_is_told_by_itself() {
        let mut story = Story::new(BALANCED).await;
        let details = Details::new("odd", Nature::Security, Severity::Info, "Somebody odd")
            .label("ip", "192.0.2.1")
            .label("outcome", "blocked");
        let source = &story.app.settings.sources[0];
        let events = vec![Event::Notice(details)];
        story.app.ingest_at(source, events, at(0)).await.unwrap();
        assert_eq!(story.look(0).await, [["Somebody odd"], ["Somebody odd"]]);
    }

    #[tokio::test]
    async fn who_is_on_a_surge_is_on_the_one_that_takes_its_place() {
        use crate::store::Action;
        for action in [Action::Acknowledge, Action::Silence(None)] {
            let mut story = goes_on_with_more(Some(action)).await;
            for n in 0..60 {
                story.ban(16, &format!("203.0.113.{n}")).await;
            }
            assert_eq!(story.look(16).await, [[""; 0]; 2]);
            assert_eq!(story.look(17).await, [[""; 0]; 2]);
            let surge = story.surge().await.unwrap();
            assert!(surge.acknowledged_by.is_some() || surge.silenced.is_some());
        }
    }

    #[tokio::test]
    async fn who_hears_again_of_a_source_has_all_of_the_day() {
        let mut story = Story::new(BALANCED).await;
        story.attack(0, "192.0.2.1", "ssh-bf", true).await;
        story.ban(0, "192.0.2.2").await;
        story.look(0).await;
        // The chat hears less, and then as before, and nothing else happens.
        story.restrict("email").await;
        let day = "Attacks blocked on Jan 16: ";
        assert_eq!(story.look(5).await[0], [format!("{day}1 from 1 address")]);
        story = Story::on(Arc::clone(&story.app.store), ["", ""], BALANCED).await;
        story
            .watch
            .look(&story.app, at(9), &TimeZone::UTC)
            .await
            .unwrap();
        let chat = story.chat(9).await.unwrap();
        assert!(
            chat.starts_with(&format!("{day}2 from 2 addresses")),
            "{chat}"
        );
        // Only once.
        story.look(12).await;
        assert_eq!(story.chat(12).await, None);
    }

    #[tokio::test]
    async fn one_that_was_not_blocked_after_all_does_not_count() {
        let mut story = Story::new(BALANCED).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.attack(1, "192.0.2.2", "ssh-bf", true).await;
        story.look(1).await;
        story.attacks = 1;
        story.attack(1_439, "192.0.2.2", "ssh-bf", false).await;
        let title = "Attacks blocked on Jan 16: 1 from 1 address";
        assert!(story.look(1_441).await[1].contains(&title.to_owned()));

        // Nor if it was the only one: who has the message sees it, and nobody else.
        let mut story = Story::new(BALANCED).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.look(1).await;
        story.attacks = 0;
        story.attack(3, "192.0.2.1", "ssh-bf", false).await;
        story
            .watch
            .look(&story.app, at(3), &TimeZone::UTC)
            .await
            .unwrap();
        let mut chat = Vec::new();
        chat.extend(story.chat(3).await);
        chat.extend(story.chat(3).await);
        let none = "Attacks blocked on Jan 16: 0 from 0 addresses\n".to_owned();
        assert!(chat.contains(&none), "{chat:?}");
        let email = story.look(1_441).await[1].clone();
        assert!(
            !email.iter().any(|title| title.starts_with("Attacks")),
            "{email:?}"
        );
    }

    #[tokio::test]
    async fn no_day_is_lost_if_it_starts_again_at_midnight() {
        let mut story = Story::new(BALANCED).await;
        story.look(0).await;
        story
            .attack(2 * 1_440 - 5, "192.0.2.1", "ssh-bf", true)
            .await;
        // It was off until the end of the next day, and that one is not over yet.
        story.watch = Watch::default();
        assert_eq!(story.look(2 * 1_440).await[1], [""; 0]);
        story.watch = Watch::default();
        let title = "Attacks blocked on Jan 17: 1 from 1 address";
        assert_eq!(story.look(2 * 1_440 + 1).await[1], [title]);
    }

    #[tokio::test]
    async fn the_end_is_only_for_who_may_hear_it() {
        // With the same sources for the email, and with others.
        for others in [false, true] {
            let mut story = Story::new(BALANCED).await;
            for n in 0..20 {
                story.ban(0, &format!("192.0.2.{n}")).await;
            }
            story.look(0).await;
            story.settled().await;
            let sources = &mut Arc::get_mut(&mut story.app).unwrap().settings.sources;
            sources[1].allowed_destinations = Some(vec!["email".into()]);
            if others {
                sources[0].allowed_destinations = Some(vec!["chat".into()]);
            }
            story.watch = Watch::default();
            story
                .watch
                .look(&story.app, at(90), &TimeZone::UTC)
                .await
                .unwrap();
            assert!(story.surge().await.is_none());
            assert_eq!(story.chat(90).await, None, "{others}");
        }
    }

    #[tokio::test]
    async fn one_that_changes_later_counts_as_it_is_now() {
        let mut story = Story::new(BALANCED).await;
        story.attack(0, "192.0.2.1", "ssh-bf", false).await;
        story.look(0).await;
        story.look(3).await;
        story.attacks = 0;
        story.attack(4, "192.0.2.1", "ssh-bf", true).await;
        let title = "Attacks blocked on Jan 16: 1 from 1 address";
        assert_eq!(story.look(4).await[0], [title]);
        assert_eq!(story.watch.hits.len(), 1);
    }

    #[tokio::test]
    async fn one_of_many_sources_is_not_opened_again_and_again() {
        let mut story = Story::new(BALANCED).await;
        story.settled().await;
        let app = Arc::get_mut(&mut story.app).unwrap();
        for (source, letter) in app.settings.sources.iter_mut().zip(["a", "b"]) {
            source.name = letter.repeat(900);
        }
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        assert_eq!(story.look(0).await[1], [SURGE]);
        let id = story.surge().await.unwrap().id;
        assert_eq!(story.look(1).await[1], [""; 0]);
        assert_eq!(story.surge().await.unwrap().id, id);
        // It is closed if nothing sees attacks any more.
        Arc::get_mut(&mut story.app)
            .unwrap()
            .settings
            .sources
            .clear();
        story.look(2).await;
        assert!(story.surge().await.is_none());
    }

    #[tokio::test]
    async fn it_counts_what_an_attack_says_now() {
        let mut story = Story::new(BALANCED).await;
        for blocked in [false, true] {
            story.attacks = 0;
            story.attack(0, "192.0.2.1", "ssh-bf", blocked).await;
            story.look(0).await;
            let hits: Vec<_> = story
                .watch
                .hits
                .iter()
                .map(|(_, hit)| hit.outcome)
                .collect();
            let now = if blocked {
                Outcome::Blocked
            } else {
                Outcome::Allowed
            };
            assert_eq!(hits, [now]);
        }
    }

    #[tokio::test]
    async fn it_has_the_nature_that_its_sources_have() {
        let nature = "nature = \"degradation\"";
        let mut story = Story::with([nature, nature], BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        assert_eq!(story.surge().await.unwrap().nature, Nature::Degradation);
    }

    #[tokio::test]
    async fn the_days_that_it_was_off_are_told_later() {
        let mut story = Story::new(BALANCED).await;
        story.look(0).await;
        story.attack(1, "192.0.2.1", "ssh-bf", true).await;
        story.attack(1_441, "192.0.2.2", "ssh-bf", true).await;
        // It was off, or could not look, for more than a day.
        story.watch = Watch::default();
        let days = |titles: &[String]| {
            let mut days: Vec<_> = titles.iter().map(|t| t[19..25].to_owned()).collect();
            days.sort();
            days
        };
        let [chat, email] = story.look(3 * 1_440 + 5).await;
        assert_eq!(days(&chat), ["Jan 16", "Jan 17"]);
        assert_eq!(days(&email), ["Jan 16", "Jan 17"]);
        story.watch = Watch::default();
        assert_eq!(story.look(3 * 1_440 + 7).await, [[""; 0]; 2]);
    }

    #[tokio::test]
    async fn one_that_is_written_late_counts_once() {
        let mut story = Story::new(BALANCED).await;
        story.attack(10, "192.0.2.1", "ssh-bf", true).await;
        story.look(10).await;
        story.attack(9, "192.0.2.2", "ssh-bf", true).await;
        for minute in [10, 11, 12] {
            story.look(minute).await;
            let ats: Vec<_> = story.watch.hits.iter().map(|(_, hit)| hit.at).collect();
            assert_eq!(ats, [at(9), at(10)], "{minute}");
        }
    }

    #[tokio::test]
    async fn a_test_is_told_as_always() {
        let mut story = Story::new(BALANCED).await;
        story.attack(0, "192.0.2.1", "x", true).await;
        story.look(0).await;
        let test = Details::new("t", Nature::Security, Severity::Info, "A test")
            .label("ip", "192.0.2.2")
            .label("scenario", EXAMPLE);
        let source = &story.app.settings.sources[0];
        let events = vec![Event::Notice(test)];
        story.app.ingest_at(source, events, at(1)).await.unwrap();
        assert_eq!(story.look(1).await, [["A test"], ["A test"]]);
    }

    #[tokio::test]
    async fn who_is_on_it_does_not_hear_that_it_doubles() {
        let mut story = Story::new(BALANCED).await;
        for n in 0..20 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        story.look(0).await;
        let id = story.surge().await.unwrap().id;
        let (target, on_it) = (
            crate::store::Target::Incident(id),
            crate::store::Action::Acknowledge,
        );
        let done = story
            .app
            .store
            .act(None, target, on_it, "Mira", at(1))
            .await;
        assert!(done.unwrap());
        for n in 0..40 {
            story.ban(15, &format!("198.51.100.{n}")).await;
        }
        assert_eq!(story.look(16).await, [[""; 0]; 2]);
        let surge = story.surge().await.unwrap();
        assert!(
            surge
                .summary
                .starts_with("At most in 15 minutes: 40 addresses"),
            "{}",
            surge.summary
        );
    }

    #[test]
    fn what_is_usual_does_not_make_an_alert() {
        let hit = |minute: i64, address: i64| Hit {
            source: "crowdsec".into(),
            at: at(minute),
            kind: "SSH".into(),
            address: address.to_string(),
            outcome: Outcome::Blocked,
            target: None,
            country: None,
        };
        // Four addresses in each window, one of them twice.
        let hits: Vec<_> = (0..96)
            .flat_map(|w| {
                [(0, 0), (1, 1), (2, 2), (3, 3), (4, 3)].map(|(m, a)| hit(w * 15 + m, w * 9 + a))
            })
            .collect();
        let hits: Vec<_> = hits.iter().collect();
        assert_eq!(usual(&hits, at(0), at(1_440)), 4.0);
        assert_eq!(most(&hits, at(1_439), at(1_439)), 4);
        // Those that end in between too, and not only now.
        assert_eq!(most(&hits, at(1_470), at(1_470)), 0);
        assert_eq!(most(&hits, at(1_439), at(1_470)), 4);
    }

    #[test]
    fn the_same_attack_has_one_type_in_both_tools() {
        for (label, name, kind) in [
            ("jail", "sshd", "SSH"),
            ("scenario", "crowdsecurity/ssh-slow-bf", "SSH"),
            ("scenario", "crowdsecurity/http-probing", "Web"),
            ("jail", "nginx-botsearch", "Web"),
            ("jail", "postfix-sasl", "Mail"),
            (
                "scenario",
                "crowdsecurity/iptables-scan-multi_ports",
                "iptables-scan-multi_ports",
            ),
        ] {
            let labels = [(label.to_owned(), name.to_owned())].into();
            assert_eq!(super::super::kind(&labels).as_deref(), Some(kind));
        }
        assert_eq!(super::super::kind(&BTreeMap::new()), None);
    }

    #[tokio::test]
    async fn many_addresses_at_once_are_one_alert_and_another_if_they_double() {
        let mut story = Story::new(BALANCED).await;
        for n in 0..19 {
            story.ban(0, &format!("192.0.2.{n}")).await;
        }
        // The same one again, in the other tool.
        story.attack(0, "192.0.2.1", "ssh-bf", true).await;
        assert!(!story.look(0).await[1].contains(&SURGE.to_owned()));
        story.attack(1, "192.0.2.99", "ssh-slow-bf", true).await;
        let [chat, email] = story.look(1).await;
        assert!(chat.contains(&SURGE.to_owned()));
        assert_eq!(email, [SURGE]);
        // It is not told again while it grows, but once that a while went by.
        for n in 0..40 {
            story.ban(10, &format!("198.51.100.{n}")).await;
        }
        assert_eq!(story.look(10).await, [[""; 0]; 2]);
        assert_eq!(story.look(16).await, [[SURGE], [SURGE]]);
        // It is over an hour after there were that many.
        for minute in [30, 60, 80] {
            story.look(minute).await;
            assert!(story.surge().await.is_some(), "{minute}");
        }
        story.look(86).await;
        assert!(story.surge().await.is_none());
    }
}
