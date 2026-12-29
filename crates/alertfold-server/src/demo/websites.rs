//! What the two Gatus of the demo would say of each website. They fail when the alerts of
//! the story say that they do.

use jiff::{SignedDuration, Timestamp};

use crate::{
    checks::{Check, Condition, Reading},
    incident::Span,
    settings::Settings,
    store::{self, Filter, Store},
};

use alertfold_sdk::Nature;

struct Website {
    name: &'static str,
    group: &'static str,
    /// How long it takes from each place, in milliseconds.
    takes: [i64; 2],
    /// Days until its certificate ends.
    certificate: i64,
}

const WEBSITES: &[Website] = &[
    website("shop", "shop", [142, 388], 71),
    website("api", "shop", [61, 294], 71),
    website("media", "shop", [38, 47], 64),
    website("wiki", "internal", [210, 455], 12),
    website("status", "internal", [55, 241], 58),
    website("mail", "internal", [18, 199], 83),
];

const fn website(
    name: &'static str,
    group: &'static str,
    takes: [i64; 2],
    certificate: i64,
) -> Website {
    Website {
        name,
        group,
        takes,
        certificate,
    }
}

/// Fewer the older they are: they are only seen by hour, and each round makes them again.
pub async fn month_before(
    store: &dyn Store,
    settings: &Settings,
    now: Timestamp,
) -> store::Result<()> {
    let mut times = Vec::new();
    let mut minute = 30 * 24 * 60;
    while minute > 0 {
        times.push(now - SignedDuration::from_mins(minute));
        minute -= match minute {
            ..=120 => 1,
            121..=2_880 => 10,
            _ => 30,
        };
    }
    times.push(now);
    tell(store, settings, &times, now).await
}

pub async fn minute(store: &dyn Store, settings: &Settings, now: Timestamp) -> store::Result<()> {
    tell(store, settings, &[now], now).await
}

async fn tell(
    store: &dyn Store,
    settings: &Settings,
    times: &[Timestamp],
    now: Timestamp,
) -> store::Result<()> {
    let Some(from) = times.first() else {
        return Ok(());
    };
    let sources = settings
        .sources
        .iter()
        .filter(|source| source.read.is_some());
    let mut spans = Vec::new();
    for source in sources.clone() {
        let filter = Filter {
            source: Some(source.name.clone()),
            ..Filter::default()
        };
        spans.extend(store.spans(*from, filter, u32::MAX).await?);
    }
    for (place, source) in sources.enumerate() {
        // What the first one cannot reach is down, and nobody can.
        let of = |website: &Website, nature| {
            let its = spans
                .iter()
                .filter(move |span: &&Span| span.nature == nature);
            let seen = its.filter(|span| span.source == source.name || span.source == "gatus");
            let seen = seen.filter(|span| span.service.as_deref() == Some(website.name));
            seen.map(|span| (span.start, span.end)).collect::<Vec<_>>()
        };
        let mut readings = Vec::new();
        for website in WEBSITES {
            let (outages, slow) = (
                of(website, Nature::Outage),
                of(website, Nature::Degradation),
            );
            // Also when each one began and ended, or the short ones would not be seen.
            let changes = outages.iter().chain(&slow);
            let changes = changes.flat_map(|(from, to)| [Some(*from), *to]).flatten();
            let mut all: Vec<_> = changes.filter(|at| from <= at && *at <= now).collect();
            all.extend(times);
            all.sort_unstable();
            all.dedup();
            let checks: Vec<_> = all
                .into_iter()
                .map(|at| {
                    let during = |spans: &[(Timestamp, Option<Timestamp>)]| {
                        let mut spans = spans.iter();
                        spans.any(|(from, to)| *from <= at && to.is_none_or(|to| at < to))
                    };
                    let ok = !during(&outages);
                    let odd = (at.as_second() / 60 * 7_919).rem_euclid(97);
                    let usual = website.takes[place.min(1)];
                    let took = usual + usual * odd / 300;
                    Check {
                        at,
                        copy: "10.20.0.51".to_owned(),
                        ok,
                        took: if during(&slow) { 3_400 + odd * 7 } else { took },
                        why: if ok { "" } else { "[STATUS] (502) == 200" }.to_owned(),
                    }
                })
                .collect();
            let ok = checks.last().is_none_or(|check| check.ok);
            let status = if ok {
                "[STATUS] == 200"
            } else {
                "[STATUS] (502) == 200"
            };
            let condition = |text: &str, ok| Condition {
                text: text.to_owned(),
                ok,
            };
            readings.push(Reading {
                missing: Vec::new(),
                site: format!("{}_{}", website.group, website.name),
                name: website.name.to_owned(),
                team: website.group.to_owned(),
                checks,
                conditions: vec![(
                    "10.20.0.51".to_owned(),
                    vec![
                        condition(status, ok),
                        condition("[RESPONSE_TIME] < 5000", true),
                    ],
                )],
                certificate_until: now
                    .checked_add(SignedDuration::from_hours(website.certificate * 24 + 9))
                    .ok(),
            });
        }
        store.keep_checks(&source.name, readings, now).await?;
    }
    Ok(())
}
