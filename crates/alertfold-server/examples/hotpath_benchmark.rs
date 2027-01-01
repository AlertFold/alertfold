//! What Alertfold does with an alert, from what the tool sends to the message that
//! tells it, to know when a change makes it do more work. It is always the same work:
//! the time is invented, the store is in memory and nothing leaves.
//!
//! `cargo run --release -p alertfold --example hotpath_benchmark --features hotpath-alloc`

use std::{error::Error, fs, hint::black_box, path::Path, sync::Arc};

use alertfold::{
    channels::{
        telegram,
        template::{Own, Templates},
    },
    grouping::{Grouping, GroupingConfig},
    incident::Group,
    routing,
    settings::{Destination, Job, Pages, Route, Server, Settings, Silence, Source, SourceKind},
    sources,
    store::{Filter, Next, Routed, Sqlite, Store},
    subjects::Known,
};
use alertfold_sdk::{Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp};

/// How many times all the tools send everything.
const ROUNDS: usize = 10;
/// 2026-01-01, in seconds.
const START: i64 = 1_767_225_600;
/// Between one payload and the next.
const STEP: SignedDuration = SignedDuration::from_mins(1);

/// What a tool sends. The file of GitHub is `order-event-what.json`.
struct Payload {
    source: usize,
    github_event: Option<String>,
    body: Vec<u8>,
}

fn source(name: &str) -> Result<Source, Box<dyn Error>> {
    let kind: SourceKind = serde_json::from_value(name.into())?;
    let jobs = if kind == SourceKind::Jobs {
        vec![Job {
            name: "backup-db-1".to_owned(),
            max_silence: Silence::try_from("26h".to_owned())?,
            severity: Severity::Critical,
            server: Some("db-1".to_owned()),
        }]
    } else {
        Vec::new()
    };
    Ok(Source {
        name: name.to_owned(),
        kind,
        token: "benchmark".into(),
        nature: None,
        allowed_natures: None,
        success_notices: false,
        allowed_destinations: None,
        stale_after_hours: None,
        metrics_url: None,
        read: None,
        jobs,
        checks: Vec::new(),
    })
}

fn destination(name: &str) -> Destination {
    Destination {
        name: name.to_owned(),
        telegram: None,
        webhook: None,
        email: None,
        ntfy: None,
        gotify: None,
        discord: None,
        slack: None,
        grouping: None,
    }
}

/// The payloads of the tests, in the order in which they are sent.
fn read_fixtures() -> Result<(Vec<Source>, Vec<Payload>), Box<dyn Error>> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let list = |folder: &Path| -> Result<Vec<_>, std::io::Error> {
        let mut paths = fs::read_dir(folder)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        Ok(paths)
    };
    let (mut sources, mut payloads) = (Vec::new(), Vec::new());
    for folder in list(&folder)? {
        let kind = folder.file_name().unwrap_or_default().to_string_lossy();
        for file in list(&folder)? {
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            if name == "expected.json" {
                continue;
            }
            let event = name.trim_end_matches(".json").split('-').nth(1);
            payloads.push(Payload {
                source: sources.len(),
                github_event: event.filter(|_| kind == "github").map(str::to_owned),
                body: fs::read(&file)?,
            });
        }
        sources.push(source(&kind)?);
    }
    Ok((sources, payloads))
}

fn settings(sources: Vec<Source>) -> Settings {
    let route = |destination: &str, min_severity| Route {
        natures: None,
        sources: None,
        min_severity,
        destinations: vec![destination.to_owned()],
    };
    Settings {
        page: None,
        retention_days: 90,
        sources,
        destinations: vec![destination("alone"), destination("grouped")],
        routes: vec![
            route("alone", Severity::Warning),
            route("grouped", Severity::Info),
        ],
        places: Vec::new(),
        servers: vec![Server {
            name: "app-1".to_owned(),
            aliases: vec!["10.20.0.21".to_owned()],
            sites: vec!["shop.example.com".to_owned()],
        }],
        pages: Pages::default(),
        demo: false,
        per_source_only: false,
    }
}

/// Writes the messages that a destination is missing, and the store notes them down. It is
/// less than what its worker does, which also plans if to send, edit or say nothing, and
/// settles what is left for later: here all of them are written.
async fn deliver(
    store: &Sqlite,
    templates: &Templates,
    destination: &str,
    grouping: &Arc<Grouping>,
    now: Timestamp,
) -> Result<usize, Box<dyn Error>> {
    let mut messages = 0;
    let refs = || vec!["1".to_owned()];
    while let Some(next) = store
        .next_pending(destination, Arc::clone(grouping), now)
        .await?
    {
        messages += 1;
        match next {
            Next::One(pending) => {
                black_box(templates.standard(&pending.incident));
                store.delivered(destination, &pending, refs()).await?;
            }
            Next::Group(mut pending) => {
                let members = pending.members.iter();
                black_box(templates.standard_group(&Group {
                    id: pending.id,
                    nature: pending.nature,
                    incidents: members.map(|member| member.incident.clone()).collect(),
                    news: Severity::Info,
                    list: 15,
                    page: None,
                }));
                // The first message makes a sound, and the others change it.
                pending.sounded = pending.refs.is_empty().then_some(now);
                let not_before = now.checked_add(SignedDuration::from_secs(10))?;
                store
                    .group_delivered(destination, pending, refs(), not_before)
                    .await?;
            }
        }
    }
    Ok(messages)
}

#[tokio::main(flavor = "current_thread")]
#[hotpath::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (sources, payloads) = read_fixtures()?;
    let settings = settings(sources);
    let known = Known::new(&settings.servers)?;
    let store = Sqlite::in_memory()?;
    let destinations = [
        ("alone", Arc::default()),
        ("grouped", Arc::new(GroupingConfig::default().rules(true))),
    ];
    let templates = Templates::new(&telegram::DIALECT, "benchmark", Own::default());
    let mut now = Timestamp::from_second(START)?;
    let (mut events, mut messages) = (0, 0);
    let read = |payload: &Payload| {
        let source = &settings.sources[payload.source];
        sources::parse(source, payload.github_event.as_deref(), &payload.body)
    };
    // Some tools do not say when, and reading them looks at the clock. The store always
    // gets what was read here, or what changes from one round to the next would not be
    // the same each time.
    let first = payloads.iter().map(read).collect::<Result<Vec<_>, _>>()?;

    for _ in 0..ROUNDS {
        for (payload, sent) in payloads.iter().zip(&first) {
            now = now.checked_add(STEP)?;
            let source = &settings.sources[payload.source];
            events += black_box(read(payload)?).len();
            let routed = sent.iter().cloned().map(|event| {
                let hosts = known.hosts_of(&event);
                let event = known.read(event);
                let destinations = match &event {
                    Event::Firing(details) | Event::Notice(details) => {
                        routing::destinations(&settings, source, details)
                    }
                    Event::Resolved { .. } => Vec::new(),
                };
                Routed {
                    copy: None,
                    event,
                    hosts,
                    destinations,
                }
            });
            store.ingest(&source.name, routed.collect(), now).await?;
            for (name, grouping) in &destinations {
                messages += deliver(&store, &templates, name, grouping, now).await?;
            }
        }
        // As the page does when somebody looks at it.
        for open in [true, false] {
            let filter = Filter {
                nature: (!open).then_some(Nature::Outage),
                ..Filter::default()
            };
            black_box(store.incidents(open, filter, 100).await?);
        }
        black_box(store.tallies().await?);
    }
    println!("{events} events, {messages} messages");
    Ok(())
}
