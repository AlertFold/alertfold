//! `alertfold demo`: the real Alertfold with an invented company, for anybody to try.
//! It keeps everything in memory, sends nothing and starts over every so often.
//!
//! What happened before and what will happen are one story ([`story`]). The past is
//! told to the store at once, with the time each thing had, and the rest when it is
//! its time.

mod metrics;
mod story;
mod websites;

use std::{
    net::SocketAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use axum::{Router, extract::Request};
use jiff::{SignedDuration, Timestamp};
use tokio::{sync::watch, task::JoinSet};
use tower::ServiceExt;
use tracing::{error, info, warn};

use self::{
    metrics::Meter,
    story::{Step, What},
};
use crate::{
    app::{App, StartError},
    config::{Config, ConfigError, SecretRef},
    http,
    settings::{Secret, SourceKind},
    store::{Filter, Routed, Sqlite, Store, StoreError, Target},
    subjects::Known,
};

/// How long until it starts over. The pages say it too.
const ROUND: SignedDuration = SignedDuration::from_mins(30);
const SETTINGS: &str = include_str!("demo.toml");

/// The pages, which are always those of the current round. The messages link to `page`.
pub async fn router(
    page: String,
    stop: watch::Receiver<bool>,
) -> Result<(Router, JoinSet<()>), StartError> {
    every(ROUND, page, stop).await
}

/// Where a browser of this computer finds what listens there.
pub fn page(listen: SocketAddr) -> String {
    let port = listen.port();
    match listen.ip() {
        ip if ip.is_unspecified() => format!("http://127.0.0.1:{port}"),
        _ => format!("http://{listen}"),
    }
}

async fn every(
    length: SignedDuration,
    page: String,
    stop: watch::Receiver<bool>,
) -> Result<(Router, JoinSet<()>), StartError> {
    let first = Round::start(&page).await?;
    let current = Arc::new(RwLock::new(first.router()));
    let pages = Arc::clone(&current);
    let router = Router::new().fallback(move |request: Request| {
        let round = pages.read().unwrap_or_else(PoisonError::into_inner).clone();
        round.oneshot(request)
    });
    let mut tasks = JoinSet::new();
    tasks.spawn(rounds(first, length, page, current, stop));
    Ok((router, tasks))
}

async fn rounds(
    mut round: Round,
    length: SignedDuration,
    page: String,
    current: Arc<RwLock<Router>>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = wait(round.start + length) => {}
            () = round.live() => {}
            _ = stop.changed() => return,
        }
        // The old one answers until there is another.
        match Round::start(&page).await {
            Ok(next) => {
                *current.write().unwrap_or_else(PoisonError::into_inner) = next.router();
                round = next;
                info!("the demo started over");
            }
            Err(error) => {
                error!(%error, "the demo cannot start over");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

/// An Alertfold of its own, with its data. What it runs ends with it.
struct Round {
    app: Arc<App>,
    start: Timestamp,
    /// What is still to happen.
    next: Vec<Step>,
    meter: Meter,
    _stop: watch::Sender<bool>,
    _tasks: JoinSet<()>,
}

impl Round {
    async fn start(page: &str) -> Result<Self, StartError> {
        let mut config = Config::parse(SETTINGS)?.with_secrets(|secret| invent(&secret))?;
        config.settings.demo = true;
        config.settings.page = Some(page.to_owned());
        let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory()?);
        let start = Timestamp::now();
        let mut steps = story::all();
        let next = steps.split_off(steps.partition_point(|step| step.at <= SignedDuration::ZERO));
        let known = Known::new(&config.settings.servers).map_err(ConfigError::Invalid)?;
        for step in steps {
            before(&*store, &known, step, start).await?;
        }
        for source in &config.settings.sources {
            for job in &source.jobs {
                let last = start - SignedDuration::from_mins(47);
                let activity = format!("{}/{}", source.name, job.name);
                store.ingest(&activity, Vec::new(), last).await?;
            }
        }
        websites::month_before(&*store, &config.settings, start).await?;
        let (stop, stopped) = watch::channel(false);
        let (app, tasks) = App::start(config.access, config.settings, store, &stopped).await?;
        let mut meter = Meter::default();
        for engine in &app.engines {
            meter.day_before(engine, start);
        }
        for reader in &app.readers {
            reader.take(1, start);
        }
        Ok(Self {
            app,
            start,
            next,
            meter,
            _stop: stop,
            _tasks: tasks,
        })
    }

    fn router(&self) -> Router {
        http::router(Arc::clone(&self.app))
    }

    /// Goes on with the story, and never ends.
    async fn live(&mut self) {
        for step in std::mem::take(&mut self.next) {
            wait(self.start + step.at).await;
            if let Err(error) = self.happens(step).await {
                warn!(%error, "a step of the demo failed");
            }
        }
        std::future::pending().await
    }

    async fn happens(&mut self, step: Step) -> Result<(), StoreError> {
        let now = Timestamp::now();
        match step.what {
            What::Metrics => {
                for engine in &self.app.engines {
                    self.meter.minute(engine, now);
                }
                websites::minute(&*self.app.store, &self.app.settings, now).await?;
                for reader in &self.app.readers {
                    reader.take(1, now);
                }
            }
            What::Tells(event) => {
                let sources = &self.app.settings.sources;
                if let Some(source) = sources.iter().find(|source| source.name == step.source) {
                    if source.kind == SourceKind::Jobs {
                        self.app.jobs.report(&self.app, source, vec![event]).await?;
                    } else {
                        self.app.ingest(source, vec![event]).await?;
                    }
                }
            }
            // Only visitors do things while they look.
            What::Does { .. } | What::GoesQuiet => {}
        }
        Ok(())
    }
}

/// Something that had already happened when the round started. No destination hears
/// of it: that would be thousands of messages.
async fn before(
    store: &dyn Store,
    known: &Known,
    step: Step,
    start: Timestamp,
) -> Result<(), StoreError> {
    let at = start + step.at;
    match step.what {
        What::Tells(event) => {
            let destinations = Vec::new();
            let told = Routed {
                copy: None,
                hosts: known.hosts_of(&event),
                event: known.read(event),
                destinations,
            };
            store.ingest(step.source, vec![told], at).await
        }
        What::Does { title, action, who } => {
            let filter = Filter {
                source: Some(step.source.to_owned()),
                ..Filter::default()
            };
            let open = store.incidents(true, filter, u32::MAX).await?;
            if let Some(incident) = open.iter().find(|incident| incident.title == title) {
                let target = Target::Incident(incident.id);
                store.act(None, target, action, who, at).await?;
            }
            Ok(())
        }
        What::GoesQuiet => store.close_quiet(step.source, at, at).await.map(|_| ()),
        What::Metrics => Ok(()),
    }
}

async fn wait(until: Timestamp) {
    let left = until.duration_since(Timestamp::now());
    tokio::time::sleep(left.try_into().unwrap_or(Duration::ZERO)).await;
}

/// Nobody knows the tokens, so nobody can send anything to the demo.
fn invent(secret: &SecretRef) -> Result<Secret, ConfigError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| ConfigError::Invalid(error.to_string()))?;
    let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(match secret {
        SecretRef::Env(name) if name == "DISCORD" => {
            Secret::from(&*format!("https://discord.com/api/webhooks/1/{token}"))
        }
        SecretRef::Env(name) if name == "SLACK" => Secret::from(&*format!("xoxb-{token}")),
        _ => Secret::from(&*token),
    })
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Event;

    use super::*;
    use crate::channels::Given;
    use crate::incident::Status;

    const PAGE: &str = "http://127.0.0.1:8080";

    #[test]
    fn the_page_is_one_that_a_browser_can_open() {
        let of = |listen: &str| page(listen.parse().unwrap());
        assert_eq!(of("127.0.0.1:8080"), PAGE);
        assert_eq!(of("0.0.0.0:8080"), PAGE);
        assert_eq!(of("[::]:8080"), PAGE);
        assert_eq!(of("192.0.2.7:9000"), "http://192.0.2.7:9000");
        assert_eq!(of("[::1]:9000"), "http://[::1]:9000");
    }

    #[test]
    fn the_story_can_be_told() {
        let settings = Config::parse(SETTINGS).unwrap().settings;
        let steps = story::all();
        assert!(steps.is_sorted_by_key(|step| step.at));
        for step in steps {
            assert!(step.at < ROUND);
            assert!(settings.sources.iter().any(|s| s.name == step.source));
            if let What::Tells(event) = step.what {
                event.validate().unwrap();
                if let Event::Firing(details) | Event::Notice(details) = event {
                    for link in details.links {
                        assert!(link.url.contains(".example.com/"), "{}", link.url);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn there_is_much_to_see_and_nothing_leaves() {
        let round = Round::start(PAGE).await.unwrap();
        let app = &round.app;
        let tallies = app.store.tallies().await.unwrap();
        for source in &app.settings.sources {
            assert!(tallies.iter().any(|t| t.source == source.name));
        }
        let count = |status| {
            let alike = tallies.iter().filter(|t| t.status == status);
            alike.map(|t| t.count).sum::<usize>()
        };
        assert!((5..=11).contains(&count(Status::Open)));
        assert!(count(Status::Resolved) > 300 && count(Status::Notice) > 1_000);

        let filter = Filter::default();
        let open = app.store.incidents(true, filter, 100).await.unwrap();
        assert!(open.iter().any(|i| i.acknowledged_by.is_some()));
        assert!(open.iter().any(|i| i.silenced.is_some()));
        for channel in &app.channels {
            channel.send(&open[0]).await.unwrap();
            assert!(channel.send_test(&open[0], Given::default()).await.is_err());
        }
    }

    #[tokio::test]
    async fn each_round_is_the_same_as_the_first() {
        let (one, other) = (
            Round::start(PAGE).await.unwrap(),
            Round::start(PAGE).await.unwrap(),
        );
        let open = |round: &Round| {
            let store = Arc::clone(&round.app.store);
            async move { store.incidents(true, Filter::default(), 100).await.unwrap() }
        };
        let changed = open(&one).await[0].id;
        let act = crate::store::Action::Acknowledge;
        let target = Target::Incident(changed);
        let now = Timestamp::now();
        assert!(
            one.app
                .store
                .act(None, target, act, "Somebody", now)
                .await
                .unwrap()
        );
        let is = |list: Vec<crate::incident::Incident>| {
            let found = list.into_iter().find(|incident| incident.id == changed);
            found.unwrap().acknowledged_by
        };
        assert_eq!(is(open(&one).await).as_deref(), Some("Somebody"));
        assert_eq!(is(open(&other).await), None);
    }

    #[tokio::test]
    async fn the_lists_come_in_pages() {
        let round = Round::start(PAGE).await.unwrap();
        let ask = async |path: &str| {
            let request = Request::get(path).body(axum::body::Body::empty()).unwrap();
            let router = crate::http::router(Arc::clone(&round.app));
            let response = router.oneshot(request).await.unwrap();
            assert!(response.status().is_success(), "{path}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
            serde_json::from_slice::<serde_json::Value>(&body.unwrap()).unwrap()
        };
        let ids = |rows: &serde_json::Value| {
            let rows = rows.as_array().unwrap().iter();
            rows.map(|row| row["id"].as_i64().unwrap())
                .collect::<Vec<_>>()
        };
        let alerts = "/api/v1/incidents?open=false&status=resolved&rows=true";
        let all = ask(&format!("{alerts}&limit=100")).await;
        let second = ask(&format!("{alerts}&limit=50&skip=50")).await;
        assert_eq!(ids(&all)[50..], ids(&second));
        assert!(second[0]["title"].is_string() && second[0].get("labels").is_none());

        let attacks = "/api/v1/attacks/list?days=30";
        let all = ask(&format!("{attacks}&limit=100")).await;
        let second = ask(&format!("{attacks}&limit=50&skip=50")).await;
        assert_eq!(ids(&all["rows"])[50..], ids(&second["rows"]));

        let addresses = ask("/api/v1/attacks/addresses?days=30&limit=3").await;
        assert_eq!(addresses["rows"].as_array().unwrap().len(), 3);
        let small = ask("/api/v1/attacks?days=30&limit=2").await;
        assert_eq!(ids(&small["attacks"]).len(), 2);
        let hours = ask("/api/v1/attacks/hours?days=30").await;
        assert_eq!(hours["counts"], small["counts"]);
        assert_eq!(hours["hours"], small["hours"]);
    }

    #[tokio::test]
    async fn what_visitors_do_is_forgotten() {
        let (_stop, stopped) = watch::channel(false);
        let length = SignedDuration::from_secs(4);
        let (router, _tasks) = every(length, PAGE.to_owned(), stopped).await.unwrap();
        let ask = async |method: &str, path: &str, body: &'static str| {
            let request = Request::builder().method(method).uri(path);
            let request = request.header("content-type", "application/json");
            let request = request.body(axum::body::Body::from(body)).unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert!(response.status().is_success(), "{}", response.status());
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
            serde_json::from_slice::<serde_json::Value>(&body.unwrap()).unwrap()
        };
        let open = "/api/v1/incidents?open=true";
        let id = ask("GET", open, "").await[0]["id"].clone();
        let (page, act) = (
            format!("/api/v1/incidents/{id}"),
            format!("/api/v1/incidents/{id}/actions"),
        );
        ask("POST", &act, r#"{"action":"acknowledge"}"#).await;
        let who = async || ask("GET", &page, "").await["incident"]["acknowledged_by"].clone();
        assert_eq!(who().await, "Somebody");
        let forgotten = async {
            while !who().await.is_null() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        // Another round can take a minute to be ready where many tests run at once.
        let patience = Duration::from_secs(300);
        let result = tokio::time::timeout(patience, forgotten).await;
        result.expect("the demo has not started over: the next round failed or is too slow");
    }
}
