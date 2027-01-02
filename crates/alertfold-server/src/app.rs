//! Puts the pieces together from the configuration.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
};
use tracing::{info, warn};

use crate::{
    channels::{
        Channel, Muted,
        discord::Discord,
        email::Email,
        gotify::Gotify,
        http_client,
        ntfy::Ntfy,
        recipients::{self, Changed},
        slack::Slack,
        telegram::{
            Telegram,
            onboarding::{self, Inbox, Listener},
        },
        webhook::Webhook,
    },
    config::{Access, Config, ConfigError, MIN_KEY_LENGTH, MIN_PASSWORD_LENGTH},
    grouping::{Attacks, Grouping},
    jobs::{self, Jobs},
    modules::{
        attacks::{
            self,
            watch::{Audience, Listens},
        },
        crowdsec::health::Engine,
        websites::reader::Reader,
    },
    routing,
    settings::{Destination, Secret, Settings, Source, SourceKind},
    sources::github,
    store::{Report, Routed, Sqlite, Store, StoreError},
    subjects::Known,
    worker::Worker,
};

type Hash = [u8; 32];

/// How much longer than the others what could not be delivered is kept.
const UNDELIVERED: SignedDuration = SignedDuration::from_hours(30 * 24);
/// How long a copy that reported something can be silent once it is over for another one.
/// More than a day, for those that repeat what is going on once a day.
const LEFT_AFTER: SignedDuration = SignedDuration::from_hours(48);
/// After a start, the copies may still have to say what they could not while it was down.
const HEARD_AFTER: Duration = Duration::from_secs(60 * 60);
/// Anybody can send what nobody knows, so the log has one line for all of it.
const BETWEEN_STRANGERS: Duration = Duration::from_secs(60);

pub struct App {
    pub access: Access,
    pub settings: Settings,
    known: Known,
    pub store: Arc<dyn Store>,
    /// One per source, in the same order.
    tokens: Vec<Hash>,
    password: Option<Hash>,
    bells: Vec<Arc<Notify>>,
    /// One per destination, in the same order.
    pub channels: Vec<Arc<dyn Channel>>,
    /// How each destination shares its messages, in the same order.
    groupings: Vec<Arc<Grouping>>,
    /// Each CrowdSec that says how it is doing.
    pub engines: Vec<Arc<Engine>>,
    /// Each source that is read to know how the websites are.
    pub readers: Vec<Arc<Reader>>,
    pub jobs: Jobs,
    /// When the playground last sent something.
    pub last_test: Mutex<Option<Instant>>,
    /// Requests with the token or the signature of no source, since the log last said so.
    pub(crate) strangers: AtomicU64,
    /// By the name in the address, for the bots that have a webhook.
    inboxes: HashMap<String, Inbox>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("configuration: {0}")]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("http client: {0}")]
    Http(#[from] reqwest::Error),
}

/// GitHub cannot send a token, and TLS hooks may sign instead.
fn may_sign(source: &Source) -> bool {
    matches!(source.kind, SourceKind::Github | SourceKind::Tls)
}

impl App {
    /// Starts a worker per destination, which end after `stop` changes.
    pub async fn start(
        access: Access,
        settings: Settings,
        store: Arc<dyn Store>,
        stop: &watch::Receiver<bool>,
    ) -> Result<(Arc<Self>, JoinSet<()>), StartError> {
        settings.validate().map_err(ConfigError::Invalid)?;
        let known = Known::new(&settings.servers).map_err(ConfigError::Invalid)?;
        long_secrets(&access, &settings)?;
        let tokens = tokens(&settings.sources)?;
        let password = access.password.as_ref();
        let password = password.map(|password| hash(password.expose()));

        let http = http_client()?;
        let (mut workers, mut telegrams) = (Vec::new(), Vec::new());
        for destination in &settings.destinations {
            let bell: Arc<Notify> = Arc::default();
            let channel: Arc<dyn Channel> = match channel(destination, &http, &store)? {
                // Before anything that could listen to a bot.
                Built::Telegram(telegram) if settings.demo => Arc::new(Muted(telegram)),
                Built::Other(channel) if settings.demo => Arc::new(Muted(channel)),
                Built::Telegram(telegram) => {
                    telegrams.push((Arc::clone(&telegram), Arc::clone(&bell)));
                    telegram
                }
                Built::Other(channel) => channel,
            };
            let grouping = destination.grouping.as_ref();
            let grouping = grouping.map(|g| g.rules(channel.can_edit()));
            let grouping = Arc::new(grouping.unwrap_or_default());
            let (store, destination) = (Arc::clone(&store), destination.name.clone());
            workers.push(Worker {
                store,
                destination,
                channel,
                page: settings.page.clone(),
                grouping,
                bell,
                clock: Arc::new(Timestamp::now),
            });
        }
        let bells: Vec<_> = workers
            .iter()
            .map(|worker| Arc::clone(&worker.bell))
            .collect();
        let mut listeners = onboarding::listeners(&telegrams, &bells)?;
        let inboxes = listeners
            .iter_mut()
            .filter_map(Listener::open_webhook)
            .collect();

        let groupings = workers
            .iter()
            .map(|worker| Arc::clone(&worker.grouping))
            .collect();
        let channels = workers
            .iter()
            .map(|worker| Arc::clone(&worker.channel))
            .collect();

        // Only after all configuration checks, before any worker can deliver.
        let mut names = Vec::new();
        for Worker {
            destination,
            channel,
            ..
        } in &workers
        {
            let recipients = channel.recipients().await?;
            match recipients::changed(&*store, destination, &recipients).await? {
                Changed::Nothing => {}
                Changed::Only(natures) => {
                    warn!(
                        destination,
                        ?natures,
                        "it writes to somebody else now about these: what was for the one \
                         before is forgotten"
                    );
                    store.hand_over(destination, natures).await?;
                }
                Changed::Everything => {
                    warn!(
                        destination,
                        "it writes to somebody else now: what was for the one before is forgotten"
                    );
                    continue;
                }
            }
            names.push(destination.clone());
        }
        let forgotten = store.retain_destinations(names).await?;
        if forgotten > 0 {
            warn!(
                forgotten,
                "removed delivery records for destinations that are not in the configuration, \
                 or that write to somebody else"
            );
        }
        for worker in &workers {
            // Asked again: a chat that was linked may be one of the things that are forgotten.
            let recipients = worker.channel.recipients().await?;
            recipients::remember(&*store, &worker.destination, &recipients).await?;
        }

        let allowed = settings.sources.iter().filter_map(|source| {
            let allowed = source.allowed_destinations.clone()?;
            Some((source.name.clone(), allowed))
        });
        let forgotten = store.retain_allowed(allowed.collect()).await?;
        if forgotten > 0 {
            info!(
                forgotten,
                "alerts are not for these destinations any more: `allowed_destinations`"
            );
        }

        store.rename(known.clone()).await?;

        let mut tasks = JoinSet::new();
        let (mut engines, mut readers) = (Vec::new(), Vec::new());
        for source in &settings.sources {
            if let Some(url) = &source.metrics_url {
                let engine = Arc::new(Engine::new(source.name.clone(), url.clone()));
                if !settings.demo {
                    tasks.spawn(Arc::clone(&engine).run(http.clone(), stop.clone()));
                }
                engines.push(engine);
            }
            // Nobody would see it if the page is hidden.
            if let Some(read) = source.read.as_ref().filter(|_| settings.pages.websites) {
                let reader = Arc::new(Reader::new(source.name.clone(), read.clone()));
                if !settings.demo {
                    tasks.spawn(Arc::clone(&reader).run(store.clone(), stop.clone()));
                }
                readers.push(reader);
            }
        }
        tasks.spawn(wake(store.clone(), bells.clone(), stop.clone()));
        tasks.spawn(close_left(store.clone(), bells.clone(), stop.clone()));
        tasks.spawn(prune(store.clone(), settings.retention_days, stop.clone()));
        let app = Arc::new(Self {
            access,
            settings,
            known,
            store,
            tokens,
            password,
            bells,
            channels,
            groupings,
            engines,
            readers,
            jobs: Jobs::default(),
            last_test: Mutex::default(),
            strangers: AtomicU64::default(),
            inboxes,
        });
        // What was still to be told may not be for them any more.
        attacks::watch::withdraw_all(&app).await?;
        app.route_again().await?;
        for worker in workers {
            tasks.spawn(worker.run(stop.clone()));
        }
        for listener in listeners {
            tasks.spawn(listener.run(stop.clone()));
        }
        let sources = &app.settings.sources;
        if sources.iter().any(|source| source.kind == SourceKind::Jobs) {
            tasks.spawn(jobs::run(Arc::clone(&app), stop.clone()));
        }
        tasks.spawn(tell_strangers(Arc::clone(&app), stop.clone()));
        // The demo has its own story.
        if !app.settings.demo {
            tasks.spawn(attacks::watch::run(Arc::clone(&app), stop.clone()));
        }
        Ok((app, tasks))
    }

    /// The source a token belongs to.
    pub fn source(&self, token: &str) -> Option<&Source> {
        let token = hash(token);
        self.tokens
            .iter()
            .position(|known| known.ct_eq(&token).into())
            .and_then(|index| self.settings.sources.get(index))
    }

    /// The source that signed this.
    pub fn signer(&self, signature: &str, body: &[u8]) -> Option<&Source> {
        self.settings.sources.iter().find(|source| {
            may_sign(source) && github::is_signed(source.token.expose(), signature, body)
        })
    }

    /// Where the updates of a bot go, if whoever sends them is Telegram.
    pub fn inbox(&self, destination: &str, secret: &str) -> Option<&Inbox> {
        let inbox = self.inboxes.get(destination)?;
        let known = hash(&inbox.secret).ct_eq(&hash(secret));
        bool::from(known).then_some(inbox)
    }

    /// Whether this may see the web.
    pub fn may_read(&self, credentials: Option<(&str, &str)>) -> bool {
        match (&self.password, credentials) {
            (None, _) => true,
            (Some(expected), Some((username, password))) => {
                username == self.access.username && expected.ct_eq(&hash(password)).into()
            }
            (Some(_), None) => false,
        }
    }

    pub async fn ingest(&self, source: &Source, events: Vec<Event>) -> Result<(), StoreError> {
        self.ingest_at(source, events, Timestamp::now()).await
    }

    /// From one of several programs that report the same.
    pub async fn ingest_from(
        &self,
        source: &Source,
        copy: Option<&str>,
        events: Vec<Event>,
    ) -> Result<(), StoreError> {
        self.take(source, copy, events, Timestamp::now()).await
    }

    pub async fn ingest_at(
        &self,
        source: &Source,
        events: Vec<Event>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.take(source, None, events, now).await
    }

    /// Who hears of it.
    fn route(&self, source: &Source, details: &Details) -> Vec<String> {
        let mut all = routing::destinations(&self.settings, source, details);
        if attacks::tool(source.kind).is_some()
            && attacks::watch::is_attack(details)
            && attacks::watch::is_blocked(details)
        {
            // The others hear of it with the rest.
            all.retain(|name| self.attacks(name, details.nature) == Attacks::Each);
        }
        all
    }

    /// The configuration may not be the one that there was when the copies said it.
    async fn route_again(&self) -> Result<(), StoreError> {
        let all = self.store.reports().await?;
        self.send_again(all).await
    }

    async fn send_again(&self, all: Vec<Report>) -> Result<(), StoreError> {
        if all.is_empty() {
            return Ok(());
        }
        let all = all.into_iter().map(|report| {
            let mut sources = self.settings.sources.iter();
            let source = sources.find(|source| source.name == report.source);
            let to = source.map(|source| self.route(source, &report.details));
            (report, to.unwrap_or_default())
        });
        self.store.send_reports(all.collect()).await
    }

    async fn take(
        &self,
        source: &Source,
        copy: Option<&str>,
        events: Vec<Event>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        // As with an empty `?copy=`.
        let copy = copy.filter(|copy| !copy.is_empty());
        if copy.is_some() {
            let keys = events.iter().filter_map(|event| match event {
                Event::Firing(details) => Some(details.key.clone()),
                Event::Resolved { key } => Some(key.clone()),
                Event::Notice(_) => None,
            });
            let apart = self.store.set_apart(&source.name, keys.collect(), now);
            self.send_again(apart.await?).await?;
        }
        let events = events
            .into_iter()
            .map(|event| {
                let hosts = self.known.hosts_of(&event);
                let event = self.known.read(event);
                let destinations = match &event {
                    Event::Firing(details) | Event::Notice(details) => self.route(source, details),
                    // Told wherever the problem was.
                    Event::Resolved { .. } => Vec::new(),
                };
                Routed {
                    event,
                    copy: copy.map(str::to_owned),
                    hosts,
                    destinations,
                }
            })
            .collect();
        self.store.ingest(&source.name, events, now).await?;
        // Only now that it is speaking: when a source is down all its alerts are
        // quiet, and they are not over.
        if let Some(hours) = source.stale_after_hours {
            let before = now.checked_sub(SignedDuration::from_hours(i64::from(hours)));
            let before = before.unwrap_or(Timestamp::MIN);
            let closed = self.store.close_quiet(&source.name, before, now).await?;
            if closed > 0 {
                info!(
                    source = source.name,
                    closed, "closed what it stopped repeating"
                );
            }
        }
        self.ring();
        Ok(())
    }

    /// How a destination wants to hear of attacks.
    fn attacks(&self, destination: &str, nature: Nature) -> Attacks {
        let mut all = self.settings.destinations.iter().zip(&self.groupings);
        let grouping = all.find(|(one, _)| one.name == destination);
        let rules = grouping.and_then(|(_, grouping)| grouping.get(&nature));
        rules.map_or(Attacks::Each, |rules| rules.attacks)
    }

    /// Whether a destination can change what it was told.
    pub fn can_edit(&self, destination: &str) -> bool {
        let mut all = self.settings.destinations.iter().zip(&self.channels);
        all.any(|(one, channel)| one.name == destination && channel.can_edit())
    }

    /// Who hears of attacks this severe, but not of each. Those that hear of the same
    /// sources go together: what one of them told is not for the rest.
    pub fn audiences(&self, severity: Severity) -> Vec<Audience> {
        let sources = self.settings.sources.iter();
        let sources: Vec<_> = sources
            .filter(|source| attacks::tool(source.kind).is_some())
            .map(|source| {
                let nature = source.nature.unwrap_or(Nature::Security);
                let details = Details::new("", nature, severity, "");
                let to = routing::destinations(&self.settings, source, &details);
                (source, nature, to)
            })
            .collect();
        let mut audiences: Vec<Audience> = Vec::new();
        for (destination, channel) in self.settings.destinations.iter().zip(&self.channels) {
            for &nature in Nature::ALL {
                let how = self.attacks(&destination.name, nature);
                let of = sources
                    .iter()
                    .filter(|(_, its, to)| *its == nature && to.contains(&destination.name));
                let of: BTreeSet<_> = of.map(|(source, ..)| source.name.clone()).collect();
                if of.is_empty() || how == Attacks::Each {
                    continue;
                }
                let listener = Listens {
                    name: destination.name.clone(),
                    can_edit: channel.can_edit(),
                    how,
                };
                match audiences.iter_mut().find(|one| one.sources == of) {
                    Some(audience) => audience.destinations.push(listener),
                    None => audiences.push(Audience {
                        sources: of,
                        nature,
                        destinations: vec![listener],
                    }),
                }
            }
        }
        audiences
    }

    /// Who may hear of all of these sources of attacks, and wants to. One that is not in
    /// the configuration any more does not matter.
    pub fn may_hear(
        &self,
        sources: &[&str],
        severity: Severity,
        nature: Nature,
        wants: impl Fn(Attacks) -> bool,
    ) -> Vec<String> {
        let all = self.settings.sources.iter();
        let heard: Vec<_> = all
            .filter(|source| attacks::tool(source.kind).is_some())
            .filter(|source| sources.contains(&source.name.as_str()))
            .map(|source| {
                let nature = source.nature.unwrap_or(Nature::Security);
                let details = Details::new("", nature, severity, "");
                let to = routing::destinations(&self.settings, source, &details);
                (nature, to)
            })
            .collect();
        let names = self.settings.destinations.iter().map(|one| &one.name);
        names
            .filter(|name| {
                let mut each = heard.iter();
                each.all(|(its, to)| to.contains(name) && wants(self.attacks(name, *its)))
                    && (!heard.is_empty() || wants(self.attacks(name, nature)))
            })
            .cloned()
            .collect()
    }

    /// There may be something to tell.
    pub fn ring(&self) {
        for bell in &self.bells {
            bell.notify_one();
        }
    }
}

/// What can be wrong with a configuration once its secrets are read. Gives what it can
/// start with, such as a template that never works: its alerts go with the standard one.
pub fn check(config: &Config) -> Result<Vec<String>, StartError> {
    let settings = &config.settings;
    long_secrets(&config.access, settings)?;
    tokens(&settings.sources)?;
    let http = http_client()?;
    let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory()?);
    let mut telegrams = Vec::new();
    let mut problems = Vec::new();
    for destination in &settings.destinations {
        let problem = match channel(destination, &http, &store)? {
            Built::Telegram(telegram) => {
                let problem = telegram.problem();
                telegrams.push((telegram, Arc::default()));
                problem
            }
            Built::Other(channel) => channel.problem(),
        };
        problems.extend(problem.map(|why| format!("destination {:?}: {why}", destination.name)));
    }
    onboarding::listeners(&telegrams, &[])?;
    Ok(problems)
}

/// Fails if a secret is easy to guess, and says all that are, so that they can be
/// changed at once.
fn long_secrets(access: &Access, settings: &Settings) -> Result<(), ConfigError> {
    let mut problems = Vec::new();
    let mut measure = |what: String, secret: &Secret, least: usize| {
        // Bytes are not characters.
        if secret.expose().chars().count() < least {
            problems.push(format!("{what} is shorter than {least} characters"));
        }
    };
    if let Some(password) = &access.password {
        measure(
            "the password of [web]".to_owned(),
            password,
            MIN_PASSWORD_LENGTH,
        );
    }
    for source in &settings.sources {
        let what = format!("the token of source {:?}", source.name);
        measure(what, &source.token, MIN_KEY_LENGTH);
    }
    for destination in &settings.destinations {
        let webhook = destination.webhook.as_ref();
        if let Some(secret) = webhook.and_then(|webhook| webhook.secret.as_ref()) {
            let what = format!("the webhook secret of destination {:?}", destination.name);
            measure(what, secret, MIN_KEY_LENGTH);
        }
    }
    if !problems.is_empty() {
        problems.push("make long random ones, such as with: openssl rand -hex 32".to_owned());
        return Err(ConfigError::Invalid(problems.join("; ")));
    }
    Ok(())
}

/// The hash of the token of each source, which no other can have.
fn tokens(sources: &[Source]) -> Result<Vec<Hash>, ConfigError> {
    let mut hashes = Vec::new();
    for source in sources {
        let token = hash(source.token.expose());
        if hashes.contains(&token) {
            return Err(ConfigError::Invalid(format!(
                "the token of source {:?} is also another source's",
                source.name
            )));
        }
        hashes.push(token);
    }
    Ok(hashes)
}

enum Built {
    Telegram(Arc<Telegram>),
    Other(Arc<dyn Channel>),
}

fn channel(
    destination: &Destination,
    http: &reqwest::Client,
    store: &Arc<dyn Store>,
) -> Result<Built, ConfigError> {
    let http = http.clone();
    if let Some(telegram) = &destination.telegram {
        let (token, name) = (telegram.token.clone(), destination.name.clone());
        let telegram = Telegram::new(http, telegram, token, store.clone(), name);
        return Ok(Built::Telegram(Arc::new(telegram)));
    }
    if let Some(webhook) = &destination.webhook {
        let webhook = Webhook::new(http, webhook, &destination.name);
        return Ok(Built::Other(Arc::new(webhook)));
    }
    if let Some(slack) = &destination.slack {
        let slack = Slack::new(http, slack, &destination.name).map_err(|problem| {
            ConfigError::Invalid(format!("destination {:?}: {problem}", destination.name))
        })?;
        return Ok(Built::Other(Arc::new(slack)));
    }
    if let Some(discord) = &destination.discord {
        let name = destination.name.clone();
        let discord = Discord::new(http, discord, store.clone(), name).map_err(|problem| {
            ConfigError::Invalid(format!("destination {:?}: {problem}", destination.name))
        })?;
        return Ok(Built::Other(Arc::new(discord)));
    }
    if let Some(ntfy) = &destination.ntfy {
        return Ok(Built::Other(Arc::new(Ntfy::new(
            http,
            ntfy,
            &destination.name,
        ))));
    }
    if let Some(gotify) = &destination.gotify {
        return Ok(Built::Other(Arc::new(Gotify::new(
            http,
            gotify,
            &destination.name,
        ))));
    }
    if let Some(email) = &destination.email {
        let email = Email::new(http, email, &destination.name).map_err(|problem| {
            ConfigError::Invalid(format!("destination {:?}: {problem}", destination.name))
        })?;
        return Ok(Built::Other(Arc::new(email)));
    }
    Err(ConfigError::Invalid(format!(
        "destination {:?} has no channel",
        destination.name
    )))
}

/// Comparing hashes takes the same time however much of the secret is right.
fn hash(secret: &str) -> Hash {
    Sha256::digest(secret.as_bytes()).into()
}

/// Closes what only copies that are there no more still reported.
async fn close_left(
    store: Arc<dyn Store>,
    bells: Vec<Arc<Notify>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut wait = HEARD_AFTER;
    while !*stop.borrow() {
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
        wait = Duration::from_secs(10 * 60);
        let now = Timestamp::now();
        match store.close_left(now - LEFT_AFTER, now).await {
            Ok(0) => {}
            Ok(closed) => {
                info!(closed, "closed what only copies that are silent reported");
                bells.iter().for_each(|bell| bell.notify_one());
            }
            Err(error) => warn!(%error, "cannot close what silent copies reported"),
        }
    }
}

/// Ends the silences on time.
async fn wake(store: Arc<dyn Store>, bells: Vec<Arc<Notify>>, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        match store.wake(Timestamp::now()).await {
            Ok(0) => {}
            Ok(_) => bells.iter().for_each(|bell| bell.notify_one()),
            Err(error) => warn!(%error, "cannot end the silences"),
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = stop.changed() => {}
        }
    }
}

async fn tell_strangers(app: Arc<App>, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        tokio::select! {
            () = tokio::time::sleep(BETWEEN_STRANGERS) => {}
            _ = stop.changed() => {}
        }
        let requests = app.strangers.swap(0, Ordering::Relaxed);
        if requests > 0 {
            warn!(
                requests,
                "refused: the token or the signature is of no source"
            );
        }
    }
}

async fn prune(store: Arc<dyn Store>, days: u32, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        let before = Timestamp::now().checked_sub(SignedDuration::from_hours(i64::from(days) * 24));
        let before = before.unwrap_or(Timestamp::MIN);
        match store.prune(before).await {
            Ok(0) => {}
            Ok(count) => info!(count, "deleted old incidents"),
            Err(error) => warn!(%error, "cannot delete old incidents"),
        }
        let before_that = before.checked_sub(UNDELIVERED).unwrap_or(Timestamp::MIN);
        match store.give_up(before_that).await {
            Ok(0) => {}
            Ok(count) => warn!(count, "deleted old incidents that could not be delivered"),
            Err(error) => warn!(%error, "cannot delete old incidents that were not delivered"),
        }
        if let Err(error) = store.prune_checks(before, Timestamp::now()).await {
            warn!(%error, "cannot delete old checks");
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(3_600)) => {}
            _ = stop.changed() => {}
        }
    }
}
