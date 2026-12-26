//! Puts the pieces together from the configuration.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use alertfold_sdk::Event;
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
        Channel, http_client,
        telegram::{
            Telegram,
            onboarding::{self, Inbox, Listener},
        },
        webhook::Webhook,
    },
    config::{Config, ConfigError, Destination, Secret, Source},
    routing,
    store::{Routed, Store, StoreError},
    worker::Worker,
};

type Hash = [u8; 32];

pub struct App {
    pub config: Config,
    pub store: Store,
    /// One per source, in the same order.
    tokens: Vec<Hash>,
    password: Option<Hash>,
    bells: Vec<Arc<Notify>>,
    /// One per destination, in the same order.
    pub channels: Vec<Arc<dyn Channel>>,
    /// When the playground last sent something.
    pub last_test: Mutex<Option<Instant>>,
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

impl App {
    /// Reads the secrets and starts a worker per destination, which end after
    /// `stop` changes.
    pub fn start(
        config: Config,
        store: Store,
        stop: &watch::Receiver<bool>,
    ) -> Result<(Arc<Self>, JoinSet<()>), StartError> {
        let tokens = tokens(&config.sources)?;
        let password = match &config.web.password {
            Some(password) => Some(hash(password.read()?.expose())),
            None => None,
        };

        let http = http_client()?;
        let (mut workers, mut telegrams) = (Vec::new(), Vec::new());
        for destination in &config.destinations {
            let bell: Arc<Notify> = Arc::default();
            let channel: Arc<dyn Channel> = match channel(destination, &http, &store)? {
                Built::Telegram(telegram) => {
                    telegrams.push((Arc::clone(&telegram), Arc::clone(&bell)));
                    telegram
                }
                Built::Webhook(webhook) => webhook,
            };
            let (store, destination) = (store.clone(), destination.name.clone());
            workers.push(Worker {
                store,
                destination,
                channel,
                page: config.web.url.clone(),
                bell,
            });
        }
        let mut listeners = onboarding::listeners(&telegrams)?;
        let inboxes = listeners
            .iter_mut()
            .filter_map(Listener::open_webhook)
            .collect();
        let bells = workers
            .iter()
            .map(|worker| Arc::clone(&worker.bell))
            .collect();

        let channels = workers
            .iter()
            .map(|worker| Arc::clone(&worker.channel))
            .collect();

        let mut tasks = JoinSet::new();
        for worker in workers {
            tasks.spawn(worker.run(stop.clone()));
        }
        for listener in listeners {
            tasks.spawn(listener.run(stop.clone()));
        }
        tasks.spawn(prune(store.clone(), config.retention_days, stop.clone()));
        Ok((
            Arc::new(Self {
                config,
                store,
                tokens,
                password,
                bells,
                channels,
                last_test: Mutex::default(),
                inboxes,
            }),
            tasks,
        ))
    }

    /// The source a token belongs to.
    pub fn source(&self, token: &str) -> Option<&Source> {
        let token = hash(token);
        self.tokens
            .iter()
            .position(|known| known.ct_eq(&token).into())
            .and_then(|index| self.config.sources.get(index))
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
                username == self.config.web.username && expected.ct_eq(&hash(password)).into()
            }
            (Some(_), None) => false,
        }
    }

    pub async fn ingest(&self, source: &Source, events: Vec<Event>) -> Result<(), StoreError> {
        let events = events
            .into_iter()
            .map(|event| {
                let destinations = match &event {
                    Event::Firing(details) | Event::Notice(details) => {
                        routing::destinations(&self.config, source, details)
                    }
                    // Told wherever the problem was.
                    Event::Resolved { .. } => Vec::new(),
                };
                Routed {
                    event,
                    destinations,
                }
            })
            .collect();
        self.store
            .ingest(&source.name, events, Timestamp::now())
            .await?;
        for bell in &self.bells {
            bell.notify_one();
        }
        Ok(())
    }
}

/// Reads every secret, to find out before starting that one is missing.
pub fn check_secrets(config: &Config) -> Result<(), StartError> {
    tokens(&config.sources)?;
    if let Some(password) = &config.web.password {
        password.read()?;
    }
    let (http, store) = (http_client()?, Store::in_memory()?);
    let mut telegrams = Vec::new();
    for destination in &config.destinations {
        if let Built::Telegram(telegram) = channel(destination, &http, &store)? {
            telegrams.push((telegram, Arc::default()));
        }
    }
    onboarding::listeners(&telegrams)?;
    Ok(())
}

fn tokens(sources: &[Source]) -> Result<Vec<Hash>, ConfigError> {
    let mut hashes = Vec::new();
    for source in sources {
        let token = source.token.read()?;
        let problem = if token.expose().len() < 16 {
            "is shorter than 16 characters"
        } else if hashes.contains(&hash(token.expose())) {
            "is also another source's"
        } else {
            hashes.push(hash(token.expose()));
            continue;
        };
        return Err(ConfigError::Invalid(format!(
            "the token of source {:?} {problem}",
            source.name
        )));
    }
    Ok(hashes)
}

enum Built {
    Telegram(Arc<Telegram>),
    Webhook(Arc<Webhook>),
}

fn channel(
    destination: &Destination,
    http: &reqwest::Client,
    store: &Store,
) -> Result<Built, ConfigError> {
    let http = http.clone();
    if let Some(telegram) = &destination.telegram {
        let (token, name) = (telegram.token.read()?, destination.name.clone());
        let telegram = Telegram::new(http, telegram, token, store.clone(), name);
        return Ok(Built::Telegram(Arc::new(telegram)));
    }
    if let Some(webhook) = &destination.webhook {
        let secret: Option<Secret> = webhook
            .secret
            .as_ref()
            .map(|secret| secret.read())
            .transpose()?;
        return Ok(Built::Webhook(Arc::new(Webhook::new(
            http,
            webhook.url.clone(),
            secret,
        ))));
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

async fn prune(store: Store, days: u32, mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        let before = Timestamp::now().checked_sub(SignedDuration::from_hours(i64::from(days) * 24));
        match store.prune(before.unwrap_or(Timestamp::MIN)).await {
            Ok(0) => {}
            Ok(count) => info!(count, "deleted old incidents"),
            Err(error) => warn!(%error, "cannot delete old incidents"),
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(3_600)) => {}
            _ = stop.changed() => {}
        }
    }
}
