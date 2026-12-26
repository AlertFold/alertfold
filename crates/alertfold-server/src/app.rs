//! Puts the pieces together from the configuration.

use std::{collections::HashMap, sync::Arc, time::Duration};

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
            onboarding::{Inbox, Onboarding},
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
    /// By destination, for those whose bot has a webhook.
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
        let (mut workers, mut onboardings) = (Vec::new(), Vec::new());
        let mut inboxes = HashMap::new();
        for destination in &config.destinations {
            let bell: Arc<Notify> = Arc::default();
            let channel: Arc<dyn Channel> = match channel(destination, &http, &store)? {
                Built::Telegram(telegram) => {
                    if let Some(mut onboarding) = Onboarding::new(&telegram, &bell) {
                        if let Some(url) = webhook_url(destination) {
                            let inbox = onboarding.with_webhook(url);
                            inboxes.insert(destination.name.clone(), inbox);
                        }
                        onboardings.push(onboarding);
                    }
                    telegram
                }
                Built::Webhook(webhook) => webhook,
            };
            let (store, destination) = (store.clone(), destination.name.clone());
            workers.push(Worker {
                store,
                destination,
                channel,
                bell,
            });
        }
        let bells = workers
            .iter()
            .map(|worker| Arc::clone(&worker.bell))
            .collect();

        let mut tasks = JoinSet::new();
        for worker in workers {
            tasks.spawn(worker.run(stop.clone()));
        }
        for onboarding in onboardings {
            tasks.spawn(onboarding.run(stop.clone()));
        }
        tasks.spawn(prune(store.clone(), config.retention_days, stop.clone()));
        Ok((
            Arc::new(Self {
                config,
                store,
                tokens,
                password,
                bells,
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
    for destination in &config.destinations {
        channel(destination, &http, &store)?;
    }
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

/// The address that `http::router` serves.
fn webhook_url(destination: &Destination) -> Option<String> {
    let base = destination.telegram.as_ref()?.webhook_url.as_ref()?;
    let base = base.trim_end_matches('/');
    Some(format!("{base}/telegram/{}", destination.name))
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
