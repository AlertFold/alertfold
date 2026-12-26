//! Keeps one destination up to date. Each has its own worker, so one that
//! fails does not hold up the others.
//!
//! A message may be sent twice if Alertfold dies between sending it and writing
//! that down. The other order could lose it.

use std::{sync::Arc, time::Duration};

use jiff::Timestamp;
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

use crate::{
    channels::{Channel, ChannelError},
    incident::Status,
    store::{Pending, Store, StoreError},
};

const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
const IDLE: Duration = Duration::from_secs(60);

pub struct Worker {
    pub store: Store,
    pub destination: String,
    pub channel: Arc<dyn Channel>,
    /// The address of the page.
    pub page: Option<String>,
    /// Rung when there may be something new.
    pub bell: Arc<Notify>,
}

#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Send,
    Edit,
    Nothing,
}

impl Worker {
    /// Works until `stop` changes. A delivery that has started is finished.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        while !*stop.borrow() {
            let wait = match self.step().await {
                Ok(None) => continue,
                Ok(Some(wait)) => wait,
                Err(error) => {
                    warn!(destination = self.destination, %error, "cannot read what to send");
                    Wait::Pause(Duration::from_secs(5))
                }
            };
            let (time, bell) = match wait {
                Wait::Pause(time) => (time, false),
                Wait::Idle(time) => (time, true),
            };
            tokio::select! {
                () = tokio::time::sleep(time) => {}
                () = self.bell.notified(), if bell => {}
                _ = stop.changed() => {}
            }
        }
    }

    /// Delivers one thing, and says how long to wait before the next.
    async fn step(&self) -> Result<Option<Wait>, StoreError> {
        let Some(pending) = self
            .store
            .next_pending(&self.destination, Timestamp::now())
            .await?
        else {
            let next = self.store.next_attempt(&self.destination).await?;
            let wait = next.map_or(IDLE, |at| until(at).min(IDLE));
            return Ok(Some(Wait::Idle(wait)));
        };
        let incident = pending.incident.id;
        match self.deliver(&pending).await {
            Ok(refs) => {
                self.store
                    .delivered(&self.destination, &pending, refs)
                    .await?;
                info!(destination = self.destination, incident, "delivered");
                Ok(None)
            }
            Err(error) => {
                let wait = match error {
                    ChannelError::Wait(wait) => wait,
                    _ => backoff(pending.attempts),
                };
                warn!(destination = self.destination, incident, %error, "not delivered");
                let next = Timestamp::now()
                    .checked_add(jiff::SignedDuration::from_secs(wait.as_secs() as i64))
                    .unwrap_or(Timestamp::MAX);
                self.store
                    .failed(&self.destination, incident, error.to_string(), next)
                    .await?;
                Ok(matches!(error, ChannelError::Wait(_)).then_some(Wait::Pause(wait)))
            }
        }
    }

    /// Returns the messages there are now about the incident.
    async fn deliver(&self, pending: &Pending) -> Result<Vec<String>, ChannelError> {
        let mut refs = Vec::new();
        let mut incident = pending.incident.clone();
        incident.link_to_page(self.page.as_deref());
        match plan(pending, self.channel.can_edit()) {
            Plan::Nothing => return Ok(pending.refs.clone()),
            Plan::Send => refs.clone_from(&pending.refs),
            Plan::Edit => {
                for message in &pending.refs {
                    match self.channel.edit(message, &incident).await {
                        Ok(()) => refs.push(message.clone()),
                        Err(ChannelError::Gone) => {}
                        Err(error) => return Err(error),
                    }
                }
                if !refs.is_empty() {
                    return Ok(refs);
                }
            }
        }
        refs.push(self.channel.send(&incident).await?);
        Ok(refs)
    }
}

enum Wait {
    /// Whatever arrives.
    Pause(Duration),
    /// Or until the bell rings.
    Idle(Duration),
}

fn plan(pending: &Pending, can_edit: bool) -> Plan {
    let now = (pending.incident.status, pending.incident.severity);
    let silenced = pending.incident.silenced.is_some();
    match pending.told {
        // It ended before it was told again.
        None if can_edit && now.0 != Status::Open && !pending.refs.is_empty() => Plan::Edit,
        None => Plan::Send,
        Some(_) if silenced && !can_edit => Plan::Nothing,
        // Editing makes no sound, and this has to be noticed.
        Some((_, before)) if now.0 == Status::Open && now.1 > before && !silenced => Plan::Send,
        Some(_) if can_edit => Plan::Edit,
        Some(before) if before != now => Plan::Send,
        Some(_) => Plan::Nothing,
    }
}

/// 5 s, 10 s, 20 s... up to a quarter of an hour.
fn backoff(attempts: i64) -> Duration {
    let doublings = u32::try_from(attempts).unwrap_or(0).min(16);
    Duration::from_secs(5 << doublings).min(LONGEST_WAIT)
}

fn until(at: Timestamp) -> Duration {
    Duration::try_from(at.duration_since(Timestamp::now())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use alertfold_sdk::{Details, Event, Nature, Severity};
    use async_trait::async_trait;

    use super::*;
    use crate::{incident::Incident, store::Routed};

    /// Writes down what it is asked, and fails as it is told.
    #[derive(Clone, Default)]
    struct Fake {
        can_edit: bool,
        log: Arc<Mutex<Vec<String>>>,
        errors: Arc<Mutex<Vec<ChannelError>>>,
    }

    impl Fake {
        fn act(&self, what: String) -> Result<(), ChannelError> {
            if let Some(error) = self.errors.lock().unwrap().pop() {
                return Err(error);
            }
            self.log.lock().unwrap().push(what);
            Ok(())
        }
    }

    #[async_trait]
    impl Channel for Fake {
        fn can_edit(&self) -> bool {
            self.can_edit
        }
        async fn send(&self, i: &Incident) -> Result<String, ChannelError> {
            self.act(format!("send {} {}", i.status.as_str(), i.severity))?;
            Ok(format!("m{}", self.log.lock().unwrap().len()))
        }
        async fn edit(&self, message: &str, i: &Incident) -> Result<(), ChannelError> {
            self.act(format!(
                "edit {message} {} {}",
                i.status.as_str(),
                i.severity
            ))
        }
    }

    fn worker(fake: &Fake) -> Worker {
        Worker {
            store: Store::in_memory().unwrap(),
            destination: "ops".into(),
            channel: Arc::new(fake.clone()),
            page: None,
            bell: Arc::default(),
        }
    }

    async fn report(worker: &Worker, event: Event) {
        let events = vec![Routed {
            event,
            destinations: vec!["ops".into()],
        }];
        worker
            .store
            .ingest("test", events, Timestamp::now())
            .await
            .unwrap();
        while worker.step().await.unwrap().is_none() {}
    }

    fn firing(severity: Severity, summary: &str) -> Event {
        Event::Firing(Details::new("k", Nature::Task, severity, "t").summary(summary))
    }

    async fn story(can_edit: bool) -> Vec<String> {
        let fake = Fake {
            can_edit,
            ..Fake::default()
        };
        let worker = worker(&fake);
        report(&worker, firing(Severity::Warning, "a")).await;
        report(&worker, firing(Severity::Warning, "b")).await;
        report(&worker, firing(Severity::Critical, "b")).await;
        report(&worker, Event::resolved("k")).await;
        fake.log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn edits_if_it_can_but_getting_worse_is_a_new_message() {
        assert_eq!(
            story(true).await,
            [
                "send open warning",
                "edit m1 open warning",
                "send open critical",
                "edit m1 resolved critical",
                "edit m3 resolved critical",
            ]
        );
    }

    #[tokio::test]
    async fn without_editing_only_what_matters_is_sent() {
        assert_eq!(
            story(false).await,
            [
                "send open warning",
                "send open critical",
                "send resolved critical"
            ]
        );
    }

    async fn silenced(can_edit: bool) -> Vec<String> {
        let fake = Fake {
            can_edit,
            ..Fake::default()
        };
        let worker = worker(&fake);
        let now = Timestamp::now();
        report(&worker, firing(Severity::Warning, "a")).await;
        let silence = crate::store::Action::Silence(Some(60));
        let before = now - jiff::SignedDuration::from_secs(120);
        let done = worker.store.act("ops", 1, silence, "Ana", before).await;
        assert!(done.unwrap());
        report(&worker, firing(Severity::Info, "b")).await;
        report(&worker, firing(Severity::Warning, "c")).await;
        fake.log.lock().unwrap().push("wake".into());
        assert_eq!(worker.store.wake(now).await.unwrap(), 1);
        while worker.step().await.unwrap().is_none() {}
        report(&worker, Event::resolved("k")).await;
        fake.log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_silence_only_changes_the_message_there_is() {
        assert_eq!(
            silenced(true).await,
            [
                "send open warning",
                "edit m1 open info",
                "edit m1 open warning",
                "wake",
                "send open warning",
                "edit m1 resolved warning",
                "edit m5 resolved warning",
            ]
        );
        assert_eq!(
            silenced(false).await,
            [
                "send open warning",
                "wake",
                "send open warning",
                "send resolved warning",
            ]
        );
    }

    #[tokio::test]
    async fn a_message_that_is_gone_is_sent_again() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = worker(&fake);
        report(&worker, firing(Severity::Warning, "a")).await;
        fake.errors.lock().unwrap().push(ChannelError::Gone);
        report(&worker, Event::resolved("k")).await;
        assert_eq!(
            *fake.log.lock().unwrap(),
            ["send open warning", "send resolved warning"]
        );
    }

    #[tokio::test]
    async fn a_failure_is_kept_for_later() {
        let fake = Fake::default();
        fake.errors
            .lock()
            .unwrap()
            .push(ChannelError::Failed("broken".into()));
        let worker = worker(&fake);
        report(&worker, firing(Severity::Warning, "a")).await;
        assert!(fake.log.lock().unwrap().is_empty());
        let health = worker.store.health("ops").await.unwrap();
        assert_eq!(
            (health.waiting, health.last_error.as_deref()),
            (1, Some("broken"))
        );
    }

    #[test]
    fn backoff_grows_and_stops() {
        assert_eq!(backoff(0), Duration::from_secs(5));
        assert_eq!(backoff(2), Duration::from_secs(20));
        assert_eq!(backoff(1_000), LONGEST_WAIT);
    }
}
