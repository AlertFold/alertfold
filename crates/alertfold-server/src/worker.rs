//! Keeps one destination up to date. Each has its own worker, so one that
//! fails does not hold up the others.
//!
//! A message may be sent twice if Alertfold dies between sending it and writing
//! that down. The other order could lose it.

use std::{sync::Arc, time::Duration};

use alertfold_sdk::Severity;
use jiff::{SignedDuration, Timestamp};
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

use crate::{
    channels::{Channel, ChannelError},
    grouping::{Grouping, Rules},
    incident::{Group, Incident, Status},
    store::{CALM, Next, Pending, PendingGroup, Store, StoreError},
};

const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
const IDLE: Duration = Duration::from_secs(60);
/// In the middle of a delivery, which Alertfold finishes before it stops.
const SHORT_WAIT: Duration = Duration::from_secs(3);

pub struct Worker {
    pub store: Arc<dyn Store>,
    pub destination: String,
    pub channel: Arc<dyn Channel>,
    /// The address of the page.
    pub page: Option<String>,
    pub grouping: Arc<Grouping>,
    /// Rung when there may be something new.
    pub bell: Arc<Notify>,
    /// The time, which the tests can move.
    pub clock: fn() -> Timestamp,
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
        let now = (self.clock)();
        let grouping = Arc::clone(&self.grouping);
        let next = self.store.next_pending(&self.destination, grouping, now);
        let Some(next) = next.await? else {
            let next = self.store.next_attempt(&self.destination).await?;
            let wait = next.map_or(IDLE, |at| until(at, now).min(IDLE));
            return Ok(Some(Wait::Idle(wait)));
        };
        let error = match &next {
            Next::One(pending) => match self.deliver(pending).await {
                Ok(refs) => {
                    let incident = pending.incident.id;
                    self.store
                        .delivered(&self.destination, pending, refs)
                        .await?;
                    info!(destination = self.destination, incident, "delivered");
                    return Ok(None);
                }
                Err(error) => error,
            },
            Next::Group(group) => match self.deliver_group(group).await {
                Ok(refs) => {
                    let (id, incidents) = (group.id, group.members.len());
                    let rules = self.rules(group);
                    let settled = settle(group.clone(), &rules, self.channel.can_edit(), now);
                    let pause = SignedDuration::from_secs(rules.update_seconds.into());
                    let not_before = (self.clock)().checked_add(pause);
                    let not_before = not_before.unwrap_or(Timestamp::MAX);
                    self.store
                        .group_delivered(&self.destination, settled, refs, not_before)
                        .await?;
                    info!(
                        destination = self.destination,
                        group = id,
                        incidents,
                        "delivered"
                    );
                    return Ok(None);
                }
                Err(error) => error,
            },
        };
        // Only what waits is tried again.
        let waiting: Vec<&Pending> = match &next {
            Next::One(pending) => vec![pending],
            Next::Group(group) => group.members.iter().filter(|m| m.waits()).collect(),
        };
        let incidents: Vec<i64> = waiting.iter().map(|pending| pending.incident.id).collect();
        let attempts = waiting.iter().map(|pending| pending.attempts).max();
        let wait = match error {
            ChannelError::Wait(wait) => wait,
            _ => backoff(attempts.unwrap_or(0)),
        };
        warn!(destination = self.destination, ?incidents, %error, "not delivered");
        let next = (self.clock)()
            .checked_add(SignedDuration::from_secs(wait.as_secs() as i64))
            .unwrap_or(Timestamp::MAX);
        self.store
            .failed(&self.destination, incidents, error.to_string(), next)
            .await?;
        Ok(matches!(error, ChannelError::Wait(_)).then_some(Wait::Pause(wait)))
    }

    /// Returns the messages there are now about the incident.
    async fn deliver(&self, pending: &Pending) -> Result<Vec<String>, ChannelError> {
        let mut refs = Vec::new();
        let incident = self.linked(&pending.incident);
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

    fn linked(&self, incident: &Incident) -> Incident {
        let mut incident = incident.clone();
        incident.link_to_page(self.page.as_deref());
        incident
    }

    fn rules(&self, group: &PendingGroup) -> Rules {
        let rules = self.grouping.get(&group.nature).cloned();
        // It is no longer in the configuration, but the message is there.
        rules.unwrap_or_else(|| Rules::standard(self.channel.can_edit()))
    }

    /// Returns the messages there are now about these incidents. With only one, it
    /// is the message it would have on its own.
    async fn deliver_group(&self, pending: &PendingGroup) -> Result<Vec<String>, ChannelError> {
        let rules = self.rules(pending);
        let news = news(pending, &rules);
        let group = Group {
            id: pending.id,
            nature: pending.nature,
            incidents: pending.members.iter().map(|m| m.incident.clone()).collect(),
            news: news.unwrap_or(Severity::Info),
            list: rules.list as usize,
            page: self.page.clone(),
        };
        let alone = match pending.members.as_slice() {
            [one] => Some(self.linked(&one.incident)),
            _ => None,
        };
        let edit = async |message: &str| match &alone {
            Some(incident) => self.channel.edit(message, incident).await,
            None => self.channel.edit_group(message, &group).await,
        };
        let mut refs = Vec::new();
        match plan_group(pending, &rules, self.channel.can_edit()) {
            Plan::Nothing => return Ok(pending.refs.clone()),
            Plan::Send => {}
            Plan::Edit => {
                for message in &pending.refs {
                    match edit(message).await {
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
        let sent = match &alone {
            Some(incident) => self.channel.send(incident).await?,
            None => self.channel.send_group(&group).await?,
        };
        if !self.channel.can_edit() {
            return Ok(vec![sent]);
        }
        // The new one says it all. One that cannot be taken away, as when it is too
        // old, has to be right at least.
        for message in &pending.refs {
            if let Err(error) = self.delete(message).await
                && error != ChannelError::Gone
            {
                warn!(destination = self.destination, group = group.id, %error, "cannot delete a message");
                if edit(message).await != Err(ChannelError::Gone) {
                    refs.push(message.clone());
                }
            }
        }
        refs.push(sent);
        Ok(refs)
    }

    /// A new message was just sent, so the channel may ask to wait a bit.
    async fn delete(&self, message: &str) -> Result<(), ChannelError> {
        match self.channel.delete(message).await {
            Err(ChannelError::Wait(wait)) if wait <= SHORT_WAIT => {
                tokio::time::sleep(wait).await;
                self.channel.delete(message).await
            }
            result => result,
        }
    }
}

/// How severe the worst of what has to be noticed is, if there is something. The
/// rest can be added to the message that is there.
fn news(group: &PendingGroup, rules: &Rules) -> Option<Severity> {
    let open = |member: &&Pending| {
        member.incident.status != Status::Resolved && member.incident.silenced.is_none()
    };
    let severity = |member: &Pending| member.incident.severity;
    let open = group.members.iter().filter(open);
    if group.refs.is_empty() || group.again > 0 {
        return open.map(severity).max();
    }
    // Nothing that the message told is still going on, so what comes now is not one
    // more of the same.
    let mut told = group.members.iter().filter(|member| member.told.is_some());
    let over = told.all(|member| member.incident.status == Status::Resolved);
    open.filter(|member| {
        let severity = member.incident.severity;
        // It came back without a sound, and did not end.
        let lasts = member.due && member.incident.acknowledged_by.is_none();
        let known = member.told.map(|(_, severity)| severity).max(member.heard);
        lasts
            || match known {
                None => {
                    over || rules.unstable(member.incident.episode)
                        || rules.tell_from.includes(severity)
                }
                Some(known) => severity > known,
            }
    })
    .map(severity)
    .max()
}

fn plan_group(group: &PendingGroup, rules: &Rules, can_edit: bool) -> Plan {
    let changed = |member: &Pending| {
        let now = (member.incident.status, member.incident.severity);
        // It keeps coming back, so its end is told if it does not.
        let held = rules.unstable(member.incident.episode)
            && (now.0 == Status::Resolved || member.heard.is_some());
        member.incident.silenced.is_none() && (member.due || !held && member.told != Some(now))
    };
    if news(group, rules).is_some() {
        Plan::Send
    } else if can_edit {
        Plan::Edit
    } else if group.members.iter().any(changed) {
        Plan::Send
    } else {
        Plan::Nothing
    }
}

/// What to remember of each one once it is told: if it made a sound, and what is left
/// for later.
fn settle(mut group: PendingGroup, rules: &Rules, can_edit: bool, now: Timestamp) -> PendingGroup {
    let plan = plan_group(&group, rules, can_edit);
    let sound = news(&group, rules).is_some();
    for member in &mut group.members {
        let resolved = member.incident.status == Status::Resolved;
        if sound && !resolved && member.incident.silenced.is_none() {
            member.heard = member.heard.max(Some(member.incident.severity));
        }
        let ended = resolved && member.told.map(|(status, _)| status) != Some(Status::Resolved);
        member.tell_at = match plan {
            // With a message that says it.
            Plan::Send | Plan::Edit if resolved => None,
            _ if member.due => None,
            Plan::Nothing if ended && rules.unstable(member.incident.episode) => {
                now.checked_add(CALM).ok()
            }
            _ => member.tell_at,
        };
    }
    group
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

fn until(at: Timestamp, now: Timestamp) -> Duration {
    Duration::try_from(at.duration_since(now)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use alertfold_sdk::{Details, Event, Nature, Severity};
    use async_trait::async_trait;

    use super::*;
    use crate::store::{Routed, Sqlite, Target};

    /// Writes down what it is asked, and fails as it is told.
    #[derive(Clone, Default)]
    struct Fake {
        can_edit: bool,
        log: Arc<Mutex<Vec<String>>>,
        errors: Arc<Mutex<Vec<ChannelError>>>,
        cannot_delete: bool,
        /// What it asks to wait before deleting.
        busy: Arc<Mutex<Vec<Duration>>>,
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

        async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
            self.act(format!("send {}, news {}", group.state(), group.news))?;
            Ok(format!("m{}", self.log.lock().unwrap().len()))
        }

        async fn edit_group(&self, message: &str, group: &Group) -> Result<(), ChannelError> {
            self.act(format!("edit {message} {}", group.state()))
        }

        async fn delete(&self, message: &str) -> Result<(), ChannelError> {
            if self.cannot_delete {
                return Err(ChannelError::Failed("too old".into()));
            }
            if let Some(wait) = self.busy.lock().unwrap().pop() {
                return Err(ChannelError::Wait(wait));
            }
            self.act(format!("delete {message}"))
        }
    }

    fn worker(fake: &Fake) -> Worker {
        Worker {
            store: Arc::new(Sqlite::in_memory().unwrap()),
            destination: "ops".into(),
            channel: Arc::new(fake.clone()),
            page: None,
            grouping: Arc::default(),
            bell: Arc::default(),
            clock: Timestamp::now,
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
        let done = worker
            .store
            .act(Some("ops"), Target::Incident(1), silence, "Mira", before)
            .await;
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
    async fn an_alert_is_silenced_and_ends_during_the_first_send() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = worker(&fake);
        let store = &worker.store;
        let event = Routed {
            event: other("backup", Severity::Warning),
            destinations: vec!["ops".into()],
        };
        store
            .ingest("test", vec![event], Timestamp::now())
            .await
            .unwrap();
        let next = store
            .next_pending("ops", worker.grouping.clone(), Timestamp::now())
            .await
            .unwrap();
        let Some(Next::One(pending)) = next else {
            panic!("expected a pending alert")
        };

        // The channel has accepted the message. Pause before saving its ID.
        let refs = worker.deliver(&pending).await.unwrap();
        let target = Target::Incident(pending.incident.id);
        let silence = crate::store::Action::Silence(None);
        assert!(
            store
                .act(None, target, silence, "Mira", Timestamp::now())
                .await
                .unwrap()
        );
        let end = Routed {
            event: Event::resolved("backup"),
            destinations: Vec::new(),
        };
        store
            .ingest("test", vec![end], Timestamp::now())
            .await
            .unwrap();

        store.delivered("ops", &pending, refs).await.unwrap();
        worker.step().await.unwrap();
        assert_eq!(
            *fake.log.lock().unwrap(),
            ["send open warning", "edit m1 resolved warning"]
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
    async fn a_quiet_alert_is_kept_from_the_day_it_ended() {
        let fake = Fake::default();
        let worker = worker(&fake);
        let now = Timestamp::now();
        let yesterday = now - SignedDuration::from_hours(24);
        let event = Routed {
            event: other("backup", Severity::Warning),
            destinations: vec!["ops".into()],
        };
        let store = &worker.store;
        store
            .ingest("test", vec![event], now - SignedDuration::from_hours(48))
            .await
            .unwrap();
        worker.step().await.unwrap();
        assert_eq!(*fake.log.lock().unwrap(), ["send open warning"]);

        // The source speaks again just before the hourly cleanup.
        assert_eq!(store.close_quiet("test", yesterday, now).await.unwrap(), 1);
        store.prune(yesterday).await.unwrap();
        worker.step().await.unwrap();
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

    /// A worker that groups, and changes its messages without a pause.
    fn grouping(fake: &Fake, more: &str) -> Worker {
        let config: crate::grouping::GroupingConfig =
            toml::from_str(&format!("update_seconds = 0\n{more}")).unwrap();
        Worker {
            grouping: Arc::new(config.rules(fake.can_edit)),
            ..worker(fake)
        }
    }

    fn other(key: &str, severity: Severity) -> Event {
        Event::Firing(Details::new(key, Nature::Task, severity, "t"))
    }

    async fn storm(fake: Fake, more: &str) -> Vec<String> {
        let worker = grouping(&fake, more);
        report(&worker, other("a", Severity::Warning)).await;
        report(&worker, other("b", Severity::Warning)).await;
        report(&worker, other("c", Severity::Critical)).await;
        report(&worker, other("a", Severity::Critical)).await;
        for key in ["a", "b", "c"] {
            report(&worker, Event::resolved(key)).await;
        }
        fake.log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn several_share_a_message_and_what_is_urgent_replaces_it() {
        let editor = Fake {
            can_edit: true,
            ..Fake::default()
        };
        assert_eq!(
            storm(editor, "").await,
            [
                "send open warning",
                "edit m1 2 open",
                "send 3 open, news critical",
                "delete m1",
                "send 3 open, news critical",
                "delete m3",
                "edit m5 2 open, 1 resolved",
                "edit m5 1 open, 2 resolved",
                "edit m5 all 3 resolved",
            ]
        );
    }

    #[tokio::test]
    async fn when_to_tell_again_can_be_chosen() {
        let editor = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let log = storm(editor.clone(), "tell_from = \"never\"").await;
        // Getting worse is always told.
        assert_eq!(
            log[..4],
            [
                "send open warning",
                "edit m1 2 open",
                "edit m1 3 open",
                "send 3 open, news critical",
            ]
        );
        editor.log.lock().unwrap().clear();
        let log = storm(editor, "tell_from = \"warning\"").await;
        assert_eq!(
            log[..3],
            [
                "send open warning",
                "send 2 open, news warning",
                "delete m1",
            ]
        );
    }

    #[tokio::test]
    async fn without_editing_each_change_of_a_group_is_sent() {
        let log = storm(Fake::default(), "").await;
        assert_eq!(log.len(), 7, "{log:?}");
        assert_eq!(log[1], "send 2 open, news info");
        assert_eq!(log[6], "send all 3 resolved, news info");
    }

    #[tokio::test]
    async fn a_message_that_cannot_be_deleted_is_kept_right() {
        let fake = Fake {
            can_edit: true,
            cannot_delete: true,
            ..Fake::default()
        };
        assert_eq!(
            storm(fake, "").await[..5],
            [
                "send open warning",
                "edit m1 2 open",
                "send 3 open, news critical",
                "edit m1 3 open",
                "send 3 open, news critical",
            ]
        );
    }

    #[tokio::test]
    async fn waits_a_bit_to_delete_a_message_but_not_long() {
        for (wait, then) in [(1, "delete m1"), (60_000, "edit m1 3 open")] {
            let fake = Fake {
                can_edit: true,
                busy: Arc::new(Mutex::new(vec![Duration::from_millis(wait)])),
                ..Fake::default()
            };
            let log = storm(fake, "").await;
            assert_eq!(log[2..4], ["send 3 open, news critical", then]);
        }
    }

    #[tokio::test]
    async fn a_waiting_alert_becomes_critical() {
        let fake = Fake::default();
        let worker = grouping(&fake, "wait_seconds = 300");
        report(&worker, other("backup", Severity::Warning)).await;
        assert!(fake.log.lock().unwrap().is_empty());

        report(&worker, other("backup", Severity::Critical)).await;
        assert_eq!(*fake.log.lock().unwrap(), ["send open critical"]);
    }

    #[tokio::test]
    async fn the_changes_of_a_group_wait_for_each_other() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = grouping(&fake, "natures.task.update_seconds = 1");
        for key in ["a", "b", "c"] {
            report(&worker, other(key, Severity::Warning)).await;
        }
        assert_eq!(*fake.log.lock().unwrap(), ["send open warning"]);
        assert!(matches!(
            worker.step().await.unwrap(),
            Some(Wait::Idle(wait)) if wait <= Duration::from_secs(1)
        ));
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        while worker.step().await.unwrap().is_none() {}
        assert_eq!(fake.log.lock().unwrap()[1..], ["edit m1 3 open"]);
    }

    #[tokio::test]
    async fn a_silence_that_ends_tells_the_group_again() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = grouping(&fake, "");
        let now = Timestamp::now();
        report(&worker, other("a", Severity::Warning)).await;
        report(&worker, other("b", Severity::Warning)).await;
        let silence = crate::store::Action::Silence(Some(60));
        let before = now - SignedDuration::from_secs(120);
        let group = Target::Group(1);
        let done = worker
            .store
            .act(Some("ops"), group, silence, "Mira", before);
        assert!(done.await.unwrap());
        while worker.step().await.unwrap().is_none() {}
        worker.store.wake(now).await.unwrap();
        while worker.step().await.unwrap().is_none() {}
        assert_eq!(
            fake.log.lock().unwrap()[2..],
            ["edit m1 2 open", "send 2 open, news warning", "delete m1"]
        );
    }

    #[tokio::test]
    async fn a_new_member_does_not_retry_a_failed_group_early() {
        let fake = Fake::default();
        let worker = grouping(&fake, "");
        fake.errors
            .lock()
            .unwrap()
            .push(ChannelError::Failed("offline".into()));
        report(&worker, other("backup", Severity::Warning)).await;
        let retry = worker.store.next_attempt("ops").await.unwrap().unwrap();

        // Ask what is due one second before the retry, regardless of how long the test takes.
        let before = retry - SignedDuration::from_secs(1);
        let event = Routed {
            event: other("cleanup", Severity::Warning),
            destinations: vec!["ops".into()],
        };
        worker
            .store
            .ingest("test", vec![event], before)
            .await
            .unwrap();
        let next = worker
            .store
            .next_pending("ops", worker.grouping.clone(), before)
            .await
            .unwrap();
        assert!(next.is_none(), "the group is still in backoff");
        let next = worker
            .store
            .next_pending("ops", worker.grouping.clone(), retry)
            .await
            .unwrap();
        assert!(matches!(next, Some(Next::Group(group)) if group.members.len() == 2));
    }

    #[tokio::test]
    async fn a_group_that_fails_is_kept_for_later() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = grouping(&fake, "");
        report(&worker, other("a", Severity::Warning)).await;
        let broken = ChannelError::Failed("broken".into());
        fake.errors.lock().unwrap().push(broken);
        report(&worker, other("b", Severity::Warning)).await;
        let health = worker.store.health("ops").await.unwrap();
        assert_eq!(
            (health.waiting, health.last_error.as_deref()),
            (1, Some("broken"))
        );
        worker.store.retry_now("ops").await.unwrap();
        while worker.step().await.unwrap().is_none() {}
        assert_eq!(fake.log.lock().unwrap()[1..], ["edit m1 2 open"]);
        assert_eq!(worker.store.health("ops").await.unwrap().waiting, 0);
    }

    #[tokio::test]
    async fn a_new_problem_after_all_resolved_is_noticed() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = grouping(&fake, "");
        report(&worker, other("a", Severity::Warning)).await;
        report(&worker, Event::resolved("a")).await;
        report(&worker, other("b", Severity::Warning)).await;
        report(&worker, other("c", Severity::Warning)).await;
        assert_eq!(
            *fake.log.lock().unwrap(),
            [
                "send open warning",
                "edit m1 resolved warning",
                "send 1 open, 1 resolved, news warning",
                "delete m1",
                "edit m3 2 open, 1 resolved",
            ]
        );
    }

    #[tokio::test]
    async fn a_new_problem_is_noticed_if_the_last_one_ends_at_once() {
        let fake = Fake {
            can_edit: true,
            ..Fake::default()
        };
        let worker = grouping(&fake, "");
        report(&worker, other("a", Severity::Warning)).await;
        let events = [Event::resolved("a"), other("b", Severity::Warning)];
        let events = events.map(|event| Routed {
            event,
            destinations: vec!["ops".into()],
        });
        let sent = worker.store.ingest("test", events.into(), Timestamp::now());
        sent.await.unwrap();
        while worker.step().await.unwrap().is_none() {}
        assert_eq!(
            fake.log.lock().unwrap()[1..],
            ["send 1 open, 1 resolved, news warning", "delete m1"]
        );
    }

    thread_local! {
        static SECOND: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    }

    fn moved() -> Timestamp {
        Timestamp::from_second(1_800_000_000 + SECOND.get()).unwrap()
    }

    /// A worker that groups, in a time that only the test moves.
    struct Story {
        fake: Fake,
        worker: Worker,
    }

    impl Story {
        fn new(can_edit: bool, more: &str) -> Self {
            SECOND.set(0);
            let fake = Fake {
                can_edit,
                ..Fake::default()
            };
            let worker = Worker {
                clock: moved,
                ..grouping(&fake, more)
            };
            Self { fake, worker }
        }

        /// What the channel is asked after these events, at this minute.
        async fn at(&self, minute: i64, events: Vec<Event>) -> Vec<String> {
            SECOND.set(minute * 60);
            let events = events.into_iter().map(|event| Routed {
                event,
                destinations: vec!["ops".into()],
            });
            let events = events.collect();
            let store = &self.worker.store;
            store.ingest("test", events, moved()).await.unwrap();
            self.work().await
        }

        async fn work(&self) -> Vec<String> {
            while self.worker.step().await.unwrap().is_none() {}
            std::mem::take(&mut *self.fake.log.lock().unwrap())
        }

        async fn opens(&self, minute: i64) -> Vec<String> {
            self.at(minute, vec![other("a", Severity::Warning)]).await
        }

        async fn ends(&self, minute: i64) -> Vec<String> {
            self.at(minute, vec![Event::resolved("a")]).await
        }
    }

    fn sounds(log: &[String]) -> usize {
        log.iter().filter(|line| line.starts_with("send")).count()
    }

    #[tokio::test]
    async fn what_keeps_coming_back_makes_a_sound_three_times() {
        let story = Story::new(true, "");
        for minute in [0, 10, 20] {
            assert_eq!(sounds(&story.opens(minute).await), 1, "{minute}");
            assert_eq!(sounds(&story.ends(minute + 5).await), 0, "{minute}");
        }
        for minute in [30, 40, 50] {
            // Always the same message, however old it is.
            let log = story.opens(minute).await;
            assert_eq!(log, ["edit m1 open warning"]);
            assert_eq!(story.ends(minute + 5).await, ["edit m1 resolved warning"]);
        }
        // Long after, it is another one.
        assert_eq!(story.opens(86).await, ["send open warning"]);
    }

    /// Three times with a sound, and a fourth without one that is still open.
    async fn unstable(can_edit: bool, more: &str) -> Story {
        let story = Story::new(can_edit, more);
        for minute in [0, 10, 20] {
            story.opens(minute).await;
            story.ends(minute + 5).await;
        }
        assert_eq!(sounds(&story.opens(30).await), 0);
        story
    }

    #[tokio::test]
    async fn if_it_does_not_end_it_makes_a_sound_again() {
        for can_edit in [true, false] {
            let story = unstable(can_edit, "").await;
            assert_eq!(sounds(&story.at(59, vec![]).await), 0);
            let wait = story.worker.step().await.unwrap();
            assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == Duration::from_secs(60)));
            assert_eq!(sounds(&story.at(60, vec![]).await), 1);
            assert!(story.at(200, vec![]).await.is_empty());
        }
    }

    #[tokio::test]
    async fn it_does_not_if_somebody_is_on_it() {
        let story = unstable(true, "").await;
        let action = crate::store::Action::Acknowledge;
        let open = story.worker.store.incidents(true, Default::default(), 1);
        let target = Target::Incident(open.await.unwrap()[0].id);
        let done = story
            .worker
            .store
            .act(None, target, action, "Mira", moved());
        assert!(done.await.unwrap());
        assert_eq!(sounds(&story.at(60, vec![]).await), 0);
        assert!(story.at(61, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn if_it_is_worse_than_ever_it_makes_a_sound_once() {
        let story = unstable(true, "").await;
        let worse = || vec![other("a", Severity::Critical)];
        assert_eq!(sounds(&story.at(31, worse()).await), 1);
        story.ends(32).await;
        assert_eq!(sounds(&story.opens(35).await), 0);
        assert_eq!(sounds(&story.at(36, worse()).await), 0);
        story.ends(37).await;
        assert_eq!(sounds(&story.at(40, worse()).await), 0);
    }

    #[tokio::test]
    async fn without_editing_its_end_waits_until_it_is_calm() {
        let story = Story::new(false, "");
        for minute in [0, 10] {
            assert_eq!(story.opens(minute).await.len(), 1);
            assert_eq!(story.ends(minute + 5).await.len(), 1);
        }
        assert_eq!(story.opens(20).await.len(), 1);
        assert!(story.ends(25).await.is_empty());
        assert!(story.opens(30).await.is_empty());
        assert!(story.ends(35).await.is_empty());
        assert!(story.at(64, vec![]).await.is_empty());
        assert_eq!(story.at(65, vec![]).await, ["send resolved warning"]);
        assert!(story.at(200, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn another_problem_is_noticed_while_one_keeps_coming_back() {
        let story = unstable(true, "window_seconds = 7200\nmax_minutes = 600").await;
        story.ends(31).await;
        let log = story.at(32, vec![other("b", Severity::Warning)]).await;
        assert_eq!(log[0], "send 1 open, 1 resolved, news warning");
        assert_eq!(story.opens(33).await, ["edit m1 2 open"]);
    }

    #[tokio::test]
    async fn a_silence_that_ends_is_told_of_what_keeps_coming_back() {
        let story = Story::new(true, "");
        for minute in [0, 10, 20] {
            story.opens(minute).await;
            if minute < 20 {
                story.ends(minute + 5).await;
            }
        }
        let store = &story.worker.store;
        let open = store.incidents(true, Default::default(), 1).await.unwrap();
        let silence = crate::store::Action::Silence(Some(1_200));
        let target = Target::Incident(open[0].id);
        assert!(
            store
                .act(None, target, silence, "Mira", moved())
                .await
                .unwrap()
        );
        story.ends(25).await;
        assert!(story.opens(30).await.is_empty());
        SECOND.set(40 * 60);
        store.wake(moved()).await.unwrap();
        assert_eq!(sounds(&story.work().await), 1);
    }

    #[tokio::test]
    async fn a_late_sound_that_fails_is_tried_again() {
        let story = unstable(true, "").await;
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        assert!(story.at(60, vec![]).await.is_empty());
        let wait = story.worker.step().await.unwrap();
        assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == Duration::from_secs(5)));
        assert_eq!(sounds(&story.at(61, vec![]).await), 1);
    }

    #[tokio::test]
    async fn it_can_always_make_a_sound() {
        let story = Story::new(true, "quiet_after = 0");
        for minute in 0..20 {
            assert_eq!(sounds(&story.opens(minute * 10).await), 1);
            story.ends(minute * 10 + 5).await;
        }
    }

    /// A day of one that comes back every ten minutes.
    #[tokio::test]
    async fn a_day_of_it_is_three_sounds() {
        for (can_edit, more, expected) in [
            (true, "", 3),
            (true, "quiet_after = 0", 144),
            // Two ends too, before it is known, and the last one is held.
            (false, "", 5),
        ] {
            let story = Story::new(can_edit, more);
            let mut sent = 0;
            for time in 0..144 {
                sent += sounds(&story.opens(time * 10).await);
                sent += sounds(&story.ends(time * 10 + 5).await);
            }
            assert_eq!(sent, expected, "{can_edit} {more}");
        }
    }
}
