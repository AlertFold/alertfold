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

pub type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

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
    pub clock: Clock,
}

/// What a message is about.
#[derive(Clone, Copy)]
enum About<'a> {
    One(&'a Incident),
    Group(&'a Group),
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
                    let rules = self.grouping.get(&pending.incident.nature);
                    let can_edit = self.channel.can_edit();
                    let settled = settle_one(pending, rules, can_edit, (self.clock)());
                    self.store
                        .delivered(&self.destination, &settled, refs)
                        .await?;
                    info!(destination = self.destination, incident, "delivered");
                    return Ok(None);
                }
                Err(error) => error,
            },
            Next::Group(group) => match self.deliver_group(group).await {
                Ok((refs, sent)) => {
                    let (id, incidents) = (group.id, group.members.len());
                    let done = if refs.is_empty() && group.refs.is_empty() {
                        "nothing to tell"
                    } else {
                        "delivered"
                    };
                    let rules = self.rules(group);
                    let can_edit = self.channel.can_edit();
                    let mut settled = settle(group.clone(), &rules, can_edit, (self.clock)());
                    settled.sounded = sent.then(|| (self.clock)());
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
                        "{done}"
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
        let tried = waiting.iter().map(|pending| &pending.incident);
        let tried = tried
            .map(|incident| (incident.id, incident.severity))
            .collect();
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
            .failed(&self.destination, tried, error.to_string(), next)
            .await?;
        Ok(matches!(error, ChannelError::Wait(_)).then_some(Wait::Pause(wait)))
    }

    /// Returns the messages there are now about the incident.
    async fn deliver(&self, pending: &Pending) -> Result<Vec<String>, ChannelError> {
        let mut refs = Vec::new();
        let rules = self.grouping.get(&pending.incident.nature);
        let incident = self.linked(&self.shown(pending, rules));
        match plan(pending, rules, self.channel.can_edit()) {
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
                if !refs.is_empty() || nothing_new(pending) {
                    return Ok(refs);
                }
            }
        }
        let sent = self.channel.send(&incident).await?;
        // A reminder says the same as the one before.
        if self.channel.can_edit() && rules.is_some_and(|rules| lasts(pending, rules)) {
            refs = self.replace(&pending.refs, About::One(&incident)).await;
        }
        refs.push(sent);
        Ok(refs)
    }

    /// The incident as the message tells it.
    fn shown(&self, pending: &Pending, rules: Option<&Rules>) -> Incident {
        let mut incident = pending.incident.clone();
        let lasts = rules.is_some_and(|rules| lasts(pending, rules));
        incident.reminder = lasts.then(|| {
            // If it is tried again soon it says the same, so that an email that did arrive
            // is not sent twice.
            let now = (self.clock)();
            let soon = |at: &Timestamp| now.duration_since(*at) < CALM;
            pending.tell_at.filter(soon).unwrap_or(now)
        });
        incident
    }

    fn linked(&self, incident: &Incident) -> Incident {
        let mut incident = incident.clone();
        incident.link_to_page(self.page.as_deref());
        incident
    }

    fn rules(&self, group: &PendingGroup) -> Rules {
        let rules = self.grouping.get(&group.nature).cloned();
        // It is no longer in the configuration, but the message is there.
        rules.unwrap_or_else(|| Rules {
            remind_after: Vec::new(),
            ..Rules::standard(self.channel.can_edit())
        })
    }

    /// Returns the messages there are now about these incidents. With only one, it
    /// is the message it would have on its own.
    /// The messages about it, and whether one of them is new.
    async fn deliver_group(
        &self,
        pending: &PendingGroup,
    ) -> Result<(Vec<String>, bool), ChannelError> {
        let rules = self.rules(pending);
        let news = news(pending, &rules);
        let group = Group {
            id: pending.id,
            nature: pending.nature,
            incidents: pending
                .members
                .iter()
                .map(|member| self.shown(member, Some(&rules)))
                .collect(),
            news: news.unwrap_or(Severity::Info),
            list: rules.list as usize,
            page: self.page.clone(),
        };
        let alone = match group.incidents.as_slice() {
            [one] => Some(self.linked(one)),
            _ => None,
        };
        let about = alone.as_ref().map_or(About::Group(&group), About::One);
        let mut refs = Vec::new();
        match plan_group(pending, &rules, self.channel.can_edit()) {
            Plan::Nothing => return Ok((pending.refs.clone(), false)),
            Plan::Send => {}
            Plan::Edit => {
                for message in &pending.refs {
                    match self.edit(message, about).await {
                        Ok(()) => refs.push(message.clone()),
                        Err(ChannelError::Gone) => {}
                        Err(error) => return Err(error),
                    }
                }
                if !refs.is_empty() || pending.members.iter().all(nothing_new) {
                    return Ok((refs, false));
                }
            }
        }
        let sent = match about {
            About::One(incident) => self.channel.send(incident).await?,
            About::Group(group) => self.channel.send_group(group).await?,
        };
        if !self.channel.can_edit() {
            return Ok((vec![sent], true));
        }
        let mut refs = self.replace(&pending.refs, about).await;
        refs.push(sent);
        Ok((refs, true))
    }

    async fn edit(&self, message: &str, about: About<'_>) -> Result<(), ChannelError> {
        match about {
            About::One(incident) => self.channel.edit(message, incident).await,
            About::Group(group) => self.channel.edit_group(message, group).await,
        }
    }

    /// Takes away the messages before a new one, which says it all. Returns those that
    /// cannot be, as when they are too old: they have to be right at least.
    async fn replace(&self, messages: &[String], about: About<'_>) -> Vec<String> {
        let mut left = Vec::new();
        for message in messages {
            if let Err(error) = self.delete(message).await
                && error != ChannelError::Gone
            {
                warn!(destination = self.destination, %error, "cannot delete a message");
                if self.edit(message, about).await != Err(ChannelError::Gone) {
                    left.push(message.clone());
                }
            }
        }
        left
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

/// Whether it is one more of those that are open: not if it is silenced, or if they
/// know that it keeps coming back.
fn counts(member: &Pending) -> bool {
    member.incident.status == Status::Open && member.incident.silenced.is_none() && !member.knows
}

fn open(group: &PendingGroup) -> u32 {
    group.members.iter().filter(|member| counts(member)).count() as u32
}

/// How many were open when it was last told with a sound. None if all that the message
/// told as open ended, as what comes now is another problem. Notices never end.
fn grown(group: &PendingGroup) -> u32 {
    let lasts = group.members.iter().any(|member| {
        member.incident.status == Status::Open
            && member
                .told
                .is_some_and(|(status, _)| status == Status::Open)
    });
    if lasts { group.grown } else { 0 }
}

/// Nothing that the message told is still going on, so what comes now is not one more
/// of the same.
fn over(group: &PendingGroup) -> bool {
    let mut told = group.members.iter().filter(|member| member.told.is_some());
    told.all(|member| member.incident.status == Status::Resolved)
}

/// Whether it is time to tell it again because it did not end: it came back without a
/// sound, or nobody is on it.
fn lasts(member: &Pending, rules: &Rules) -> bool {
    let incident = &member.incident;
    member.due
        && incident.status == Status::Open
        && incident.acknowledged_by.is_none()
        && (quiet(member) || rules.reminds(incident.severity))
}

/// What has to be noticed. The rest can be added to the message that is there.
fn noticed<'a>(group: &'a PendingGroup, rules: &Rules) -> Vec<&'a Pending> {
    let open = group.members.iter().filter(|member| {
        member.incident.status != Status::Resolved && member.incident.silenced.is_none()
    });
    if group.refs.is_empty() || group.again > 0 {
        return open.collect();
    }
    let over = over(group);
    let grew = rules.grew(grown(group), self::open(group));
    open.filter(|member| {
        let incident = &member.incident;
        let told = member.told.map(|(_, severity)| severity);
        let known = if member.knows {
            told.max(member.heard)
        } else {
            told
        };
        // As loud as those that nobody is on, and not as what they already know.
        let grows = grew && counts(member) && incident.acknowledged_by.is_none();
        lasts(member, rules)
            || grows
            || match known {
                None => {
                    // The third time is told even if others are open, or nobody
                    // would know that it keeps coming back.
                    over || rules.unstable(incident.episode)
                        || rules.tell_from.includes(incident.severity)
                }
                Some(known) => incident.severity > known,
            }
    })
    .collect()
}

/// How severe the worst of what has to be noticed is, if there is something.
fn news(group: &PendingGroup, rules: &Rules) -> Option<Severity> {
    let noticed = noticed(group, rules);
    noticed.iter().map(|member| member.incident.severity).max()
}

/// Without a wait there is nothing to leave out.
fn skips(rules: &Rules) -> bool {
    rules.skip_brief && rules.wait_seconds > 0
}

/// Whether all that it would tell was over before it was time to. Not if there are so many
/// that something happens, which is told as when a group grows.
fn skipped(group: &PendingGroup, rules: &Rules) -> bool {
    let brief = |member: &Pending| {
        let incident = &member.incident;
        let lasted = |end: Timestamp| end.duration_since(incident.first_seen);
        let wait = SignedDuration::from_secs(rules.wait_seconds.into());
        incident.resolved_at.is_some_and(|end| lasted(end) < wait)
            && incident.status == Status::Resolved
            && member.worst < Severity::Critical
            && !rules.tell_from.includes(member.worst)
            // It was time to, and it could not be sent.
            && member.attempts == 0
            // One that comes back is a problem, however brief it is.
            && incident.episode == 1
            // It may come back once it was left out, and then its end is told again.
            && member.told.is_none_or(|(status, _)| status == Status::Resolved)
    };
    // Or as many as there can be.
    let few = rules.grow_at.iter().min();
    let few = few.map(|&few| few.min(rules.max_alerts));
    skips(rules)
        && group.refs.is_empty()
        && few.is_none_or(|few| group.members.len() < few as usize)
        && group.members.iter().all(brief)
}

fn plan_group(group: &PendingGroup, rules: &Rules, can_edit: bool) -> Plan {
    let changed = |member: &Pending| {
        let now = (member.incident.status, member.incident.severity);
        // The first times were left out, and nobody would hear of it while it goes on.
        let heard = member.heard.max(member.heard_before);
        let unheard = skips(rules) && group.refs.is_empty() && heard < Some(now.1);
        // It keeps coming back, so its end is told if it does not.
        let held = rules.unstable(member.incident.episode)
            && (now.0 == Status::Resolved || member.knows)
            && !unheard;
        // What was left for later may be that it was open, and not that it ended.
        let end = calm_at(&member.incident);
        let ended = member.due && end.is_some() && member.tell_at >= end;
        member.incident.silenced.is_none()
            && member.incident.returned_as.is_none()
            && (ended || !held && member.told != Some(now))
    };
    if news(group, rules).is_some() {
        Plan::Send
    } else if skipped(group, rules) {
        Plan::Nothing
    } else if can_edit && !(skips(rules) && group.refs.is_empty()) {
        // If not, what was left for later no longer has to be told.
        let edit = group.members.iter().any(Pending::changed);
        if edit { Plan::Edit } else { Plan::Nothing }
    } else if group.members.iter().any(changed) {
        Plan::Send
    } else {
        Plan::Nothing
    }
}

/// When it has been calm for long enough to say that it ended, if it did.
fn calm_at(incident: &Incident) -> Option<Timestamp> {
    incident.resolved_at?.checked_add(CALM).ok()
}

/// What to remember of each one once it is told: if it made a sound, and what is left
/// for later.
fn settle(mut group: PendingGroup, rules: &Rules, can_edit: bool, now: Timestamp) -> PendingGroup {
    let plan = plan_group(&group, rules, can_edit);
    let noticed = noticed(&group, rules);
    let noticed: Vec<i64> = noticed.iter().map(|member| member.incident.id).collect();
    group.grown = grown(&group);
    // What was over by then makes a sound too if there was no message.
    let first = skips(rules) && group.refs.is_empty() && plan != Plan::Nothing;
    for member in &mut group.members {
        let incident = &member.incident;
        let resolved = incident.status == Status::Resolved;
        let brief = first && resolved && member.told.is_none() && incident.returned_as.is_none();
        let sound = brief || noticed.contains(&incident.id);
        if sound {
            member.heard = member.heard.max(Some(incident.severity));
            member.knows |= rules.unstable(incident.episode);
        }
        let ended = resolved && member.told.map(|(status, _)| status) != Some(Status::Resolved);
        // It got better, so there is nothing to remind of.
        let better = !quiet(member)
            && !rules.reminds(incident.severity)
            && member.told.is_some_and(|(_, told)| rules.reminds(told));
        member.tell_at = if resolved && plan != Plan::Nothing {
            // The message says it.
            None
        } else if ended && rules.unstable(incident.episode) {
            calm_at(incident)
        } else if member.due || sound || better || incident.acknowledged_by.is_some() {
            None
        } else {
            member.tell_at
        };
    }
    if !noticed.is_empty() {
        // The most there were, or some that come and go would be told each time.
        group.grown = group.grown.max(open(&group));
    }
    // Any new message makes a sound, also one that only says that something ended.
    remind(&mut group.members, rules, plan == Plan::Send, now);
    group
}

/// The same for one with a message of its own. Without rules, its destination does not
/// group, and has no reminders.
fn settle_one(pending: &Pending, rules: Option<&Rules>, can_edit: bool, now: Timestamp) -> Pending {
    let mut settled = pending.clone();
    let incident = &pending.incident;
    let sound = plan(pending, rules, can_edit) == Plan::Send && incident.silenced.is_none();
    let over = incident.status != Status::Open || incident.acknowledged_by.is_some();
    let Some(rules) = rules.filter(|rules| !over && rules.reminds(incident.severity)) else {
        settled.tell_at = None;
        return settled;
    };
    if pending.due {
        settled.tell_at = None;
    }
    remind(std::slice::from_mut(&mut settled), rules, sound, now);
    settled
}

/// When one that came back without a sound makes it, if it lasts.
fn lasts_at(incident: &Incident) -> Option<Timestamp> {
    incident.first_seen.checked_add(CALM).ok()
}

/// Whether what is left for later is that, which does not depend on what others do. If
/// not, it is a reminder: `remind` never leaves one for that very moment.
fn quiet(member: &Pending) -> bool {
    member.tell_at.is_some() && member.tell_at == lasts_at(&member.incident)
}

/// What a reminder is late, if not it would be taken for that.
const BIT: SignedDuration = SignedDuration::from_millis(1);

/// Leaves for later to tell again what is still open and nobody is on. All of them at
/// the same time, as they share the message. One that is silenced keeps what it has for
/// when that ends.
fn remind(members: &mut [Pending], rules: &Rules, sound: bool, now: Timestamp) {
    let open = |member: &Pending| {
        let incident = &member.incident;
        incident.status == Status::Open
            && incident.silenced.is_none()
            && incident.acknowledged_by.is_none()
            && rules.reminds(incident.severity)
    };
    let since = members.iter().filter(|member| open(member));
    let Some(since) = since.map(|member| member.since).min() else {
        return;
    };
    let own = |member: &&Pending| open(member) && !quiet(member);
    let planned = members.iter().filter(own);
    let planned = planned.filter_map(|member| {
        // Without what only tells it apart.
        let at = member.tell_at?.checked_sub(BIT).ok();
        at.filter(|_| at == lasts_at(&member.incident))
            .or(member.tell_at)
    });
    let planned = planned.max();
    let next = rules.remind_at(since, now);
    let soonest = now.checked_add(CALM).ok();
    let at = match planned {
        // They have just heard of it.
        _ if sound => next.max(soonest),
        None => next,
        // It was for one that ended, or before somebody was on it and left it.
        _ if planned < rules.remind_at(since, since) => next,
        // Or for one that was open for longer, so its reminders were further apart.
        _ if planned > next && planned > soonest => next.max(soonest),
        _ => planned,
    };
    for member in members.iter_mut().filter(|member| open(member)) {
        if !quiet(member) {
            let same = at == lasts_at(&member.incident);
            let bit = if same { BIT } else { SignedDuration::ZERO };
            member.tell_at = at.and_then(|at| at.checked_add(bit).ok());
        }
    }
}

enum Wait {
    /// Whatever arrives.
    Pause(Duration),
    /// Or until the bell rings.
    Idle(Duration),
}

fn plan(pending: &Pending, rules: Option<&Rules>, can_edit: bool) -> Plan {
    let now = (pending.incident.status, pending.incident.severity);
    let silenced = pending.incident.silenced.is_some();
    match pending.told {
        // It ended before it was told again.
        None if can_edit && now.0 != Status::Open && !pending.refs.is_empty() => Plan::Edit,
        None => Plan::Send,
        Some(_) if silenced && !can_edit => Plan::Nothing,
        Some(_) if rules.is_some_and(|rules| lasts(pending, rules)) => Plan::Send,
        // Editing makes no sound, and this has to be noticed.
        Some((_, before)) if now.0 == Status::Open && now.1 > before && !silenced => Plan::Send,
        // What was left for later no longer has to be told.
        Some(_) if !pending.changed() => Plan::Nothing,
        Some(_) if can_edit => Plan::Edit,
        Some(before) if before != now => Plan::Send,
        Some(_) => Plan::Nothing,
    }
}

/// If its message was deleted, it does not need another one: its end was told, or the
/// message about how it came back tells it.
fn nothing_new(pending: &Pending) -> bool {
    let told = pending.told.map(|(status, _)| status);
    pending.incident.status == Status::Resolved
        && (told == Some(Status::Resolved) || pending.incident.returned_as.is_some())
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
    use std::{
        collections::BTreeSet,
        sync::{
            Mutex,
            atomic::{AtomicI64, Ordering},
        },
    };

    use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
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
        /// The incidents it sent on their own.
        shown: Arc<Mutex<Vec<Incident>>>,
        /// The last group it sent.
        group: Arc<Mutex<Option<Group>>>,
        /// The titles of all that it ever said, by itself or in a group.
        titles: Arc<Mutex<BTreeSet<String>>>,
    }

    impl Fake {
        fn act(&self, what: String) -> Result<(), ChannelError> {
            if let Some(error) = self.errors.lock().unwrap().pop() {
                return Err(error);
            }
            self.log.lock().unwrap().push(what);
            Ok(())
        }

        fn say(&self, incidents: &[Incident]) {
            let titles = incidents.iter().map(|incident| incident.title.clone());
            self.titles.lock().unwrap().extend(titles);
        }
    }

    #[async_trait]
    impl Channel for Fake {
        fn can_edit(&self) -> bool {
            self.can_edit
        }
        async fn recipients(&self) -> Result<crate::channels::recipients::Recipients, StoreError> {
            Ok(crate::channels::recipients::Recipients::new())
        }
        async fn send(&self, i: &Incident) -> Result<String, ChannelError> {
            self.act(format!("send {} {}", i.status.as_str(), i.severity))?;
            self.shown.lock().unwrap().push(i.clone());
            self.say(std::slice::from_ref(i));
            Ok(format!("m{}", self.log.lock().unwrap().len()))
        }
        async fn edit(&self, message: &str, i: &Incident) -> Result<(), ChannelError> {
            self.act(format!(
                "edit {message} {} {}",
                match i.returned_as {
                    Some(now) if now > i.severity => "escalated",
                    Some(_) => "continued",
                    None => i.status.as_str(),
                },
                i.severity
            ))
        }

        async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
            self.act(format!("send {}, news {}", group.state(), group.news))?;
            *self.group.lock().unwrap() = Some(group.clone());
            self.say(&group.incidents);
            Ok(format!("m{}", self.log.lock().unwrap().len()))
        }

        async fn edit_group(&self, message: &str, group: &Group) -> Result<(), ChannelError> {
            self.act(format!("edit {message} {}", group.state()))?;
            self.say(&group.incidents);
            Ok(())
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
            clock: Arc::new(Timestamp::now),
        }
    }

    async fn report(worker: &Worker, event: Event) {
        let events = vec![Routed {
            copy: None,
            hosts: Default::default(),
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
            copy: None,
            hosts: Default::default(),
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
            copy: None,
            hosts: Default::default(),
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
            copy: None,
            hosts: Default::default(),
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
            copy: None,
            hosts: Default::default(),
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
    async fn a_failed_warning_that_becomes_critical_is_tried_again() {
        let fake = Fake::default();
        let worker = grouping(&fake, "");
        let broken = ChannelError::Failed("offline".into());
        fake.errors.lock().unwrap().push(broken);
        report(&worker, other("a", Severity::Warning)).await;
        assert!(fake.log.lock().unwrap().is_empty());
        report(&worker, other("a", Severity::Critical)).await;
        assert_eq!(*fake.log.lock().unwrap(), ["send open critical"]);
    }

    #[tokio::test]
    async fn many_critical_alerts_try_a_failed_group_once() {
        let fake = Fake::default();
        let worker = grouping(&fake, "");
        let broken = || ChannelError::Failed("offline".into());
        // The third would not find an error, and be sent.
        *fake.errors.lock().unwrap() = vec![broken(), broken()];
        report(&worker, other("a", Severity::Warning)).await;
        assert_eq!(fake.errors.lock().unwrap().len(), 1);
        for key in ["b", "c", "d"] {
            report(&worker, other(key, Severity::Critical)).await;
            assert!(fake.errors.lock().unwrap().is_empty());
        }
        assert!(fake.log.lock().unwrap().is_empty());
        worker.store.retry_now("ops").await.unwrap();
        while worker.step().await.unwrap().is_none() {}
        assert_eq!(*fake.log.lock().unwrap(), ["send 4 open, news critical"]);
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
            copy: None,
            hosts: Default::default(),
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

    fn at(second: &AtomicI64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + second.load(Ordering::Relaxed)).unwrap()
    }

    /// A worker that groups, in a time that only the test moves.
    struct Story {
        second: Arc<AtomicI64>,
        fake: Fake,
        worker: Worker,
    }

    impl Story {
        fn new(can_edit: bool, more: &str) -> Self {
            let second = Arc::new(AtomicI64::new(0));
            let shared = Arc::clone(&second);
            let fake = Fake {
                can_edit,
                ..Fake::default()
            };
            let worker = Worker {
                clock: Arc::new(move || at(&shared)),
                ..grouping(&fake, more)
            };
            Self {
                second,
                fake,
                worker,
            }
        }

        /// What the channel is asked after these events, at this minute.
        async fn at(&self, minute: i64, events: Vec<Event>) -> Vec<String> {
            self.arrive(minute, events).await;
            self.work().await
        }

        /// While the worker does nothing.
        async fn arrive(&self, minute: i64, events: Vec<Event>) {
            self.wait_until(minute * 60);
            let events = events.into_iter().map(|event| Routed {
                copy: None,
                hosts: Default::default(),
                event,
                destinations: vec!["ops".into()],
            });
            let events = events.collect();
            let store = &self.worker.store;
            store.ingest("test", events, self.now()).await.unwrap();
        }

        /// It arrives now, while the worker does nothing.
        async fn report(&self, event: Event) {
            let routed = Routed {
                copy: None,
                hosts: Default::default(),
                event,
                destinations: vec!["ops".into()],
            };
            let store = &self.worker.store;
            store
                .ingest("test", vec![routed], self.now())
                .await
                .unwrap();
        }

        /// The destination does not hear of these.
        async fn elsewhere(&self, minute: i64, events: Vec<Event>) {
            self.wait_until(minute * 60);
            let events = events.into_iter().map(|event| Routed {
                copy: None,
                hosts: Default::default(),
                event,
                destinations: Vec::new(),
            });
            let events = events.collect();
            let store = &self.worker.store;
            store.ingest("test", events, self.now()).await.unwrap();
        }

        async fn work(&self) -> Vec<String> {
            while self.worker.step().await.unwrap().is_none() {}
            std::mem::take(&mut *self.fake.log.lock().unwrap())
        }

        fn now(&self) -> Timestamp {
            at(&self.second)
        }

        fn wait_until(&self, second: i64) {
            self.second.store(second, Ordering::Relaxed);
        }

        /// Somebody does this about the one that is open.
        async fn act(&self, action: crate::store::Action) {
            let store = &self.worker.store;
            let open = store.incidents(true, Default::default(), 1);
            let target = Target::Incident(open.await.unwrap()[0].id);
            let done = store.act(None, target, action, "Mira", self.now());
            assert!(done.await.unwrap());
        }

        async fn act_on_all(&self, action: crate::store::Action) {
            let store = &self.worker.store;
            for open in store.incidents(true, Default::default(), 50).await.unwrap() {
                let target = Target::Incident(open.id);
                let done = store.act(None, target, action, "Mira", self.now());
                done.await.unwrap();
            }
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

    /// In which minutes something makes a sound, of what happens until one of them.
    async fn replay(can_edit: bool, more: &str, until: i64, events: &[(i64, Event)]) -> Vec<i64> {
        let story = Story::new(can_edit, more);
        let mut heard = Vec::new();
        for minute in 0..=until {
            let now = events.iter().filter(|(at, _)| *at == minute);
            let now = now.map(|(_, event)| event.clone()).collect();
            let sounds = sounds(&story.at(minute, now).await);
            heard.extend(std::iter::repeat_n(minute, sounds));
        }
        heard
    }

    #[tokio::test]
    async fn each_preset_makes_less_noise_and_none_hides_what_matters() {
        use Severity::{Critical, Warning};
        let spreads: Vec<_> = (0..20)
            .map(|n| (n / 2, other(&format!("s{n}"), Warning)))
            .collect();
        let comes_back: Vec<_> = (0..6)
            .flat_map(|n| {
                let ends = (n * 10 + 5, Event::resolved("a"));
                [(n * 10, other("a", Warning)), ends]
            })
            .collect();
        let gets_worse = [(0, other("a", Warning)), (7, other("a", Critical))];
        let with_others = [(0, other("a", Warning)), (3, other("b", Critical))];
        let forgotten = [(0, other("a", Critical))];
        for (name, until, events, [loud, balanced, quiet]) in [
            (
                "spreads",
                20,
                &spreads[..],
                [&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9][..], &[0, 2, 7], &[1, 4]],
            ),
            (
                "comes back",
                65,
                &comes_back,
                [&[0, 10, 20, 30, 40, 50], &[0, 10, 20], &[1, 10]],
            ),
            // What is critical is heard at once in all of them.
            ("gets worse", 20, &gets_worse, [&[0, 7], &[0, 7], &[1, 7]]),
            ("with others", 20, &with_others, [&[0, 3], &[0, 3], &[1, 3]]),
            (
                "forgotten",
                250,
                &forgotten,
                // One of half an hour comes a millisecond after, and this looks each minute.
                [&[0, 31, 61, 240], &[0, 60, 240], &[0, 240]],
            ),
        ] {
            for (preset, expected) in [("loud", loud), ("balanced", balanced), ("quiet", quiet)] {
                let rules = format!("preset = \"{preset}\"");
                let heard = replay(true, &rules, until, events).await;
                assert_eq!(heard, expected, "{name}, {preset}");
            }
            let standard = replay(true, "", until, events).await;
            assert_eq!(standard, balanced, "{name}: it is the default");
        }
    }

    #[tokio::test]
    async fn what_becomes_critical_while_it_is_held_is_heard_at_once() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "preset = \"quiet\"");
            let both = vec![other("a", Severity::Warning), other("b", Severity::Warning)];
            assert_eq!(story.at(0, both).await, [""; 0]);
            // Without waiting for the minute to end.
            let worse = vec![other("a", Severity::Critical)];
            let log = story.at(0, worse).await;
            assert_eq!(log, ["send 2 open, news critical"]);
        }
    }

    /// What is sent of what happens in these seconds, when the worker looks each ten.
    async fn seconds(can_edit: bool, rules: &str, events: &[(i64, Event)]) -> Vec<String> {
        let story = Story::new(can_edit, rules);
        let mut sent = Vec::new();
        for second in (0..=300).step_by(10) {
            story.wait_until(second);
            let now = events.iter().filter(|(at, _)| *at == second);
            let now = now.map(|(_, event)| Routed {
                copy: None,
                hosts: Default::default(),
                event: event.clone(),
                destinations: vec!["ops".into()],
            });
            let store = &story.worker.store;
            store
                .ingest("test", now.collect(), story.now())
                .await
                .unwrap();
            let log = story.work().await.into_iter();
            sent.extend(log.map(|line| format!("{second}: {line}")));
        }
        assert_eq!(story.worker.store.health("ops").await.unwrap().waiting, 0);
        sent
    }

    #[tokio::test]
    async fn what_is_over_before_it_is_told_is_not_told() {
        use Severity::{Critical, Warning};
        let opens = |second, key: &str| (second, other(key, Warning));
        let ends = |second, key: &str| (second, Event::resolved(key));
        let blip = |second, key: &str| [opens(second, key), ends(second + 30, key)];
        let wave: Vec<_> = (0..10).flat_map(|n| blip(0, &format!("w{n}"))).collect();
        for can_edit in [true, false] {
            for (name, events, expected) in [
                ("one", blip(0, "a").to_vec(), vec![]),
                ("some", [blip(0, "a"), blip(10, "b")].concat(), vec![]),
                // The next one waits as any other, and its message is only its own.
                (
                    "and then another",
                    [&blip(0, "a")[..], &[opens(100, "b")]].concat(),
                    vec!["160: send open warning"],
                ),
                (
                    "and then another that is brief too",
                    [blip(0, "a"), blip(100, "b")].concat(),
                    vec![],
                ),
                (
                    "with one that goes on",
                    [&blip(0, "a")[..], &[opens(10, "b")]].concat(),
                    vec!["60: send 1 open, 1 resolved, news warning"],
                ),
                // It is what matters, or may be.
                (
                    "critical",
                    vec![(0, other("a", Critical)), ends(0, "a")],
                    vec!["60: send resolved critical"],
                ),
                (
                    "it comes back",
                    [blip(0, "a"), blip(100, "a")].concat(),
                    vec!["160: send resolved warning"],
                ),
                (
                    "many at once",
                    wave.clone(),
                    vec!["60: send all 10 resolved, news info"],
                ),
                (
                    "not so brief",
                    vec![opens(0, "a"), ends(70, "a")],
                    if can_edit {
                        vec!["60: send open warning", "70: edit m1 resolved warning"]
                    } else {
                        vec!["60: send open warning", "70: send resolved warning"]
                    },
                ),
            ] {
                let sent = seconds(can_edit, "preset = \"quiet\"", &events).await;
                assert_eq!(sent, expected, "{name}, {can_edit}");
            }
            // Only if somebody asks for it.
            let rules = "wait_seconds = 60";
            let sent = seconds(can_edit, rules, &blip(0, "a")).await;
            assert_eq!(sent, ["60: send resolved warning"]);
        }
    }

    #[tokio::test]
    async fn what_was_critical_or_could_not_be_sent_is_not_brief() {
        use Severity::{Critical, Warning};
        for can_edit in [true, false] {
            // Before the worker looks, it was critical for a moment.
            let events = [
                (0, other("a", Critical)),
                (0, other("a", Warning)),
                (30, Event::resolved("a")),
            ];
            let sent = seconds(can_edit, "preset = \"quiet\"", &events).await;
            assert_eq!(sent, ["60: send resolved warning"], "{can_edit}");

            // As many as fit is as many as there can be.
            let wave: Vec<_> = (0..4)
                .flat_map(|n| {
                    let key = format!("w{n}");
                    [(0, other(&key, Warning)), (30, Event::resolved(key))]
                })
                .collect();
            let sent = seconds(can_edit, "preset = \"quiet\"\nmax_alerts = 4", &wave).await;
            assert_eq!(sent, ["60: send all 4 resolved, news info"], "{can_edit}");

            // It had to be sent, so its end is told when it can.
            let story = Story::new(can_edit, "preset = \"quiet\"");
            let broken = ChannelError::Failed("broken".into());
            *story.fake.errors.lock().unwrap() = vec![broken];
            assert_eq!(story.at(0, vec![other("a", Critical)]).await, [""; 0]);
            story.arrive(0, vec![other("a", Warning)]).await;
            story.arrive(0, vec![Event::resolved("a")]).await;
            assert_eq!(story.at(2, Vec::new()).await, ["send resolved warning"]);
        }
    }

    /// By email, two that are over each time before the worker looks. The third time, the
    /// second of them comes a minute later.
    async fn comes_and_goes(rules: &str) -> Vec<i64> {
        let story = Story::new(false, rules);
        let mut heard = Vec::new();
        for minute in 0..=80 {
            let both = [("a", [0, 10, 20]), ("b", [0, 10, 21])];
            for (key, _) in both.iter().filter(|(_, at)| at.contains(&minute)) {
                let events = vec![other(key, Severity::Warning), Event::resolved(*key)];
                story.arrive(minute, events).await;
            }
            let log = story.at(minute, Vec::new()).await;
            heard.extend(std::iter::repeat_n(minute, sounds(&log)));
        }
        heard
    }

    #[tokio::test]
    async fn what_waits_until_it_is_calm_is_told_once() {
        let heard = comes_and_goes("").await;
        assert_eq!(heard, [0, 10, 50]);
        // Without a wait there is nothing to leave out.
        assert_eq!(comes_and_goes("skip_brief = true").await, heard);
    }

    #[tokio::test]
    async fn a_brief_critical_one_that_comes_back_less_severe_is_no_news() {
        let story = Story::new(false, "preset = \"quiet\"");
        let mut heard = Vec::new();
        for minute in 0..=80 {
            let severity = match minute {
                0 | 24 => Some(Severity::Critical),
                12 | 36 => Some(Severity::Warning),
                _ => None,
            };
            if let Some(severity) = severity {
                let events = vec![other("a", severity), Event::resolved("a")];
                story.arrive(minute, events).await;
            }
            let log = story.at(minute, Vec::new()).await;
            heard.extend(std::iter::repeat_n(minute, sounds(&log)));
        }
        // The first time, and that it ended once it is calm.
        assert_eq!(heard, [1, 66]);
    }

    #[tokio::test]
    async fn what_is_brief_and_goes_from_server_to_server_is_heard_once() {
        use crate::store::Action;
        for can_edit in [true, false] {
            // Each time has its own message.
            let rules = "preset = \"quiet\"\nby = [\"server\"]\nwindow_seconds = 1";
            let story = Story::new(can_edit, rules);
            let on = |minute: i64, severity| {
                let server = ["db-1", "app-1", "web-1"][minute as usize / 5 % 3];
                let details = Details::new("a", Nature::Task, severity, "t");
                Event::Firing(details.about(SubjectKind::Server, server))
            };
            let mut heard = Vec::new();
            for minute in 0..=140 {
                if minute % 5 == 0 && minute <= 65 {
                    let severity = match minute {
                        30 => Severity::Critical,
                        _ => Severity::Warning,
                    };
                    story.arrive(minute, vec![on(minute, severity)]).await;
                    if minute == 45 {
                        story.act(Action::Silence(None)).await;
                        story.act(Action::Unsilence).await;
                    }
                    story.arrive(minute, vec![Event::resolved("a")]).await;
                }
                let log = story.at(minute, Vec::new()).await;
                heard.extend(std::iter::repeat_n(minute, sounds(&log)));
            }
            // The second time, when it is worse, after somebody silenced it, and that it
            // ended once it is calm.
            assert_eq!(heard, [6, 31, 46, 95], "{can_edit}");
        }
    }

    #[tokio::test]
    async fn what_goes_on_in_another_server_is_heard_even_if_it_was_brief_before() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "preset = \"quiet\"\nby = [\"server\"]");
            let on = |server: &str| {
                let details = Details::new("a", Nature::Task, Severity::Warning, "t");
                Event::Firing(details.about(SubjectKind::Server, server))
            };
            let mut heard = Vec::new();
            for minute in 0..=12 {
                let events = match minute {
                    0 | 5 => vec![on("db-1"), Event::resolved("a")],
                    10 => vec![on("app-1")],
                    _ => Vec::new(),
                };
                let log = story.at(minute, events).await;
                heard.extend(std::iter::repeat_n(minute, sounds(&log)));
            }
            assert_eq!(heard, [6, 11], "{can_edit}");
        }
    }

    #[tokio::test]
    async fn what_was_left_out_does_not_hold_what_was_silenced() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let rules = "preset = \"quiet\"\nnatures.task.update_seconds = 300";
            let story = Story::new(can_edit, rules);
            let both = ["a", "b"].map(|key| other(key, Severity::Warning));
            assert_eq!(story.at(0, both.into()).await, [""; 0]);
            story.arrive(0, vec![Event::resolved("a")]).await;
            // Once it is in the group, which is left out while it is silenced.
            story.act(Action::Silence(Some(70))).await;
            assert_eq!(story.at(1, Vec::new()).await, [""; 0]);
            story.wait_until(70);
            story.worker.store.wake(story.now()).await.unwrap();
            let log = story.work().await;
            let expected = ["send 1 open, 1 resolved, news warning"];
            assert_eq!(log, expected, "{can_edit}");
        }
    }

    #[tokio::test]
    async fn what_is_brief_and_keeps_coming_back_is_heard() {
        // Every five minutes for two hours, and never more than half a minute.
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "preset = \"quiet\"");
            let mut heard = Vec::new();
            for minute in 0..=120 {
                if minute % 5 == 0 {
                    story
                        .arrive(minute, vec![other("a", Severity::Warning)])
                        .await;
                    story.wait_until(minute * 60 + 30);
                    let end = vec![Routed {
                        copy: None,
                        hosts: Default::default(),
                        event: Event::resolved("a"),
                        destinations: vec!["ops".into()],
                    }];
                    let store = &story.worker.store;
                    store.ingest("test", end, story.now()).await.unwrap();
                }
                let log = story.at(minute, Vec::new()).await;
                heard.extend(std::iter::repeat_n(minute, sounds(&log)));
            }
            // The second time. Then they know, as of any other that keeps coming back.
            assert_eq!(heard, [6], "{can_edit}");
            // But not that it is worse, however brief that is.
            let worse = vec![other("a", Severity::Critical)];
            let log = story.at(125, worse).await;
            assert_eq!(sounds(&log), 1, "{can_edit}: {log:?}");
        }
    }

    /// When something makes a sound, in seconds, with the pause between messages that a
    /// destination really has.
    async fn paced(can_edit: bool, rules: &str, script: &[(i64, Event)]) -> Vec<i64> {
        paced_until_gone(can_edit, rules, script, None).await
    }

    /// Somebody deletes the message in the second `gone`.
    async fn paced_until_gone(
        can_edit: bool,
        rules: &str,
        script: &[(i64, Event)],
        gone: Option<i64>,
    ) -> Vec<i64> {
        let story = Story::new(can_edit, rules);
        let mut heard = Vec::new();
        for second in 0..=200 {
            story.wait_until(second);
            if gone == Some(second) {
                story.fake.errors.lock().unwrap().push(ChannelError::Gone);
            }
            for (_, event) in script.iter().filter(|(at, _)| *at == second) {
                let routed = Routed {
                    copy: None,
                    hosts: Default::default(),
                    event: event.clone(),
                    destinations: vec!["ops".into()],
                };
                let store = &story.worker.store;
                store
                    .ingest("test", vec![routed], story.now())
                    .await
                    .unwrap();
            }
            heard.extend(std::iter::repeat_n(second, sounds(&story.work().await)));
        }
        heard
    }

    #[tokio::test]
    async fn what_is_critical_does_not_wait_for_the_next_change() {
        use Severity::{Critical, Warning};
        let quiet = "preset = \"quiet\"\nnatures.task.update_seconds = 300";
        let joins = [(0, other("a", Warning)), (90, other("b", Critical))];
        assert_eq!(paced(false, quiet, &joins).await, [60, 90]);
        let worse = [(0, other("a", Warning)), (90, other("a", Critical))];
        assert_eq!(paced(false, quiet, &worse).await, [60, 90]);
        let usual = "natures.task.update_seconds = 60";
        let soon = [(0, other("a", Warning)), (5, other("b", Critical))];
        assert_eq!(paced(false, usual, &soon).await, [0, 5]);
        assert_eq!(
            paced(true, "natures.task.update_seconds = 30", &soon).await,
            [0, 5]
        );
        // Only what is critical.
        let warnings = [(0, other("a", Warning)), (5, other("b", Warning))];
        assert_eq!(paced(false, usual, &warnings).await, [0, 60]);
        let never = "natures.task.update_seconds = 60\ntell_from = \"never\"";
        assert_eq!(paced(false, never, &soon).await, [0, 60]);
    }

    #[tokio::test]
    async fn many_critical_ones_are_told_once_a_minute() {
        let keys = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
        let many = keys.iter().enumerate();
        let many = many.map(|(n, key)| (n as i64 * 12, other(key, Severity::Critical)));
        let many: Vec<_> = many.collect();
        let quiet = "preset = \"quiet\"\nnatures.task.update_seconds = 300";
        assert_eq!(paced(false, quiet, &many).await, [0, 60, 120]);
        // If they heard nothing for a minute, the next one does not wait.
        let far = [(0, many[0].1.clone()), (180, many[1].1.clone())];
        assert_eq!(paced(false, quiet, &far).await, [0, 180]);
        // Nor each time that the same one comes back.
        let back = (0..10).flat_map(|n| {
            let opens = (n * 12, other("a", Severity::Critical));
            [opens, (n * 12 + 6, Event::resolved("a"))]
        });
        let back: Vec<_> = back.collect();
        let loud = "preset = \"loud\"\nnatures.task.update_seconds = 60";
        assert_eq!(paced(false, loud, &back).await, [0, 60, 120]);
    }

    #[tokio::test]
    async fn if_the_critical_one_ends_the_others_wait_as_before() {
        use Severity::{Critical, Warning};
        let rules = "preset = \"loud\"\nnatures.task.update_seconds = 120";
        let script = [
            (0, other("a", Critical)),
            (5, other("b", Critical)),
            (6, other("c", Warning)),
        ];
        assert_eq!(paced(false, rules, &script).await[..2], [0, 60]);
        let [a, b, c] = script;
        let ends = [a, b, c, (10, Event::resolved("b"))];
        assert_eq!(paced(false, rules, &ends).await, [0, 120]);
    }

    #[tokio::test]
    async fn a_critical_one_that_got_better_still_counts_for_the_next() {
        use Severity::{Critical, Warning};
        let script = [
            (0, other("a", Critical)),
            (5, other("a", Warning)),
            (31, other("b", Critical)),
        ];
        let rules = "natures.task.update_seconds = 30";
        assert_eq!(paced(true, rules, &script).await, [0, 60]);
    }

    #[tokio::test]
    async fn a_message_that_takes_the_place_of_a_deleted_one_is_a_sound_too() {
        use Severity::{Critical, Warning};
        let script = [
            (0, other("a", Critical)),
            (100, other("a", Warning)),
            (105, other("b", Critical)),
        ];
        let rules = "natures.task.update_seconds = 30";
        let heard = paced_until_gone(true, rules, &script, Some(100)).await;
        assert_eq!(heard, [0, 100, 130]);
    }

    #[tokio::test]
    async fn a_quiet_email_does_not_hold_what_is_critical() {
        let with_others = [
            (0, other("a", Severity::Warning)),
            (3, other("b", Severity::Critical)),
        ];
        let heard = replay(false, "preset = \"quiet\"", 20, &with_others).await;
        assert_eq!(heard, [1, 3]);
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

    #[tokio::test]
    async fn what_keeps_coming_back_from_nobody_knows_where_is_quiet_too() {
        let story = Story::new(true, "by = [\"server\"]");
        for minute in [0, 10, 20] {
            assert_eq!(sounds(&story.opens(minute).await), 1, "{minute}");
            assert_eq!(sounds(&story.ends(minute + 5).await), 0, "{minute}");
        }
        for minute in [30, 40] {
            assert_eq!(sounds(&story.opens(minute).await), 0, "{minute}");
            assert_eq!(sounds(&story.ends(minute + 5).await), 0, "{minute}");
        }
        assert_eq!(sounds(&story.opens(86).await), 1);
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
            .act(None, target, action, "Mira", story.now());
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
    async fn on_another_server_it_is_heard_again() {
        let story = Story::new(true, "by = [\"server\"]");
        let on = |server: &str, severity| {
            let details = Details::new("a", Nature::Task, severity, "t");
            vec![Event::Firing(details.about(SubjectKind::Server, server))]
        };
        for minute in [0, 10, 20] {
            story.at(minute, on("db-1", Severity::Critical)).await;
            story.ends(minute + 5).await;
        }
        let log = story.at(30, on("app-1", Severity::Warning)).await;
        assert_eq!(sounds(&log), 1);
        // The other one was, but this one was not.
        let log = story.at(31, on("app-1", Severity::Critical)).await;
        assert_eq!(sounds(&log), 1);
    }

    #[tokio::test]
    async fn on_another_server_it_is_heard_again_even_if_the_last_time_was_not_sent() {
        // Each time has its own message.
        let story = Story::new(true, "by = [\"server\"]\nwindow_seconds = 1");
        let on = |server: &str, severity| {
            let details = Details::new("a", Nature::Task, severity, "t");
            vec![Event::Firing(details.about(SubjectKind::Server, server))]
        };
        story.at(0, on("db-1", Severity::Critical)).await;
        story.ends(5).await;
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        story.at(10, on("db-1", Severity::Critical)).await;
        story.arrive(10, vec![Event::resolved("a")]).await;
        let log = story.at(20, on("app-1", Severity::Warning)).await;
        assert!(log.contains(&"send open warning".into()), "{log:?}");
        let log = story.at(21, on("app-1", Severity::Critical)).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
    }

    #[tokio::test]
    async fn on_another_server_it_is_heard_even_if_its_website_is_not_known() {
        let story = Story::new(true, "by = [\"server\", \"site\"]");
        let on = |server: &str| {
            let details = Details::new("a", Nature::Task, Severity::Warning, "t");
            vec![Event::Firing(details.about(SubjectKind::Server, server))]
        };
        for minute in [0, 10, 20] {
            story.at(minute, on("db-1")).await;
            story.ends(minute + 5).await;
        }
        assert_eq!(sounds(&story.at(30, on("db-1")).await), 0);
        story.ends(35).await;
        assert_eq!(sounds(&story.at(40, on("app-1")).await), 1);
    }

    #[tokio::test]
    async fn what_was_heard_does_not_go_with_one_that_changes_of_server_while_it_waits() {
        let story = Story::new(true, "by = [\"server\"]\nwindow_seconds = 1");
        let on = |server: &str, severity| {
            let details = Details::new("a", Nature::Task, severity, "t");
            vec![Event::Firing(details.about(SubjectKind::Server, server))]
        };
        for minute in [0, 10] {
            story.at(minute, on("db-1", Severity::Critical)).await;
            story.ends(minute + 5).await;
        }
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        assert_eq!(
            sounds(&story.at(20, on("db-1", Severity::Warning)).await),
            0
        );
        let log = story.at(25, on("app-1", Severity::Warning)).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
        let log = story.at(26, on("app-1", Severity::Critical)).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
    }

    #[tokio::test]
    async fn what_comes_back_quietly_and_changes_of_server_is_heard_there() {
        let story = Story::new(true, "by = [\"server\"]");
        let on = |server: &str, severity| {
            let details = Details::new("a", Nature::Task, severity, "t");
            vec![Event::Firing(details.about(SubjectKind::Server, server))]
        };
        for minute in [0, 10] {
            story.at(minute, on("db-1", Severity::Critical)).await;
            story.ends(minute + 5).await;
        }
        story.at(20, on("db-1", Severity::Critical)).await;
        // Nobody was told that it ended, nor that it came back.
        story.arrive(25, vec![Event::resolved("a")]).await;
        story.arrive(26, on("db-1", Severity::Warning)).await;
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        assert_eq!(sounds(&story.work().await), 0);
        let log = story.at(30, on("app-1", Severity::Warning)).await;
        assert!(log.contains(&"send open warning".into()), "{log:?}");
        // The message of the other server says that it went on in another one.
        assert!(
            log.contains(&"edit m1 continued critical".into()),
            "{log:?}"
        );
        let log = story.at(31, on("app-1", Severity::Critical)).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
    }

    #[tokio::test]
    async fn what_comes_back_quietly_is_heard_where_its_name_says_that_it_is() {
        let story = Story::new(
            true,
            "by = [\"server\"]\nwindow_seconds = 7200\nmax_minutes = 600",
        );
        let on = |key: &str, server: &str, severity| {
            let details = Details::new(key, Nature::Task, severity, "t");
            Event::Firing(details.about(SubjectKind::Server, server))
        };
        let shop = |severity| {
            let details = Details::new("a", Nature::Task, severity, "t");
            let details = details.about(SubjectKind::Server, "db-1");
            Event::Firing(details.about(SubjectKind::Site, "shop.example.com"))
        };
        // Others are open where it is, and where it will be.
        let both = Details::new("c", Nature::Task, Severity::Warning, "t");
        let both = both.about(SubjectKind::Server, "db-1");
        let others = vec![
            on("b", "db-1", Severity::Warning),
            Event::Firing(both.about(SubjectKind::Server, "app-1")),
        ];
        story.at(0, others).await;
        for minute in [1, 10, 20] {
            story.at(minute, vec![shop(Severity::Critical)]).await;
            story.ends(minute + 5).await;
        }
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        let log = story.at(30, vec![shop(Severity::Warning)]).await;
        assert_eq!(sounds(&log), 0, "{log:?}");

        let server = crate::settings::Server {
            name: "app-1".into(),
            aliases: Vec::new(),
            sites: vec!["shop.example.com".into()],
        };
        let known = crate::subjects::Known::new(&[server]).unwrap();
        story.worker.store.rename(known).await.unwrap();
        let log = story.at(35, vec![]).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
    }

    #[tokio::test]
    async fn what_was_heard_goes_with_a_website_that_moves_only_if_its_message_does() {
        let on = |name: &str| {
            let server = crate::settings::Server {
                name: name.into(),
                aliases: Vec::new(),
                sites: vec!["shop.example.com".into()],
            };
            crate::subjects::Known::new(&[server]).unwrap()
        };
        // If others are in the messages of the last times, these are still of the old server.
        for (others, heard) in [(true, 1), (false, 0)] {
            let story = Story::new(true, "by = [\"server\"]\nwindow_seconds = 1");
            let shop = async |known: &crate::subjects::Known, minute: i64, severity| {
                story.wait_until(minute * 60);
                let shop = Details::new("a", Nature::Task, severity, "t");
                let mut events = vec![shop.about(SubjectKind::Site, "shop.example.com")];
                if others && minute < 20 {
                    let key = format!("b{minute}");
                    let other = Details::new(key, Nature::Task, Severity::Warning, "t");
                    events.push(other.about(SubjectKind::Server, "edge-1"));
                }
                let events = events.into_iter().map(Event::Firing).map(|event| Routed {
                    copy: None,
                    hosts: known.hosts_of(&event),
                    event: known.read(event),
                    destinations: vec!["ops".into()],
                });
                let store = &story.worker.store;
                let done = store.ingest("test", events.collect(), story.now());
                done.await.unwrap();
                story.work().await
            };
            let (old, new) = (on("edge-1"), on("edge-2"));
            for minute in [0, 10] {
                shop(&old, minute, Severity::Critical).await;
                story.ends(minute + 5).await;
            }
            let broken = ChannelError::Failed("broken".into());
            story.fake.errors.lock().unwrap().push(broken);
            assert_eq!(sounds(&shop(&old, 20, Severity::Warning).await), 0);
            story.worker.store.rename(new.clone()).await.unwrap();
            let log = story.at(25, vec![]).await;
            assert_eq!(sounds(&log), 1, "{log:?}");
            // It gets as bad as it was the last times.
            let log = shop(&new, 26, Severity::Critical).await;
            assert_eq!(sounds(&log), heard, "{log:?}");
        }
    }

    #[tokio::test]
    async fn as_severe_as_before_or_less_is_quiet_if_each_severity_has_its_message() {
        let story = Story::new(true, "by = [\"severity\"]");
        for minute in [0, 10, 20] {
            story.at(minute, vec![other("a", Severity::Critical)]).await;
            story.ends(minute + 5).await;
        }
        assert_eq!(sounds(&story.opens(30).await), 0);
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
                .act(None, target, silence, "Mira", story.now())
                .await
                .unwrap()
        );
        story.ends(25).await;
        assert!(story.opens(30).await.is_empty());
        story.wait_until(40 * 60);
        store.wake(story.now()).await.unwrap();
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

    fn a(severity: Severity) -> Vec<Event> {
        vec![other("a", severity)]
    }

    #[tokio::test]
    async fn the_end_of_the_last_time_is_not_told_once_it_is_back() {
        let story = Story::new(false, "");
        for minute in [0, 10, 20] {
            story.opens(minute).await;
            story.ends(minute + 5).await;
        }
        // Worse, so it has a message of its own.
        let log = story.at(30, a(Severity::Critical)).await;
        assert_eq!(log, ["send open critical"]);
        assert!(story.at(55, vec![]).await.is_empty());
        let wait = story.worker.step().await.unwrap();
        assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == IDLE));
        assert!(story.ends(56).await.is_empty());
        assert_eq!(story.at(86, vec![]).await, ["send resolved critical"]);
        assert!(story.at(200, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn a_late_sound_that_keeps_failing_is_seen() {
        let story = unstable(true, "").await;
        for minute in 60..67 {
            let broken = ChannelError::Failed("offline".into());
            story.fake.errors.lock().unwrap().push(broken);
            story.at(minute * 20 - 1_140, vec![]).await;
        }
        let store = &story.worker.store;
        let health = store.health("ops").await.unwrap();
        assert_eq!(
            (health.waiting, health.last_error.as_deref()),
            (1, Some("offline"))
        );
        assert!(store.stuck("ops").await.unwrap());
        assert_eq!(sounds(&story.at(500, vec![]).await), 1);
        assert_eq!(store.health("ops").await.unwrap().waiting, 0);
        assert!(!store.stuck("ops").await.unwrap());
    }

    #[tokio::test]
    async fn if_it_lasts_after_a_silence_it_makes_a_sound() {
        use crate::store::Action;
        for can_edit in [true, false] {
            for until in [None, Some(36_000)] {
                // It has to be told at minute 60, and it is silenced.
                let story = unstable(can_edit, "").await;
                story.wait_until(31 * 60);
                story.act(Action::Silence(until)).await;
                story.work().await;
                // Nothing at all: a message that was deleted would be sent again.
                for minute in [59, 60, 61, 90, 150, 600] {
                    let gone = vec![ChannelError::Gone];
                    *story.fake.errors.lock().unwrap() = gone;
                    let log = story.at(minute, vec![]).await;
                    assert!(log.is_empty(), "{minute} {log:?}");
                    assert_eq!(story.fake.errors.lock().unwrap().len(), 1);
                    let wait = story.worker.step().await.unwrap();
                    assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == IDLE));
                }
                story.fake.errors.lock().unwrap().clear();
                let store = &story.worker.store;
                assert_eq!(store.health("ops").await.unwrap().waiting, 0);
                story.act(Action::Unsilence).await;
                assert_eq!(sounds(&story.work().await), 1, "{can_edit}");
                assert!(story.at(700, vec![]).await.is_empty(), "{can_edit}");
            }
        }
    }

    #[tokio::test]
    async fn a_short_silence_does_not_change_when_it_makes_a_sound() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let story = unstable(can_edit, "").await;
            story.act(Action::Silence(None)).await;
            story.at(40, vec![]).await;
            story.act(Action::Unsilence).await;
            assert_eq!(sounds(&story.at(59, vec![]).await), 0, "{can_edit}");
            assert_eq!(sounds(&story.at(60, vec![]).await), 1, "{can_edit}");
        }
    }

    #[tokio::test]
    async fn if_the_silence_ends_by_itself_it_makes_only_one_sound() {
        for can_edit in [true, false] {
            let story = unstable(can_edit, "").await;
            let silence = crate::store::Action::Silence(Some(3_600));
            story.act(silence).await;
            story.at(80, vec![]).await;
            story.wait_until(100 * 60);
            story.worker.store.wake(story.now()).await.unwrap();
            assert_eq!(sounds(&story.work().await), 1, "{can_edit}");
            assert!(story.at(200, vec![]).await.is_empty(), "{can_edit}");
        }
    }

    #[tokio::test]
    async fn after_a_silence_nothing_is_told_if_it_ended_or_somebody_is_on_it() {
        use crate::store::Action;
        for ends in [true, false] {
            let story = unstable(true, "").await;
            story.act(Action::Silence(None)).await;
            story.at(100, vec![]).await;
            if ends {
                story.ends(101).await;
            } else {
                story.act(Action::Acknowledge).await;
                story.act(Action::Unsilence).await;
            }
            for minute in 102..200 {
                assert_eq!(sounds(&story.at(minute, vec![]).await), 0, "{ends}");
            }
        }
    }

    #[tokio::test]
    async fn an_email_is_not_sent_if_somebody_is_on_it() {
        let story = unstable(false, "").await;
        story.act(crate::store::Action::Acknowledge).await;
        for minute in [31, 60, 61, 200] {
            assert!(story.at(minute, vec![]).await.is_empty(), "{minute}");
        }
    }

    #[tokio::test]
    async fn the_worst_of_all_the_times_is_remembered() {
        let story = Story::new(true, "");
        let mut heard = Vec::new();
        for (minute, severity) in [
            (0, Severity::Critical),
            (10, Severity::Warning),
            (20, Severity::Warning),
            (30, Severity::Critical),
            (40, Severity::Warning),
            (50, Severity::Critical),
        ] {
            heard.push(sounds(&story.at(minute, a(severity)).await));
            story.ends(minute + 5).await;
        }
        assert_eq!(heard, [1, 1, 1, 0, 0, 0]);
    }

    #[tokio::test]
    async fn before_it_is_quiet_getting_worse_always_makes_a_sound() {
        let story = Story::new(true, "");
        story.at(0, a(Severity::Critical)).await;
        story.ends(5).await;
        assert_eq!(sounds(&story.at(10, a(Severity::Warning)).await), 1);
        assert_eq!(sounds(&story.at(11, a(Severity::Critical)).await), 1);
    }

    #[tokio::test]
    async fn one_that_is_silenced_and_gets_worse_makes_a_sound_even_if_it_was_as_bad_before() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            assert_eq!(sounds(&story.at(30, a(Severity::Info)).await), 0);
            story.wait_until(35 * 60);
            story.act(crate::store::Action::Silence(Some(3_600))).await;
            assert_eq!(sounds(&story.work().await), 0);
            let log = story.at(40, a(Severity::Critical)).await;
            assert_eq!(sounds(&log), 1, "{can_edit} {log:?}");
        }
    }

    #[tokio::test]
    async fn one_that_is_silenced_before_it_is_told_forgets_the_other_times() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            story.arrive(30, a(Severity::Info)).await;
            story.act(crate::store::Action::Silence(Some(3_600))).await;
            for (minute, severity) in [(31, Severity::Warning), (32, Severity::Critical)] {
                let log = story.at(minute, a(severity)).await;
                assert_eq!(sounds(&log), 1, "{can_edit} {severity} {log:?}");
            }
        }
    }

    #[tokio::test]
    async fn one_that_came_and_went_in_a_silence_makes_them_forget_the_other_times() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            story.arrive(30, a(Severity::Warning)).await;
            story.act(crate::store::Action::Silence(Some(3_600))).await;
            assert_eq!(sounds(&story.ends(31).await), 0);
            let log = story.at(35, a(Severity::Critical)).await;
            assert_eq!(sounds(&log), 1, "{can_edit} {log:?}");
        }
    }

    #[tokio::test]
    async fn what_was_heard_since_the_silence_counts_even_if_others_came_and_went_in_it() {
        let story = Story::new(true, "");
        for minute in [0, 10, 20] {
            story.at(minute, a(Severity::Critical)).await;
            story.ends(minute + 5).await;
        }
        story.at(30, a(Severity::Info)).await;
        story.act(crate::store::Action::Silence(Some(3_600))).await;
        story.ends(31).await;
        // It is worse than what is silenced, so they hear it.
        assert_eq!(sounds(&story.at(35, a(Severity::Warning)).await), 1);
        story.ends(36).await;
        // The same silence covers these. Nobody asked for another one.
        for minute in [40, 45] {
            assert_eq!(sounds(&story.at(minute, a(Severity::Info)).await), 0);
            story.ends(minute + 1).await;
        }
        let mut heard = Vec::new();
        for (minute, severity) in [
            (50, Severity::Info),
            (51, Severity::Warning),
            (52, Severity::Critical),
        ] {
            heard.push(sounds(&story.at(minute, a(severity)).await));
        }
        assert_eq!(heard, [0, 0, 1]);
    }

    #[tokio::test]
    async fn one_that_is_silenced_before_they_know_that_it_is_better_can_get_worse() {
        use crate::store::{Action, Next};
        for more in ["", "enabled = false"] {
            for can_edit in [true, false] {
                let story = Story::new(can_edit, more);
                story.at(0, a(Severity::Critical)).await;
                story.arrive(1, a(Severity::Info)).await;
                story.act(Action::Silence(Some(3_600))).await;
                let log = story.at(2, a(Severity::Critical)).await;
                assert_eq!(sounds(&log), 1, "{more} {can_edit} {log:?}");
            }
        }
        // Or while the message is on its way.
        let story = Story::new(true, "");
        story.arrive(0, a(Severity::Critical)).await;
        let worker = &story.worker;
        let store = &worker.store;
        let next = store.next_pending("ops", Arc::clone(&worker.grouping), story.now());
        let Some(Next::Group(group)) = next.await.unwrap() else {
            panic!("it has nothing to tell");
        };
        story.arrive(1, a(Severity::Info)).await;
        story.act(Action::Silence(Some(3_600))).await;
        let settled = settle(group.clone(), &worker.rules(&group), true, (worker.clock)());
        let delivered = store.group_delivered("ops", settled, vec!["m1".into()], story.now());
        delivered.await.unwrap();
        assert_eq!(sounds(&story.at(2, a(Severity::Critical)).await), 1);
    }

    #[tokio::test]
    async fn one_that_is_silenced_makes_a_sound_each_time_that_it_gets_worse() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            story.at(30, a(Severity::Info)).await;
            story.act(crate::store::Action::Silence(Some(3_600))).await;
            story.work().await;
            for (minute, severity) in [(40, Severity::Warning), (41, Severity::Critical)] {
                let log = story.at(minute, a(severity)).await;
                assert_eq!(sounds(&log), 1, "{can_edit} {severity} {log:?}");
            }
            // And now they heard it all.
            story.at(42, a(Severity::Warning)).await;
            assert_eq!(sounds(&story.at(43, a(Severity::Critical)).await), 0);
        }
    }

    #[tokio::test]
    async fn a_silence_while_the_message_is_on_its_way_is_not_forgotten() {
        use crate::store::{Action, Next};
        for what in ["", "gets worse", "silence ends"] {
            let story = Story::new(true, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            story.at(30, a(Severity::Info)).await;
            story.act(Action::Acknowledge).await;
            let worker = &story.worker;
            let store = &worker.store;
            let next = store.next_pending("ops", Arc::clone(&worker.grouping), story.now());
            let Some(Next::Group(group)) = next.await.unwrap() else {
                panic!("it has nothing to tell");
            };
            story.act(Action::Silence(Some(3_600))).await;
            match what {
                "gets worse" => story.arrive(30, a(Severity::Critical)).await,
                "silence ends" => story.act(Action::Unsilence).await,
                _ => {}
            }
            let settled = settle(group.clone(), &worker.rules(&group), true, (worker.clock)());
            let refs = group.refs.clone();
            let delivered = store.group_delivered("ops", settled, refs, story.now());
            delivered.await.unwrap();
            if what.is_empty() {
                let log = story.at(31, a(Severity::Warning)).await;
                assert_eq!(sounds(&log), 1, "{log:?}");
            }
            let log = story.at(32, a(Severity::Critical)).await;
            assert_eq!(sounds(&log), 1, "{what} {log:?}");
        }
    }

    #[tokio::test]
    async fn nor_if_it_ended_in_the_silence_before_the_message_arrived() {
        use crate::store::{Action, Next};
        let story = Story::new(true, "");
        for minute in [0, 10, 20] {
            story.at(minute, a(Severity::Critical)).await;
            story.ends(minute + 5).await;
        }
        story.arrive(30, a(Severity::Info)).await;
        let worker = &story.worker;
        let store = &worker.store;
        let next = store.next_pending("ops", Arc::clone(&worker.grouping), story.now());
        let Some(Next::Group(group)) = next.await.unwrap() else {
            panic!("it has nothing to tell");
        };
        // It was not told yet, so its delivery is deleted.
        story.act(Action::Silence(Some(3_600))).await;
        story.arrive(31, vec![Event::resolved("a")]).await;
        let settled = settle(group.clone(), &worker.rules(&group), true, (worker.clock)());
        let refs = group.refs.clone();
        let delivered = store.group_delivered("ops", settled, refs, story.now());
        delivered.await.unwrap();
        story.work().await;
        let log = story.at(35, a(Severity::Critical)).await;
        assert_eq!(sounds(&log), 1, "{log:?}");
    }

    #[tokio::test]
    async fn among_others_that_are_open_only_the_third_time_makes_a_sound() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        let both = vec![other("b", Severity::Warning), other("a", Severity::Warning)];
        assert_eq!(sounds(&story.at(0, both).await), 1);
        let mut heard = Vec::new();
        for minute in [10, 20, 30, 40] {
            story.ends(minute - 5).await;
            heard.push(sounds(&story.opens(minute).await));
        }
        assert_eq!(heard, [0, 1, 0, 0]);
    }

    #[tokio::test]
    async fn one_that_already_made_a_sound_does_not_make_a_late_one() {
        let story = unstable(true, "").await;
        assert_eq!(sounds(&story.at(31, a(Severity::Critical)).await), 1);
        assert!(story.at(60, vec![]).await.is_empty());
        assert!(story.at(61, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn once_somebody_is_on_it_there_is_nothing_left_to_tell() {
        let story = unstable(true, "").await;
        story.wait_until(59 * 60);
        story.act(crate::store::Action::Acknowledge).await;
        assert_eq!(story.work().await, ["edit m1 open warning"]);
        assert!(story.at(60, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn one_that_is_silenced_before_it_is_told_does_not_keep_the_worker_busy() {
        let story = Story::new(true, "natures.task.update_seconds = 600");
        for minute in [0, 11, 22] {
            story.opens(minute).await;
            story.ends(minute + 10).await;
        }
        // The message cannot change yet.
        assert!(story.opens(33).await.is_empty());
        story.act(crate::store::Action::Silence(Some(3_600))).await;
        assert!(story.at(64, vec![]).await.is_empty());
        let wait = story.worker.step().await.unwrap();
        assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == IDLE));
        // And when the silence ends it is heard.
        story.wait_until(94 * 60);
        story.worker.store.wake(story.now()).await.unwrap();
        assert_eq!(sounds(&story.work().await), 1);
    }

    #[tokio::test]
    async fn an_old_failure_does_not_delay_what_was_left_for_later() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        for minute in [0, 10, 20] {
            story.opens(minute).await;
            story.ends(minute + 5).await;
        }
        story.opens(30).await;
        let limit = ChannelError::Wait(Duration::from_secs(3_600));
        story.fake.errors.lock().unwrap().push(limit);
        story.at(31, vec![other("b", Severity::Info)]).await;
        // Nobody wants to hear of the one that failed.
        let store = &story.worker.store;
        let open = store.incidents(true, Default::default(), 2).await.unwrap();
        let silence = crate::store::Action::Silence(None);
        let target = Target::Incident(open[1].id);
        assert!(
            store
                .act(None, target, silence, "Mira", story.now())
                .await
                .unwrap()
        );
        story.wait_until(59 * 60 + 30);
        let wait = story.worker.step().await.unwrap();
        assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == Duration::from_secs(30)));
    }

    /// The server does not answer.
    fn server_down(server: &str) -> Event {
        let key = format!("ping/{server}");
        let details = Details::new(key, Nature::Outage, Severity::Critical, "It is down");
        let details = details.about(SubjectKind::Server, server);
        Event::Firing(details.label("down", "server"))
    }

    fn server_up(server: &str) -> Event {
        Event::resolved(format!("ping/{server}"))
    }

    /// Something critical that is in some servers.
    fn on(servers: &[&str], key: &str, nature: Nature) -> Event {
        let details = Details::new(key, nature, Severity::Critical, key);
        let about = |details: Details, server: &&str| details.about(SubjectKind::Server, *server);
        Event::Firing(servers.iter().fold(details, about))
    }

    const WAITS: &str = "wait_for_server = true\nby = [\"source\", \"server\"]";

    #[tokio::test]
    async fn what_fails_in_a_server_that_is_down_waits_until_it_is_back() {
        use Nature::{Degradation, Outage};
        for can_edit in [true, false] {
            let story = Story::new(can_edit, WAITS);
            let down = story.at(0, vec![server_down("edge-1")]).await;
            assert_eq!(down, ["send open critical"]);
            let shop = on(&["edge-1"], "shop", Outage);
            let slow = on(&["edge-1"], "slow", Degradation);
            assert_eq!(story.at(1, vec![shop, slow]).await, [""; 0]);
            // What it says again does not make it go.
            let shop = on(&["edge-1"], "shop", Outage);
            assert_eq!(story.at(2, vec![shop]).await, [""; 0]);
            let health = async || story.worker.store.health("ops").await.unwrap();
            assert_eq!(health().await.waiting, 0);
            let back = story.at(60, vec![server_up("edge-1")]).await;
            assert_eq!(sounds(&back), usize::from(!can_edit), "{back:?}");
            // What starts with it has a moment to do it.
            assert_eq!(story.at(62, vec![Event::resolved("shop")]).await, [""; 0]);
            assert_eq!(story.at(64, vec![]).await, [""; 0]);
            assert_eq!(story.at(66, vec![]).await, ["send open critical"]);
            assert_eq!(
                story.fake.shown.lock().unwrap().last().unwrap().title,
                "slow"
            );
        }
    }

    #[tokio::test]
    async fn only_what_is_there_waits() {
        use Nature::{Outage, Security, Task};
        let another = Details::new("closed", Outage, Severity::Critical, "A port is closed");
        let another = another.about(SubjectKind::Server, "edge-2");
        let sent = ["send open critical"];
        for (what, event, waits) in [
            ("in it", on(&["edge-1"], "a", Outage), true),
            ("in another", on(&["db-1"], "a", Outage), false),
            ("nowhere", on(&[], "a", Outage), false),
            (
                "also in one that works",
                on(&["edge-1", "db-1"], "a", Outage),
                false,
            ),
            ("one that is not down", on(&["edge-2"], "a", Outage), false),
            ("a break-in", on(&["edge-1"], "a", Security), false),
            ("a backup", on(&["edge-1"], "a", Task), false),
            ("another server", server_down("db-1"), false),
            (
                "it too, for another tool",
                {
                    let Event::Firing(mut details) = server_down("edge-1") else {
                        panic!()
                    };
                    details.key = "another".to_owned();
                    Event::Firing(details)
                },
                false,
            ),
        ] {
            let story = Story::new(true, &format!("{WAITS}\nalone_from = \"info\""));
            story
                .at(
                    0,
                    vec![server_down("edge-1"), Event::Firing(another.clone())],
                )
                .await;
            // The closed port was not because of its server.
            assert_eq!(story.at(1, vec![]).await, sent);
            let mut told = story.at(2, vec![event]).await;
            told.extend(story.at(3, vec![]).await);
            assert_eq!(told, if waits { &sent[..0] } else { &sent[..] }, "{what}");
        }
        // Nor if nobody asked for it.
        let story = Story::new(true, "alone_from = \"info\"");
        story.at(0, vec![server_down("edge-1")]).await;
        assert_eq!(story.at(1, vec![on(&["edge-1"], "a", Outage)]).await, sent);
    }

    #[tokio::test]
    async fn nothing_waits_for_what_the_destination_did_not_hear() {
        let story = Story::new(true, WAITS);
        story.elsewhere(0, vec![server_down("edge-1")]).await;
        let shop = || on(&["edge-1"], "shop", Nature::Outage);
        assert_eq!(story.at(1, vec![shop()]).await, [""; 0]);
        assert_eq!(story.at(2, vec![]).await, ["send open critical"]);
        // Nor if its message could not be sent yet.
        let story = Story::new(true, WAITS);
        let fails = || {
            let broken = ChannelError::Failed("offline".into());
            story.fake.errors.lock().unwrap().push(broken);
        };
        fails();
        assert_eq!(story.at(0, vec![server_down("edge-1")]).await, [""; 0]);
        // In another message, which does not wait for that one.
        let slow = on(&["edge-1"], "slow", Nature::Degradation);
        assert_eq!(story.at(0, vec![slow]).await, [""; 0]);
        fails();
        assert_eq!(story.at(1, vec![]).await, ["send open critical"]);
        let shown = story.fake.shown.lock().unwrap();
        assert_eq!(shown.last().unwrap().title, "slow");
    }

    #[tokio::test]
    async fn nothing_waits_for_more_than_a_day() {
        let story = Story::new(true, &format!("{WAITS}\nremind_after = []"));
        story.at(0, vec![server_down("edge-1")]).await;
        let fail = ["shop", "mail"].map(|key| on(&["edge-1"], key, Nature::Degradation));
        assert_eq!(story.at(10, fail.into()).await, [""; 0]);
        assert_eq!(story.at(24 * 60 + 9, vec![]).await, [""; 0]);
        let next = story.worker.store.next_attempt("ops").await.unwrap();
        assert_eq!(
            next,
            Some(Timestamp::from_second(story.now().as_second() + 60).unwrap())
        );
        // Together, as if they had just come.
        let told = story.at(24 * 60 + 11, vec![]).await;
        assert_eq!(told, ["send 2 open, news critical"]);
    }

    #[tokio::test]
    async fn what_waits_for_others_also_waits_for_the_server() {
        // In a minute it would have gone out, but by then they know why.
        let story = Story::new(true, "wait_for_server = true\nwait_seconds = 120");
        let Event::Firing(mut slow) = on(&["edge-1"], "slow", Nature::Degradation) else {
            panic!()
        };
        slow.severity = Severity::Warning;
        assert_eq!(story.at(0, vec![Event::Firing(slow)]).await, [""; 0]);
        assert_eq!(story.at(1, vec![server_down("edge-1")]).await.len(), 1);
        assert_eq!(story.at(5, vec![]).await, [""; 0]);
        story.at(10, vec![server_up("edge-1")]).await;
        // Once it is back it waits for others, as always.
        story.at(16, vec![]).await;
        assert_eq!(story.at(19, vec![]).await, ["send open warning"]);
    }

    #[tokio::test]
    async fn one_that_was_told_and_comes_back_while_the_server_is_down_ends_well() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, WAITS);
            let shop = || on(&["edge-1"], "shop", Nature::Outage);
            story.at(0, vec![shop()]).await;
            assert_eq!(story.at(1, vec![]).await.len(), 1);
            story.at(2, vec![server_down("edge-1")]).await;
            // It ends and comes back before anything is sent.
            story.arrive(3, vec![Event::resolved("shop")]).await;
            story.arrive(3, vec![shop()]).await;
            let told = story.work().await;
            assert!(
                told.iter().all(|line| line.contains("resolved")),
                "{told:?}"
            );
            assert_eq!(told.len(), 1, "{told:?}");
            story.at(4, vec![Event::resolved("shop")]).await;
            story.at(5, vec![server_up("edge-1")]).await;
            assert_eq!(story.at(20, vec![]).await, [""; 0]);
        }
    }

    /// A few seconds after the start.
    async fn soon(story: &Story, second: i64, event: Event) -> Vec<String> {
        story.wait_until(second);
        story.report(event).await;
        story.work().await
    }

    #[tokio::test]
    async fn the_server_may_be_the_last_one_to_be_reported() {
        for more in [WAITS, "wait_for_server = true"] {
            let story = Story::new(true, more);
            for key in ["shop", "database"] {
                let fails = on(&["edge-1"], key, Nature::Outage);
                assert_eq!(soon(&story, 0, fails).await, [""; 0], "{more}");
            }
            let told = soon(&story, 59, server_down("edge-1")).await;
            assert_eq!(told, ["send open critical"], "{more}");
            assert_eq!(story.at(10, vec![]).await, [""; 0], "{more}");
            // One of them ends before the server is back, and nobody hears of it.
            assert_eq!(story.at(11, vec![Event::resolved("shop")]).await, [""; 0]);
            story.at(12, vec![server_up("edge-1")]).await;
            assert_eq!(story.at(18, vec![]).await, ["send open critical"], "{more}");
            let told = story
                .fake
                .shown
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .title
                .clone();
            assert_eq!(told, "database", "{more}");
        }
    }

    #[tokio::test]
    async fn what_ends_while_the_server_is_being_told_is_not_told() {
        let story = Story::new(true, WAITS);
        let shop = on(&["edge-1"], "shop", Nature::Outage);
        assert_eq!(soon(&story, 0, shop).await, [""; 0]);
        story.arrive(0, vec![server_down("edge-1")]).await;
        let (store, now) = (&story.worker.store, story.now());
        let next = store.next_pending("ops", Arc::clone(&story.worker.grouping), now);
        let Some(Next::Group(group)) = next.await.unwrap() else {
            panic!()
        };
        // Its message is on its way.
        let told = store.group_delivered("ops", group, vec!["m".into()], now);
        told.await.unwrap();
        story.arrive(0, vec![Event::resolved("shop")]).await;
        assert_eq!(story.at(10, vec![]).await, [""; 0]);
    }

    #[tokio::test]
    async fn what_was_not_the_server_is_told_within_a_minute() {
        let shop = || on(&["edge-1"], "shop", Nature::Outage);
        let story = Story::new(true, WAITS);
        assert_eq!(soon(&story, 0, shop()).await, [""; 0]);
        // The worker comes back by itself, and saying it again does not put it off.
        let wait = story.worker.step().await.unwrap();
        assert!(matches!(wait, Some(Wait::Idle(wait)) if wait == Duration::from_secs(60)));
        assert_eq!(soon(&story, 40, shop()).await, [""; 0]);
        assert_eq!(story.at(1, vec![]).await, ["send open critical"]);

        // One that ended by then too, and at once.
        let story = Story::new(true, WAITS);
        assert_eq!(soon(&story, 0, shop()).await, [""; 0]);
        let told = soon(&story, 30, Event::resolved("shop")).await;
        assert_eq!(told, ["send resolved critical"]);
        assert_eq!(story.at(10, vec![]).await, [""; 0]);

        // Also if by then the configuration does not say to wait.
        let mut story = Story::new(true, WAITS);
        assert_eq!(soon(&story, 0, shop()).await, [""; 0]);
        story.worker.grouping = Story::new(true, "").worker.grouping;
        let told = soon(&story, 30, Event::resolved("shop")).await;
        assert_eq!(told, ["send resolved critical"]);
    }

    #[tokio::test]
    async fn a_busy_worker_tells_of_the_server_first() {
        for more in [WAITS, "wait_for_server = true"] {
            for held in [true, false] {
                let story = Story::new(true, more);
                let shop = on(&["edge-1"], "shop", Nature::Outage);
                if held {
                    assert_eq!(soon(&story, 0, shop).await, [""; 0]);
                } else {
                    story.arrive(0, vec![shop]).await;
                }
                story.wait_until(59);
                story.report(server_down("edge-1")).await;
                // The minute is over when it can work again.
                story.wait_until(61);
                assert_eq!(story.work().await, ["send open critical"], "{more} {held}");
                let title = story.fake.shown.lock().unwrap()[0].title.clone();
                assert_eq!(title, "It is down", "{more} {held}");
                assert_eq!(story.at(10, vec![]).await, [""; 0], "{more} {held}");
            }
        }
    }

    #[tokio::test]
    async fn what_ended_waits_to_see_if_the_server_is_told() {
        for fails in [false, true] {
            let story = Story::new(true, WAITS);
            // In another message, which does not wait for that one.
            let shop = on(&["edge-1"], "shop", Nature::Degradation);
            assert_eq!(soon(&story, 0, shop).await, [""; 0]);
            story.wait_until(50);
            story.report(server_down("edge-1")).await;
            story.wait_until(55);
            story.report(Event::resolved("shop")).await;
            if fails {
                let broken = ChannelError::Failed("offline".into());
                story.fake.errors.lock().unwrap().push(broken);
            }
            story.wait_until(61);
            let told: &[&str] = match fails {
                // They do not know of the server, so they have to know of this.
                true => &["send resolved critical"],
                false => &["send open critical"],
            };
            assert_eq!(story.work().await, told);
        }
    }

    #[tokio::test]
    async fn a_silenced_server_holds_nothing_that_was_not_told_of_it() {
        let story = Story::new(true, WAITS);
        story.arrive(0, vec![server_down("edge-1")]).await;
        story.act(crate::store::Action::Silence(Some(3_600))).await;
        let shop = on(&["edge-1"], "shop", Nature::Outage);
        assert_eq!(soon(&story, 1, shop).await, [""; 0]);
        assert_eq!(story.at(2, vec![]).await, ["send open critical"]);
    }

    #[tokio::test]
    async fn nothing_waits_for_a_server_whose_message_fails() {
        let slow = || on(&["edge-1"], "slow", Nature::Degradation);
        // By itself, or with others that failed before it came.
        for (more, others) in [
            ("wait_for_server = true\nalone_from = \"critical\"", 0),
            ("wait_for_server = true\nby = [\"source\"]", 2),
        ] {
            let story = Story::new(true, more);
            let fails = || {
                // It is not tried again for an hour.
                let broken = ChannelError::Wait(Duration::from_secs(3_600));
                story.fake.errors.lock().unwrap().push(broken);
            };
            for other in 0..others {
                fails();
                let told = soon(&story, other, server_down(&format!("db-{other}"))).await;
                assert_eq!(told, [""; 0], "{more}");
            }
            if others == 0 {
                fails();
            }
            assert_eq!(soon(&story, 2, server_down("edge-1")).await, [""; 0]);
            assert_eq!(soon(&story, 2, slow()).await, [""; 0], "{more}");
            story.wait_until(63);
            let told = story.work().await;
            assert_eq!(told, ["send open critical"], "{more}");
            let title = story.fake.shown.lock().unwrap()[0].title.clone();
            assert_eq!(title, "slow", "{more}");
        }
    }

    #[tokio::test]
    async fn what_ended_with_its_server_is_not_told_if_nobody_waits_any_more() {
        let mut story = Story::new(true, WAITS);
        story.at(0, vec![server_down("edge-1")]).await;
        let shop = on(&["edge-1"], "shop", Nature::Outage);
        assert_eq!(story.at(1, vec![shop]).await, [""; 0]);
        story.arrive(2, vec![Event::resolved("shop")]).await;
        // It starts again with another configuration.
        story.worker.grouping = Story::new(true, "").worker.grouping;
        assert_eq!(story.work().await, [""; 0]);
    }

    #[tokio::test]
    async fn what_ended_before_its_server_was_given_up_is_not_told() {
        // Four minutes after the server is back, the minute ends when its five do.
        for second in [239, 240, 241] {
            let story = Story::new(true, WAITS);
            story.at(0, vec![server_down("edge-1")]).await;
            story.at(10, vec![server_up("edge-1")]).await;
            let shop = on(&["edge-1"], "shop", Nature::Outage);
            assert_eq!(soon(&story, 600 + second, shop).await, [""; 0]);
            story.wait_until(600 + 270);
            story.report(Event::resolved("shop")).await;
            // The worker was busy until later.
            assert_eq!(story.at(16, vec![]).await, [""; 0], "{second}");
        }
        // One that was still failing by then is, although it ended before the worker saw it.
        let story = Story::new(true, WAITS);
        story.at(0, vec![server_down("edge-1")]).await;
        let shop = on(&["edge-1"], "shop", Nature::Outage);
        assert_eq!(story.at(1, vec![shop]).await, [""; 0]);
        story.at(10, vec![server_up("edge-1")]).await;
        story.arrive(16, vec![Event::resolved("shop")]).await;
        assert_eq!(story.at(17, vec![]).await, ["send resolved critical"]);
    }

    #[tokio::test]
    async fn an_outage_does_not_explain_what_ended_before_it() {
        // Also if the server was down another time, long before.
        for before in [false, true] {
            for down in [20, 7_200] {
                let story = Story::new(true, WAITS);
                if before {
                    story.at(0, vec![server_down("edge-1")]).await;
                    story.at(1, vec![server_up("edge-1")]).await;
                }
                let slow = on(&["edge-1"], "slow", Nature::Degradation);
                assert_eq!(soon(&story, 3_600, slow).await, [""; 0]);
                story.wait_until(3_602);
                story.report(Event::resolved("slow")).await;
                story.wait_until(3_600 + down);
                story.report(server_down("edge-1")).await;
                let mut told = story.work().await;
                told.sort();
                let both = ["send open critical", "send resolved critical"];
                assert_eq!(told, both, "{before} {down}");
            }
        }
    }

    #[tokio::test]
    async fn what_ended_before_the_worker_saw_it_is_not_told_if_it_was_the_server() {
        for more in [WAITS, "wait_for_server = true"] {
            // The server is still down, or was back long ago.
            for back in [false, true] {
                let story = Story::new(true, more);
                story
                    .arrive(0, vec![on(&["edge-1"], "shop", Nature::Outage)])
                    .await;
                story.wait_until(50);
                story.report(server_down("edge-1")).await;
                story.wait_until(55);
                story.report(Event::resolved("shop")).await;
                story.wait_until(61);
                if back {
                    story.arrive(10, vec![server_up("edge-1")]).await;
                    story.wait_until(1_200);
                }
                let told = story.work().await;
                let status = if back { "resolved" } else { "open" };
                assert_eq!(told, [format!("send {status} critical")], "{more} {back}");
                let title = story.fake.shown.lock().unwrap()[0].title.clone();
                assert_eq!(title, "It is down", "{more} {back}");
                assert_eq!(story.at(60, vec![]).await, [""; 0], "{more} {back}");
            }
        }
        // Nobody asked for it.
        let story = Story::new(true, "by = [\"source\", \"server\"]");
        story
            .arrive(0, vec![on(&["edge-1"], "shop", Nature::Outage)])
            .await;
        story.arrive(0, vec![server_down("edge-1")]).await;
        story.arrive(1, vec![Event::resolved("shop")]).await;
        let told = story.work().await;
        assert_eq!(told, ["send 1 open, 1 resolved, news critical"]);
    }

    #[tokio::test]
    async fn what_failed_and_is_silenced_does_not_hold_the_server() {
        use crate::store::Action;
        let story = Story::new(true, "wait_for_server = true\nby = [\"source\"]");
        for (second, server) in [(0, "db-1"), (1, "db-2")] {
            // It is not tried again for an hour.
            let broken = ChannelError::Wait(Duration::from_secs(3_600));
            story.fake.errors.lock().unwrap().push(broken);
            assert_eq!(soon(&story, second, server_down(server)).await, [""; 0]);
        }
        let slow = on(&["edge-1"], "slow", Nature::Degradation);
        assert_eq!(soon(&story, 2, slow).await, [""; 0]);
        // It is in the message that failed.
        assert_eq!(soon(&story, 50, server_down("edge-1")).await, [""; 0]);
        let store = &story.worker.store;
        let open = store.incidents(true, Default::default(), 9).await.unwrap();
        let mut failed: Vec<i64> = open.iter().map(|incident| incident.id).collect();
        failed.sort_unstable();
        for id in &failed[..2] {
            let target = Target::Incident(*id);
            let done = store.act(None, target, Action::Silence(None), "Mira", story.now());
            assert!(done.await.unwrap());
        }
        story.wait_until(62);
        assert_eq!(story.work().await, ["send open critical"]);
        let title = story.fake.shown.lock().unwrap()[0].title.clone();
        assert_eq!(title, "It is down");
    }

    #[tokio::test]
    async fn what_failed_long_before_its_server_waits_but_is_told() {
        for ends in [true, false] {
            let story = Story::new(true, WAITS);
            let slow = on(&["edge-1"], "slow", Nature::Degradation);
            // The worker is busy until the server is down too.
            story.arrive(0, vec![slow]).await;
            story.arrive(5, vec![server_down("edge-1")]).await;
            assert_eq!(story.work().await, ["send open critical"]);
            let title = story.fake.shown.lock().unwrap()[0].title.clone();
            assert_eq!(title, "It is down");
            assert_eq!(story.at(6, vec![]).await, [""; 0]);
            if ends {
                let told = story.at(7, vec![Event::resolved("slow")]).await;
                assert_eq!(told, ["send resolved critical"]);
            } else {
                story.at(7, vec![server_up("edge-1")]).await;
                assert_eq!(story.at(13, vec![]).await, ["send open critical"]);
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_goes_down_twice_explains_what_did_not_start_in_between() {
        let story = Story::new(true, WAITS);
        story.at(0, vec![server_down("edge-1")]).await;
        story.at(1, vec![server_up("edge-1")]).await;
        // It had five minutes to start, and the server went down again.
        let shop = on(&["edge-1"], "shop", Nature::Outage);
        story.arrive(2, vec![shop]).await;
        story.at(4, vec![server_down("edge-1")]).await;
        story.arrive(20, vec![Event::resolved("shop")]).await;
        assert_eq!(story.at(25, vec![]).await, [""; 0]);
    }

    #[tokio::test]
    async fn what_failed_while_the_server_worked_is_told_even_if_it_went_down_again() {
        let by_itself = "wait_for_server = true\nalone_from = \"info\"";
        for more in [WAITS, "wait_for_server = true", by_itself] {
            // The five minutes of the first time end at the seventh.
            for (again, told) in [(6, false), (7, false), (8, true), (50, true)] {
                let story = Story::new(true, more);
                story.at(0, vec![server_down("edge-1")]).await;
                let slow = on(&["edge-1"], "slow", Nature::Degradation);
                assert_eq!(story.at(1, vec![slow]).await, [""; 0]);
                // The worker is busy from here on.
                story.arrive(2, vec![server_up("edge-1")]).await;
                story.arrive(again, vec![server_down("edge-1")]).await;
                story.arrive(again + 1, vec![Event::resolved("slow")]).await;
                story.at(again + 2, vec![]).await;
                let heard = story.fake.titles.lock().unwrap().contains("slow");
                assert_eq!(heard, told, "{more} {again}");
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_keeps_going_down_explains_all_that_time() {
        for more in [
            WAITS,
            "wait_for_server = true",
            "wait_for_server = true\nalone_from = \"info\"",
        ] {
            for busy in [false, true] {
                let story = Story::new(true, more);
                let mut events = vec![
                    (0, server_down("edge-1")),
                    (5, on(&["edge-1"], "slow", Nature::Degradation)),
                ];
                // Each time it is the same message, which only has the last one.
                for time in 0..5 {
                    events.push((10 + time * 100, server_up("edge-1")));
                    events.push((100 + time * 100, server_down("edge-1")));
                }
                events.push((525, Event::resolved("slow")));
                for (second, event) in events {
                    story.wait_until(second);
                    story.report(event).await;
                    if !busy {
                        story.work().await;
                    }
                }
                story.at(30, vec![]).await;
                let titles = story.fake.titles.lock().unwrap();
                assert!(titles.contains("It is down"), "{more} {busy}");
                assert!(!titles.contains("slow"), "{more} {busy}");
            }
        }
    }

    #[tokio::test]
    async fn what_they_heard_before_of_a_server_counts_even_if_the_next_message_fails() {
        let story = Story::new(true, WAITS);
        let fails = || {
            let broken = ChannelError::Failed("offline".into());
            story.fake.errors.lock().unwrap().push(broken);
        };
        let slow = || on(&["edge-1"], "slow", Nature::Degradation);
        assert_eq!(soon(&story, 0, server_down("edge-1")).await.len(), 1);
        assert_eq!(soon(&story, 5, slow()).await, [""; 0]);
        soon(&story, 10, server_up("edge-1")).await;
        fails();
        soon(&story, 100, server_down("edge-1")).await;
        fails();
        assert_eq!(soon(&story, 101, Event::resolved("slow")).await, [""; 0]);
        story.at(30, vec![]).await;
        assert!(!story.fake.titles.lock().unwrap().contains("slow"));

        // They did not hear of any of the times.
        let story = Story::new(true, WAITS);
        for (second, event) in [
            (0, server_down("edge-1")),
            (5, slow()),
            (10, server_up("edge-1")),
            (100, server_down("edge-1")),
            (200, Event::resolved("slow")),
        ] {
            story.wait_until(second);
            story.report(event).await;
        }
        // Both fail, and the one of the server again.
        for _ in 0..3 {
            let broken = ChannelError::Failed("offline".into());
            story.fake.errors.lock().unwrap().push(broken);
        }
        let mut second = 210;
        while story.fake.titles.lock().unwrap().is_empty() {
            story.wait_until(second);
            story.work().await;
            second += 1;
        }
        let titles = story.fake.titles.lock().unwrap();
        assert_eq!(*titles, BTreeSet::from(["slow".to_owned()]));
    }

    #[tokio::test]
    async fn nothing_waits_for_a_server_that_joins_a_message_that_failed() {
        for ends in [true, false] {
            let story = Story::new(true, "wait_for_server = true\nby = [\"source\"]");
            for (second, server) in [(0, "db-1"), (1, "db-2")] {
                // It is not tried again for an hour.
                let broken = ChannelError::Wait(Duration::from_secs(3_600));
                story.fake.errors.lock().unwrap().push(broken);
                assert_eq!(soon(&story, second, server_down(server)).await, [""; 0]);
            }
            // The worker sees all of this at once.
            story.wait_until(2);
            let slow = on(&["edge-1"], "slow", Nature::Degradation);
            story.report(slow).await;
            story.wait_until(50);
            story.report(server_down("edge-1")).await;
            if ends {
                story.wait_until(55);
                story.report(Event::resolved("slow")).await;
            }
            story.wait_until(62);
            let status = if ends { "resolved" } else { "open" };
            let told = story.work().await;
            assert_eq!(told, [format!("send {status} critical")]);
            assert!(story.fake.titles.lock().unwrap().contains("slow"));
        }
    }

    #[tokio::test]
    async fn what_was_not_the_server_the_last_time_explains_nothing() {
        for (was_server, told) in [(false, true), (true, false)] {
            let story = Story::new(true, WAITS);
            // The same alert, which only the second time says that it is the server.
            let first = if was_server {
                server_down("edge-1")
            } else {
                on(&["edge-1"], "ping/edge-1", Nature::Outage)
            };
            for (second, event) in [
                (0, first),
                (30, on(&["edge-1"], "slow", Nature::Degradation)),
            ] {
                soon(&story, second, event).await;
            }
            story.wait_until(60);
            assert_eq!(story.work().await.len(), usize::from(!was_server));
            for (second, event) in [
                (80, server_up("edge-1")),
                (100, server_down("edge-1")),
                (140, Event::resolved("slow")),
            ] {
                // The worker is busy until the server is down.
                story.wait_until(second);
                story.report(event).await;
                if second != 80 {
                    story.work().await;
                }
            }
            story.at(30, vec![]).await;
            let titles = story.fake.titles.lock().unwrap();
            assert!(titles.contains("It is down"));
            assert_eq!(titles.contains("slow"), told, "{was_server}");
        }
    }

    #[tokio::test]
    async fn an_alert_that_was_the_server_still_explains_what_failed_then() {
        // Later it is about something in another server, and in one it is the server again.
        for again in [false, true] {
            let story = Story::new(
                true,
                "wait_for_server = true\nby = [\"source\"]\nwindow_seconds = 600",
            );
            let another = || on(&["edge-2"], "ping/edge-1", Nature::Outage);
            let mut events = vec![
                (0, server_down("edge-1")),
                (5, on(&["edge-1"], "slow", Nature::Degradation)),
                (10, server_up("edge-1")),
                (100, another()),
                (161, another()),
            ];
            if again {
                events.push((170, server_up("edge-1")));
                events.push((180, server_down("edge-1")));
            }
            events.push((200, Event::resolved("slow")));
            for (second, event) in events {
                soon(&story, second, event).await;
            }
            story.at(30, vec![]).await;
            let titles = story.fake.titles.lock().unwrap();
            assert!(titles.contains("ping/edge-1"), "{again}");
            assert!(!titles.contains("slow"), "{again}");
        }
    }

    #[tokio::test]
    async fn a_message_that_was_sent_told_of_the_times_before_it_too() {
        let story = Story::new(true, WAITS);
        let fails = || {
            let broken = ChannelError::Failed("offline".into());
            story.fake.errors.lock().unwrap().push(broken);
        };
        // The first message cannot be sent, the second is, and the third is not.
        fails();
        story.report(server_down("edge-1")).await;
        assert_eq!(story.work().await, [""; 0]);
        for (second, event) in [
            (1, server_up("edge-1")),
            (2, on(&["edge-1"], "slow", Nature::Degradation)),
        ] {
            story.wait_until(second);
            story.report(event).await;
        }
        let sent = soon(&story, 100, server_down("edge-1")).await;
        assert_eq!(sent, ["send open critical"]);
        soon(&story, 110, server_up("edge-1")).await;
        fails();
        soon(&story, 200, server_down("edge-1")).await;
        soon(&story, 201, Event::resolved("slow")).await;
        story.at(30, vec![]).await;
        assert!(!story.fake.titles.lock().unwrap().contains("slow"));
    }

    #[tokio::test]
    async fn a_message_about_something_else_does_not_tell_of_the_server() {
        // What fails comes before that message, or after it and before one that fails.
        for before in [true, false] {
            let rules = "wait_for_server = true\nby = [\"source\"]\nwindow_seconds = 600";
            let story = Story::new(true, rules);
            let fails = || {
                let broken = ChannelError::Wait(Duration::from_secs(60));
                story.fake.errors.lock().unwrap().push(broken);
            };
            let slow = || on(&["edge-1"], "slow", Nature::Degradation);
            fails();
            soon(&story, 0, server_down("edge-1")).await;
            story.wait_until(10);
            story.report(server_up("edge-1")).await;
            // The same alert takes its message, about something in another server.
            story
                .report(on(&["edge-2"], "ping/edge-1", Nature::Outage))
                .await;
            if before {
                story.report(slow()).await;
            }
            story.wait_until(75);
            story.work().await;
            let titles = || story.fake.titles.lock().unwrap().clone();
            assert!(titles().contains("ping/edge-1"), "{before}");
            assert!(!titles().contains("It is down"), "{before}");
            if !before {
                soon(&story, 80, slow()).await;
                soon(&story, 85, server_up("edge-1")).await;
                fails();
                soon(&story, 150, server_down("edge-1")).await;
                soon(&story, 160, Event::resolved("slow")).await;
            }
            assert!(titles().contains("slow"), "{before}");
        }
    }

    #[tokio::test]
    async fn what_ended_waits_until_they_know_of_all_that_explains_it() {
        use crate::store::Action;
        for fails in [false, true] {
            // Two tools check the server, and each one has its message.
            let story = Story::new(true, "wait_for_server = true\nalone_from = \"info\"");
            let another = || {
                let Event::Firing(mut details) = server_down("edge-1") else {
                    panic!()
                };
                details.key = "another".to_owned();
                Event::Firing(details)
            };
            story.report(server_down("edge-1")).await;
            story.act(Action::Silence(None)).await;
            story
                .report(on(&["edge-1"], "slow", Nature::Degradation))
                .await;
            // The first one is known only by its end, which waits.
            story.wait_until(100);
            story.act_on_all(Action::Unsilence).await;
            story.report(server_up("edge-1")).await;
            story.wait_until(300);
            story.report(another()).await;
            let store = &story.worker.store;
            let next = store.next_pending("ops", Arc::clone(&story.worker.grouping), story.now());
            // The second one is told before.
            let Some(Next::One(one)) = next.await.unwrap() else {
                panic!()
            };
            assert_eq!(one.incident.status, crate::incident::Status::Resolved);
            let later = Timestamp::from_second(story.now().as_second() + 20).unwrap();
            let incidents = vec![(one.incident.id, Severity::Critical)];
            store
                .failed("ops", incidents, "offline".into(), later)
                .await
                .unwrap();
            assert_eq!(story.work().await[0], "send open critical");
            story.wait_until(350);
            story.report(Event::resolved("slow")).await;
            if fails {
                let broken = ChannelError::Wait(Duration::from_secs(3_600));
                story.fake.errors.lock().unwrap().push(broken);
            }
            // The first one goes before, and if it fails the worker stops for a while.
            for minute in [20, 21] {
                story.at(minute, vec![]).await;
            }
            let titles = story.fake.titles.lock().unwrap();
            assert_eq!(titles.contains("slow"), fails);
        }
    }

    /// Whatever fails and however busy the worker is: always the same for each seed.
    #[tokio::test]
    async fn only_what_the_server_explains_is_left_out() {
        const BACK: i64 = 300;
        const SERVERS: [&str; 2] = ["edge-1", "edge-2"];
        let (mut told_some, mut left_some) = (0, 0);
        for seed in 1..=30_u64 {
            let more = ["", "alone_from = \"info\"", "skip_brief = false"][(seed % 5 % 3) as usize];
            let long = "wait_for_server = true\nby = [\"source\"]\nwindow_seconds = 3600";
            let rules = ["wait_for_server = true", WAITS, long][(seed / 2 % 3) as usize];
            let story = Story::new(seed % 7 != 0, &format!("{rules}\n{more}"));
            let mut state = seed;
            let mut random = |most: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (state >> 33) % most
            };
            // In some, messages fail. Then more is told, as they may not know of the server.
            let breaks = seed % 3 == 0;
            let mut second = 0;
            let mut outages: [Vec<(i64, i64)>; 2] = Default::default();
            // In some, the same alert may be about something else, in the other server. If
            // it takes the message of an outage that was not told, nobody hears of that.
            let mixes = seed % 4 == 0;
            let mut others = [false; 2];
            // On the first server, or on both.
            let mut fails: Vec<(i64, i64, usize)> = Vec::new();
            for _ in 0..40 {
                second += [1, 7, 25, 45, 130, 400, 2_000][random(7) as usize];
                story.wait_until(second);
                let which = random(2) as usize;
                let (server, outages) = (SERVERS[which], &mut outages[which]);
                let is_down = outages.last().is_some_and(|(_, end)| *end == i64::MAX);
                match random(6) {
                    0 | 1 if is_down => {
                        outages.last_mut().unwrap().1 = second;
                        story.report(server_up(server)).await;
                    }
                    0 | 1 if others[which] => {
                        others[which] = false;
                        story.report(server_up(server)).await;
                    }
                    0 | 1 if mixes && random(3) == 0 => {
                        others[which] = true;
                        let key = format!("ping/{server}");
                        let other = on(&[SERVERS[1 - which]], &key, Nature::Outage);
                        story.report(other).await;
                    }
                    0 | 1 => {
                        outages.push((second, i64::MAX));
                        story.report(server_down(server)).await;
                    }
                    2 | 3 => {
                        let key = format!("site {}", fails.len());
                        let servers = 1 + random(2) as usize;
                        fails.push((second, i64::MAX, servers));
                        story
                            .report(on(&SERVERS[..servers], &key, Nature::Outage))
                            .await;
                    }
                    _ => {
                        let open = fails.iter().position(|(_, end, _)| *end == i64::MAX);
                        if let Some(open) = open {
                            fails[open].1 = second;
                            story.report(Event::resolved(format!("site {open}"))).await;
                        }
                    }
                }
                if random(3) == 0 {
                    if breaks && random(2) == 0 {
                        let broken = ChannelError::Failed("offline".into());
                        story.fake.errors.lock().unwrap().push(broken);
                    }
                    story.work().await;
                }
            }
            // All ends, long after.
            story.wait_until(second + 1);
            for (server, outages) in SERVERS.iter().zip(&mut outages) {
                if let Some((_, end)) = outages.last_mut().filter(|(_, end)| *end == i64::MAX) {
                    *end = second + 1;
                    story.report(server_up(server)).await;
                }
            }
            story.fake.errors.lock().unwrap().clear();
            for later in 1..=3 {
                story.wait_until(second + later * 4_000);
                story.work().await;
            }
            let titles = story.fake.titles.lock().unwrap();
            for (id, (start, end, servers)) in fails.iter().enumerate() {
                let title = format!("site {id}");
                let told = titles.contains(&title);
                // Each second since they would have been told, if the worker had time.
                let mut seconds = (start + 60).min(*end)..=*end;
                let explained = seconds.all(|now| {
                    let is_down =
                        |(down, up): &(i64, i64)| *down <= now && now < up.saturating_add(BACK);
                    let mut its = outages[..*servers].iter();
                    its.all(|outages| outages.iter().any(is_down))
                });
                let what = format!(
                    "seed {seed}, {rules}, {more}, {title}: {start} to {end}, {servers} of {outages:?}"
                );
                if explained {
                    assert!(!told || breaks || mixes, "it was the server: {what}");
                    left_some += usize::from(!told);
                } else {
                    assert!(told, "it was not the server: {what}");
                    told_some += 1;
                }
            }
        }
        assert!(told_some > 20 && left_some > 20, "{told_some} {left_some}");
    }

    /// Whatever happens, in any order: always the same for each seed.
    #[tokio::test]
    async fn whatever_happens_nothing_that_matters_is_missed() {
        use crate::store::Action;
        for seed in 1..=8_u64 {
            let can_edit = seed % 2 == 0;
            // With another that may share the message, what makes a sound depends on it.
            let two = seed / 2 % 2 == 0;
            let more = ["", "tell_from = \"critical\""][(seed / 4 % 2) as usize];
            let story = Story::new(can_edit, more);
            let store = &story.worker.store;
            let mut state = seed;
            let mut random = |most: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (state >> 33) % most
            };
            let (mut minute, mut heard, mut last) = (0, 0, 0);
            // The worst that they heard of these times in a row, or since a silence.
            let (mut run, mut worst) = (None, None);
            for step in 0..120 {
                minute += [1, 2, 4, 9, 31][random(5) as usize];
                let what = format!("seed {seed}, step {step}, minute {minute}");
                story.wait_until(minute * 60);
                store.wake(story.now()).await.unwrap();
                let open = store.incidents(true, Default::default(), 2).await.unwrap();
                let key = if two && random(2) == 0 { "b" } else { "a" };
                let firing = |severity| {
                    vec![Event::Firing(Details::new(
                        key,
                        Nature::Task,
                        severity,
                        key,
                    ))]
                };
                let is_open = open.iter().any(|incident| incident.title == key);
                match random(12) {
                    0..=2 if is_open => story.arrive(minute, vec![Event::resolved(key)]).await,
                    0..=2 => {
                        let severity = Severity::ALL[random(3) as usize];
                        story.arrive(minute, firing(severity)).await;
                    }
                    3..=6 if is_open => {
                        let severity = Severity::ALL[random(3) as usize];
                        story.arrive(minute, firing(severity)).await;
                    }
                    7..=8 if is_open => {
                        story.act(Action::Silence(Some(1_200))).await;
                        run = Some(open[0].recurring_since);
                        worst = Some(open[0].severity);
                    }
                    9 if is_open => story.act(Action::Acknowledge).await,
                    11 if is_open && open[0].silenced.is_some() => {
                        story.act(Action::Unsilence).await;
                    }
                    10 => {
                        let broken = ChannelError::Failed("broken".into());
                        // No more than one, or trying again would not be enough.
                        *story.fake.errors.lock().unwrap() = vec![broken];
                    }
                    _ => {}
                }
                if random(2) == 0 {
                    // The worker is late.
                    continue;
                }
                let mut log = story.work().await;
                // One that failed is tried again by now.
                story.wait_until(minute * 60 + 30);
                log.extend(story.work().await);
                let wait = story.worker.step().await.unwrap();
                assert!(
                    matches!(wait, Some(Wait::Idle(wait)) if !wait.is_zero()),
                    "it does not rest: {what}"
                );
                assert_eq!(store.health("ops").await.unwrap().waiting, 0, "{what}");

                let now = store.incidents(true, Default::default(), 2).await.unwrap();
                let Some(incident) = now.first() else {
                    let open = log.last().is_some_and(|line| line.contains(" open"));
                    assert!(!open, "it says that it is open: {what} {log:?}");
                    continue;
                };
                if two {
                    continue;
                }
                let ended = |line: &String| line.starts_with("send resolved");
                assert!(
                    incident.id != last || !log.iter().any(ended),
                    "it did not end: {what} {log:?}"
                );
                if incident.id != last {
                    (last, heard) = (incident.id, 0);
                }
                if run != Some(incident.recurring_since) {
                    (run, worst) = (Some(incident.recurring_since), None);
                }
                let told = |line: &&String| line.starts_with("send") && line.contains(" open");
                let sound = log.iter().any(|line| told(&line));
                let worse = Some(incident.severity) > worst && incident.silenced.is_none();
                assert!(sound || !worse, "it is worse: {what} {log:?}");
                if sound {
                    worst = worst.max(Some(incident.severity));
                }
                heard += log.iter().filter(told).count();
                let lasts = story.now().duration_since(incident.first_seen) > CALM;
                let wanted = incident.acknowledged_by.is_none() && incident.silenced.is_none();
                assert!(
                    heard > 0 || !(lasts && wanted),
                    "nobody heard of it: {what}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_old_message_says_how_it_came_back() {
        // With a group or without.
        for more in ["", "enabled = false"] {
            let story = Story::new(true, more);
            story.opens(0).await;
            story.ends(5).await;
            assert_eq!(
                story.at(10, a(Severity::Critical)).await,
                ["send open critical", "edit m1 escalated warning"],
                "{more}"
            );
            // Too late to go on in the same message.
            story.ends(15).await;
            assert_eq!(
                story.opens(20).await,
                ["send open warning", "edit m1 continued critical"],
                "{more}"
            );
            // And long after, it is not the same.
            story.ends(25).await;
            let log = story.at(56, a(Severity::Critical)).await;
            assert_eq!(log, ["send open critical"], "{more}");
        }
        for more in ["", "enabled = false"] {
            let story = Story::new(false, more);
            story.opens(0).await;
            story.ends(5).await;
            let log = story.at(10, a(Severity::Critical)).await;
            assert_eq!(log, ["send open critical"], "{more}");
        }
    }

    #[tokio::test]
    async fn a_group_counts_apart_what_came_back_worse() {
        let story = Story::new(true, "");
        let both = vec![other("a", Severity::Warning), other("b", Severity::Warning)];
        story.at(0, both).await;
        story
            .at(5, vec![Event::resolved("a"), Event::resolved("b")])
            .await;
        assert_eq!(
            story.at(10, a(Severity::Critical)).await,
            ["send open critical", "edit m1 1 escalated, 1 resolved"]
        );
    }

    #[tokio::test]
    async fn who_is_not_told_that_it_is_back_only_knows_that_it_ended() {
        for more in ["", "enabled = false"] {
            let story = Story::new(true, more);
            story.opens(0).await;
            story.ends(5).await;
            story.elsewhere(10, a(Severity::Info)).await;
            assert!(story.work().await.is_empty(), "{more}");
            // Now it does go there, and it is worse.
            assert_eq!(
                story.at(12, a(Severity::Critical)).await,
                ["send open critical", "edit m1 escalated warning"],
                "{more}"
            );
        }
    }

    #[tokio::test]
    async fn each_destination_is_told_how_it_came_back_for_it() {
        for more in ["", "enabled = false"] {
            let story = Story::new(true, more);
            let pager = Fake {
                can_edit: true,
                ..Fake::default()
            };
            let ops = &story.worker;
            let other_worker = Worker {
                store: Arc::clone(&ops.store),
                destination: "pager".into(),
                channel: Arc::new(pager.clone()),
                page: None,
                grouping: Arc::clone(&ops.grouping),
                bell: Arc::default(),
                clock: Arc::clone(&ops.clock),
            };
            let mut logs = Vec::new();
            for (minute, severity, destinations) in [
                (0, Severity::Warning, vec!["ops", "pager"]),
                (10, Severity::Info, vec!["ops"]),
                (20, Severity::Critical, vec!["ops", "pager"]),
            ] {
                story.wait_until(minute * 60);
                let events = vec![Routed {
                    copy: None,
                    hosts: Default::default(),
                    event: other("a", severity),
                    destinations: destinations.into_iter().map(String::from).collect(),
                }];
                ops.store.ingest("test", events, story.now()).await.unwrap();
                let log = story.work().await;
                while other_worker.step().await.unwrap().is_none() {}
                logs.push((log, std::mem::take(&mut *pager.log.lock().unwrap())));
                story.ends(minute + 5).await;
                while other_worker.step().await.unwrap().is_none() {}
                pager.log.lock().unwrap().clear();
            }
            let lines = |lines: &[&str]| lines.iter().map(|l| l.to_string()).collect::<Vec<_>>();
            assert_eq!(
                logs[1..],
                [
                    (
                        lines(&["send open info", "edit m1 continued warning"]),
                        lines(&[])
                    ),
                    (
                        lines(&["send open critical", "edit m1 escalated info"]),
                        lines(&["send open critical", "edit m1 escalated warning"])
                    ),
                ],
                "{more}"
            );
        }
    }

    #[tokio::test]
    async fn a_deleted_message_is_not_sent_again_to_say_that_it_is_back() {
        for more in ["", "enabled = false"] {
            let story = Story::new(true, more);
            story.opens(0).await;
            story.ends(5).await;
            story.arrive(10, a(Severity::Warning)).await;
            assert!(story.worker.step().await.unwrap().is_none());
            story.fake.errors.lock().unwrap().push(ChannelError::Gone);
            assert_eq!(story.work().await, ["send open warning"], "{more}");
            assert!(story.at(11, vec![]).await.is_empty(), "{more}");
        }
    }

    #[tokio::test]
    async fn without_a_group_each_end_is_told_even_if_it_is_back() {
        for fails in [false, true] {
            let story = Story::new(false, "enabled = false");
            story.opens(0).await;
            if fails {
                let broken = ChannelError::Failed("broken".into());
                story.fake.errors.lock().unwrap().push(broken);
                assert!(story.ends(5).await.is_empty());
            } else {
                story.arrive(5, vec![Event::resolved("a")]).await;
            }
            assert_eq!(
                story.opens(6).await,
                ["send resolved warning", "send open warning"],
                "{fails}"
            );
        }
    }

    #[tokio::test]
    async fn a_notice_in_between_does_not_matter() {
        let story = Story::new(true, "");
        story.opens(0).await;
        story.ends(5).await;
        let notice = Details::new("a", Nature::Task, Severity::Info, "t");
        story.at(7, vec![Event::Notice(notice)]).await;
        story.arrive(10, a(Severity::Warning)).await;
        story.act(crate::store::Action::Silence(Some(600))).await;
        story.work().await;
        story.wait_until(20 * 60);
        story.worker.store.wake(story.now()).await.unwrap();
        let log = story.work().await;
        assert!(log.contains(&"edit m1 continued warning".into()), "{log:?}");
    }

    /// It ended, and somebody silences it as soon as it is back.
    async fn back_in_a_silence() -> Story {
        let story = Story::new(true, "");
        story.opens(0).await;
        story.act(crate::store::Action::Silence(Some(3_600))).await;
        story.ends(5).await;
        assert!(story.opens(10).await.is_empty());
        story
    }

    #[tokio::test]
    async fn one_that_breaks_out_of_a_silence_escalated() {
        let story = back_in_a_silence().await;
        assert_eq!(
            story.at(12, a(Severity::Critical)).await,
            ["send open critical", "edit m1 escalated warning"]
        );
    }

    #[tokio::test]
    async fn what_came_and_went_in_a_silence_does_not_hide_how_it_came_back() {
        let story = back_in_a_silence().await;
        assert!(story.ends(15).await.is_empty());
        assert_eq!(
            story.at(20, a(Severity::Critical)).await,
            ["send open critical", "edit m1 escalated warning"]
        );
    }

    async fn three_times(can_edit: bool) -> Story {
        let story = Story::new(can_edit, "");
        for minute in [0, 10, 20] {
            story.opens(minute).await;
            story.ends(minute + 5).await;
        }
        story
    }

    #[tokio::test]
    async fn a_worker_that_is_late_does_not_make_it_wait_again() {
        for can_edit in [true, false] {
            let story = three_times(can_edit).await;
            story.arrive(30, a(Severity::Warning)).await;
            assert_eq!(sounds(&story.at(61, vec![]).await), 1, "{can_edit}");
            assert!(story.at(91, vec![]).await.is_empty(), "{can_edit}");
        }
    }

    #[tokio::test]
    async fn the_calm_counts_from_when_it_ended() {
        let story = unstable(false, "").await;
        story.arrive(35, vec![Event::resolved("a")]).await;
        assert!(story.at(59, vec![]).await.is_empty());
        assert!(story.at(64, vec![]).await.is_empty());
        assert_eq!(story.at(65, vec![]).await, ["send resolved warning"]);
        assert!(story.at(95, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn one_that_ends_when_it_was_to_be_told_waits_until_it_is_calm() {
        let story = unstable(false, "").await;
        assert!(story.ends(60).await.is_empty());
        assert!(story.at(89, vec![]).await.is_empty());
        assert_eq!(story.at(90, vec![]).await, ["send resolved warning"]);
        assert!(story.at(120, vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn its_end_is_told_if_it_comes_back_for_others() {
        let story = unstable(false, "").await;
        story.ends(35).await;
        story.wait_until(40 * 60);
        let events = vec![Routed {
            copy: None,
            hosts: Default::default(),
            event: other("a", Severity::Info),
            destinations: Vec::new(),
        }];
        let store = &story.worker.store;
        store.ingest("test", events, story.now()).await.unwrap();
        assert!(story.work().await.is_empty());
        assert_eq!(story.at(65, vec![]).await, ["send resolved warning"]);
    }

    #[tokio::test]
    async fn its_end_is_told_if_it_came_back_and_ended_in_a_silence() {
        let story = unstable(false, "").await;
        story.ends(35).await;
        story.arrive(40, a(Severity::Warning)).await;
        story.act(crate::store::Action::Silence(Some(3_600))).await;
        assert!(story.work().await.is_empty());
        assert!(story.ends(50).await.is_empty());
        assert_eq!(story.at(65, vec![]).await, ["send resolved warning"]);
    }

    #[tokio::test]
    async fn the_old_message_says_that_it_is_back_once_the_silence_ends() {
        let story = Story::new(true, "");
        story.opens(0).await;
        story.ends(5).await;
        story.arrive(10, a(Severity::Critical)).await;
        story.act(crate::store::Action::Silence(Some(600))).await;
        assert_eq!(story.work().await, ["edit m1 resolved warning"]);
        story.wait_until(20 * 60);
        story.worker.store.wake(story.now()).await.unwrap();
        assert_eq!(
            story.work().await,
            ["send open critical", "edit m1 escalated warning"]
        );
    }

    /// These open, a few in each minute.
    async fn grow(story: &Story, minute: i64, keys: std::ops::Range<usize>) -> Vec<String> {
        let events = keys.map(|key| other(&format!("k{key}"), Severity::Warning));
        story.at(minute, events.collect()).await
    }

    #[tokio::test]
    async fn a_group_that_grows_makes_a_sound_again() {
        let story = Story::new(true, "");
        let mut heard = Vec::new();
        for key in 0..45 {
            if sounds(&grow(&story, key as i64 / 5, key..key + 1).await) > 0 {
                heard.push(key + 1);
            }
        }
        assert_eq!(heard, [1, 5, 15, 40]);
    }

    #[tokio::test]
    async fn if_many_come_at_once_it_makes_one_sound() {
        let story = Story::new(true, "");
        grow(&story, 0, 0..1).await;
        assert_eq!(
            grow(&story, 1, 1..20).await,
            ["send 20 open, news warning", "delete m1"]
        );
        assert_eq!(sounds(&grow(&story, 2, 20..39).await), 0);
        // And if the first message has them, it already told it.
        let story = Story::new(true, "");
        grow(&story, 0, 0..6).await;
        assert_eq!(sounds(&grow(&story, 1, 6..14).await), 0);
    }

    #[tokio::test]
    async fn some_that_come_and_go_do_not_make_it_grow_each_time() {
        let story = Story::new(true, "");
        assert_eq!(sounds(&grow(&story, 0, 0..5).await), 1);
        for minute in 1..10 {
            let key = minute as usize + 4;
            let ended = vec![Event::resolved(format!("k{}", key - 1))];
            assert_eq!(sounds(&story.at(minute, ended).await), 0);
            assert_eq!(sounds(&grow(&story, minute, key..key + 1).await), 0);
        }
        // Once it is over, it is another problem.
        let ended = ["k0", "k1", "k2", "k3", "k13"].map(Event::resolved);
        story.at(10, ended.into()).await;
        assert_eq!(sounds(&grow(&story, 11, 20..21).await), 1);
        assert_eq!(sounds(&grow(&story, 11, 21..24).await), 0);
        assert_eq!(sounds(&grow(&story, 11, 24..25).await), 1);
    }

    #[tokio::test]
    async fn what_was_told_when_there_were_fewer_does_not_make_it_grow_again() {
        let story = Story::new(true, "");
        assert_eq!(sounds(&grow(&story, 0, 0..5).await), 1);
        let ended = ["k1", "k2", "k3", "k4"].map(Event::resolved);
        story.at(1, ended.into()).await;
        let urgent = vec![other("db", Severity::Critical)];
        assert_eq!(sounds(&story.at(2, urgent).await), 1);
        assert_eq!(sounds(&grow(&story, 3, 5..9).await), 0);
    }

    /// These end, and open again in the same message.
    async fn again(story: &Story, minute: i64, keys: std::ops::Range<usize>) -> Vec<String> {
        let ended = keys.clone().map(|key| Event::resolved(format!("k{key}")));
        story.at(minute, ended.collect()).await;
        grow(story, minute + 1, keys).await
    }

    #[tokio::test]
    async fn some_that_keep_coming_back_together_do_not_make_it_grow() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        grow(&story, 0, 0..6).await;
        again(&story, 2, 0..6).await;
        assert_eq!(sounds(&again(&story, 4, 0..6).await), 1);
        for minute in [6, 8, 10] {
            assert_eq!(sounds(&again(&story, minute, 0..6).await), 0, "{minute}");
        }
        // Nor if they come one by one.
        let ended = (0..6).map(|key| Event::resolved(format!("k{key}")));
        story.at(12, ended.collect()).await;
        for key in 0..6 {
            assert_eq!(sounds(&grow(&story, 13, key..key + 1).await), 0, "{key}");
        }
    }

    #[tokio::test]
    async fn one_that_keeps_coming_back_does_not_hide_that_it_grows() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        for minute in [0, 2, 4] {
            again(&story, minute, 0..1).await;
        }
        assert_eq!(sounds(&grow(&story, 6, 1..6).await), 1);
        let ended = (0..6).map(|key| Event::resolved(format!("k{key}")));
        story.at(7, ended.collect()).await;
        // It is over, and the first of the next problem is one that they know.
        assert_eq!(sounds(&grow(&story, 8, 0..1).await), 0);
        assert_eq!(sounds(&grow(&story, 9, 10..14).await), 0);
        assert_eq!(sounds(&grow(&story, 10, 14..15).await), 1);
    }

    #[tokio::test]
    async fn it_grows_as_loud_as_those_that_make_it_grow() {
        // Somebody is on the critical one, or they know that it keeps coming back.
        for known in [false, true] {
            let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
            let urgent = || vec![other("db", Severity::Critical)];
            story.at(0, urgent()).await;
            if known {
                for minute in [2, 4, 6] {
                    story.at(minute, vec![Event::resolved("db")]).await;
                    story.at(minute + 1, urgent()).await;
                }
            } else {
                story.act(crate::store::Action::Acknowledge).await;
                story.work().await;
            }
            assert_eq!(sounds(&grow(&story, 8, 0..3).await), 0, "{known}");
            let log = grow(&story, 9, 3..5).await;
            assert_eq!(log[0], "send 6 open, news warning", "{known}");
        }
        // If nobody is on it, it matters as much as before.
        let story = Story::new(true, "");
        story.at(0, vec![other("db", Severity::Critical)]).await;
        let log = grow(&story, 1, 0..5).await;
        assert_eq!(log[0], "send 6 open, news critical");
    }

    #[tokio::test]
    async fn if_somebody_is_on_all_of_them_it_does_not_grow_until_there_is_another() {
        let story = Story::new(true, "natures.task.update_seconds = 60");
        grow(&story, 0, 0..1).await;
        assert!(grow(&story, 0, 1..6).await.is_empty());
        story.act_on_all(crate::store::Action::Acknowledge).await;
        assert_eq!(sounds(&story.at(2, vec![]).await), 0);
        assert_eq!(sounds(&grow(&story, 4, 6..7).await), 1);
    }

    #[tokio::test]
    async fn a_notice_does_not_hide_that_it_grows_again() {
        for late in [false, true] {
            let story = Story::new(true, "grow_at = [2]");
            let notice = Details::new("n", Nature::Task, Severity::Info, "t");
            let mut events = vec![Event::Notice(notice)];
            events.extend(["a", "b"].map(|key| other(key, Severity::Warning)));
            assert_eq!(sounds(&story.at(0, events).await), 1);
            story
                .arrive(1, ["a", "b"].map(Event::resolved).into())
                .await;
            if !late {
                assert_eq!(sounds(&story.work().await), 0);
            }
            let more = ["c", "d"].map(|key| other(key, Severity::Warning));
            assert_eq!(sounds(&story.at(1, more.into()).await), 1, "{late}");
            // One of them stays, so it is the same problem.
            story.at(1, vec![Event::resolved("c")]).await;
            let another = vec![other("e", Severity::Warning)];
            assert_eq!(sounds(&story.at(1, another).await), 0, "{late}");
        }
    }

    #[tokio::test]
    async fn those_that_make_no_more_sounds_leave_room_for_others() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        grow(&story, 0, 0..5).await;
        again(&story, 2, 0..5).await;
        // The third time is the last one with a sound.
        assert_eq!(sounds(&again(&story, 4, 0..5).await), 1);
        assert_eq!(sounds(&grow(&story, 6, 10..14).await), 0);
        assert_eq!(sounds(&grow(&story, 7, 14..15).await), 1);
    }

    /// The minutes when there is a sound, with nothing new. It goes from one time that
    /// the worker wakes up for something to the next.
    async fn heard(story: &Story, minutes: std::ops::RangeInclusive<i64>) -> Vec<i64> {
        let mut heard = Vec::new();
        let mut minute = *minutes.start();
        while minutes.contains(&minute) {
            for _ in 0..sounds(&story.at(minute, vec![]).await) {
                heard.push(minute);
            }
            let next = story.worker.store.next_attempt("ops").await.unwrap();
            let Some(next) = next else { break };
            let start = at(&AtomicI64::new(0)).as_millisecond();
            // The first whole minute when it is time.
            let next = (next.as_millisecond() - start + 59_999) / 60_000;
            minute = next.max(minute + 1);
        }
        story.wait_until(minutes.end() * 60);
        heard
    }

    #[tokio::test]
    async fn what_nobody_is_on_is_told_again_less_and_less_often() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            story.at(0, vec![other("a", Severity::Critical)]).await;
            assert_eq!(heard(&story, 1..=3_000).await, [60, 240, 1_440, 2_880]);
            let story = Story::new(can_edit, "");
            story.at(0, vec![other("a", Severity::Warning)]).await;
            assert!(heard(&story, 1..=300).await.is_empty());
            let story = Story::new(can_edit, "remind_after = []");
            story.at(0, vec![other("a", Severity::Critical)]).await;
            assert!(heard(&story, 1..=300).await.is_empty());
        }
    }

    #[tokio::test]
    async fn a_group_has_one_reminder_and_not_just_after_a_sound() {
        let story = Story::new(true, "window_seconds = 7200\nmax_minutes = 600");
        story.at(0, vec![other("a", Severity::Critical)]).await;
        let more = vec![other("b", Severity::Critical)];
        assert_eq!(sounds(&story.at(50, more).await), 1);
        assert_eq!(heard(&story, 51..=300).await, [80, 240]);
    }

    #[tokio::test]
    async fn a_sound_of_another_does_not_put_off_one_that_came_back_without_it() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "window_seconds = 7200\nmax_minutes = 600");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            assert_eq!(sounds(&story.at(30, a(Severity::Critical)).await), 0);
            let another = vec![other("b", Severity::Critical)];
            assert_eq!(sounds(&story.at(40, another).await), 1);
            assert_eq!(heard(&story, 41..=60).await, [60], "{can_edit}");
        }
    }

    #[tokio::test]
    async fn one_that_came_back_without_a_sound_makes_it_even_if_it_got_better() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            for minute in [0, 10, 20] {
                story.at(minute, a(Severity::Critical)).await;
                story.ends(minute + 5).await;
            }
            assert_eq!(sounds(&story.at(30, a(Severity::Critical)).await), 0);
            story.act(Action::Silence(None)).await;
            story.at(40, a(Severity::Warning)).await;
            story.act(Action::Unsilence).await;
            assert_eq!(heard(&story, 41..=300).await, [60], "{can_edit}");
        }
    }

    #[tokio::test]
    async fn there_is_no_reminder_if_it_ended_got_better_or_somebody_is_on_it() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            story.at(0, a(Severity::Critical)).await;
            story.ends(10).await;
            assert!(heard(&story, 11..=300).await.is_empty());

            let story = Story::new(can_edit, "");
            story.at(0, a(Severity::Critical)).await;
            story.at(10, a(Severity::Warning)).await;
            assert!(heard(&story, 11..=300).await.is_empty());

            let story = Story::new(can_edit, "");
            story.at(0, a(Severity::Critical)).await;
            story.act(Action::Acknowledge).await;
            assert!(heard(&story, 1..=100).await.is_empty());
            // Nobody is on it again.
            story.act(Action::Release).await;
            // The times count again.
            assert_eq!(heard(&story, 100..=300).await, [160]);
        }
    }

    #[tokio::test]
    async fn a_reminder_says_how_long_it_has_been_open() {
        for more in ["", "alone_from = \"critical\""] {
            let story = Story::new(true, more);
            story.at(0, a(Severity::Critical)).await;
            story.at(240, vec![]).await;
            let said = |i: &Incident| i.still_open();
            let shown = story.fake.shown.lock().unwrap().clone();
            let shown: Vec<_> = shown.iter().map(said).collect();
            assert_eq!(shown, [None, Some("Still open after 4h 0m".to_owned())]);
        }
    }

    #[tokio::test]
    async fn a_reminder_waits_for_a_silence_to_end() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            story.at(0, a(Severity::Critical)).await;
            story.act(Action::Silence(None)).await;
            assert!(heard(&story, 1..=100).await.is_empty());
            story.act(Action::Unsilence).await;
            assert_eq!(heard(&story, 100..=300).await, [100, 240]);
        }
    }

    const LONG: &str = "window_seconds = 80000\nmax_minutes = 9000";

    #[tokio::test]
    async fn a_reminder_is_not_taken_for_one_that_came_back_without_a_sound() {
        // The one of `b` is 30 minutes after it opened.
        let story = Story::new(true, LONG);
        story.at(0, vec![other("a", Severity::Critical)]).await;
        story.at(30, vec![other("b", Severity::Critical)]).await;
        let better = vec![Event::resolved("a"), other("b", Severity::Warning)];
        story.at(40, better).await;
        assert!(heard(&story, 41..=300).await.is_empty());

        let story = Story::new(true, LONG);
        story.at(0, vec![other("a", Severity::Critical)]).await;
        story.at(30, vec![other("b", Severity::Critical)]).await;
        story.at(50, vec![other("c", Severity::Critical)]).await;
        assert_eq!(heard(&story, 51..=300).await, [80, 240]);
    }

    #[tokio::test]
    async fn one_that_is_silenced_does_not_change_the_reminders_of_others() {
        use crate::store::Action;
        let story = Story::new(true, LONG);
        story.at(0, a(Severity::Critical)).await;
        story.act(Action::Silence(None)).await;
        story.at(65, vec![other("b", Severity::Critical)]).await;
        assert_eq!(heard(&story, 66..=200).await, [125]);

        // Its own waits for the silence to end.
        let story = Story::new(true, LONG);
        story.at(0, a(Severity::Critical)).await;
        story.act(Action::Silence(None)).await;
        story.at(65, vec![other("b", Severity::Critical)]).await;
        story.at(68, vec![Event::resolved("b")]).await;
        story.act(Action::Unsilence).await;
        assert_eq!(heard(&story, 70..=300).await, [70, 240]);
    }

    #[tokio::test]
    async fn reminders_count_from_when_it_became_critical() {
        for can_edit in [true, false] {
            let story = Story::new(can_edit, "");
            story.at(0, a(Severity::Warning)).await;
            story.at(1_500, a(Severity::Critical)).await;
            assert_eq!(heard(&story, 1_501..=1_800).await, [1_560, 1_740]);
        }
    }

    #[tokio::test]
    async fn one_that_joins_the_reminders_of_others_does_not_bring_them_forward() {
        use crate::store::Action;
        let story = Story::new(true, LONG);
        story.at(0, a(Severity::Critical)).await;
        story.act(Action::Acknowledge).await;
        story.at(0, vec![other("b", Severity::Critical)]).await;
        story.at(40, vec![other("c", Severity::Critical)]).await;
        story.act(Action::Release).await;
        assert_eq!(heard(&story, 41..=200).await, [70]);
    }

    #[tokio::test]
    async fn there_is_no_reminder_once_they_are_turned_off() {
        for off in ["remind_after = []", "remind_from = \"never\"", "gone"] {
            for more in ["", "alone_from = \"critical\""] {
                for can_edit in [true, false] {
                    let mut story = Story::new(can_edit, more);
                    story.at(0, a(Severity::Critical)).await;
                    story.worker.grouping = if off == "gone" {
                        Arc::default()
                    } else {
                        let config: crate::grouping::GroupingConfig =
                            toml::from_str(&format!("{off}\n{more}")).unwrap();
                        Arc::new(config.rules(can_edit))
                    };
                    // Nothing at all: a message that was deleted would be sent again.
                    *story.fake.errors.lock().unwrap() = vec![ChannelError::Gone];
                    let what = format!("{off} {more} {can_edit}");
                    assert!(story.at(60, vec![]).await.is_empty(), "{what}");
                    assert_eq!(story.fake.errors.lock().unwrap().len(), 1, "{what}");
                    let next = story.worker.store.next_attempt("ops").await.unwrap();
                    assert_eq!(next, None, "{what}");
                }
            }
        }
    }

    #[tokio::test]
    async fn one_with_a_message_of_its_own_has_reminders_too() {
        use crate::store::Action;
        for can_edit in [true, false] {
            let alone = || Story::new(can_edit, "alone_from = \"critical\"");
            let story = alone();
            story.at(0, a(Severity::Critical)).await;
            assert_eq!(heard(&story, 1..=1_500).await, [60, 240, 1_440]);
            story.act(Action::Acknowledge).await;
            assert!(heard(&story, 1_501..=3_000).await.is_empty());

            let story = alone();
            story.at(0, a(Severity::Critical)).await;
            story.act(Action::Silence(None)).await;
            assert!(heard(&story, 1..=100).await.is_empty());
            story.act(Action::Unsilence).await;
            assert_eq!(heard(&story, 100..=300).await, [100, 240]);
            story.ends(301).await;
            assert!(heard(&story, 302..=1_500).await.is_empty());

            // If it fails, it is tried again, and not all the time.
            let story = alone();
            story.at(0, a(Severity::Critical)).await;
            *story.fake.errors.lock().unwrap() = vec![ChannelError::Failed("broken".into())];
            assert!(story.at(60, vec![]).await.is_empty());
            let wait = story.worker.step().await.unwrap();
            assert!(matches!(wait, Some(Wait::Idle(wait)) if !wait.is_zero()));
            assert_eq!(heard(&story, 61..=200).await, [61]);
        }
    }

    #[tokio::test]
    async fn a_reminder_replaces_the_message_before_it() {
        let story = Story::new(true, "alone_from = \"critical\"");
        story.at(0, a(Severity::Critical)).await;
        for minute in [60, 240, 1_440] {
            let log = story.at(minute, vec![]).await;
            assert_eq!(log.len(), 2, "{log:?}");
            assert!(log[0].starts_with("send") && log[1].starts_with("delete"));
        }
        let log = story.at(1_450, vec![Event::resolved("a")]).await;
        assert_eq!(log.len(), 1, "{log:?}");

        // One that cannot be taken away has to be right at least.
        let mut story = Story::new(true, "alone_from = \"critical\"");
        story.fake.cannot_delete = true;
        story.worker.channel = Arc::new(story.fake.clone());
        story.at(0, a(Severity::Critical)).await;
        story.at(60, vec![]).await;
        let log = story.at(70, vec![Event::resolved("a")]).await;
        assert_eq!(log.len(), 2, "{log:?}");
    }

    #[tokio::test]
    async fn a_reminder_counts_again_even_if_the_worker_was_late() {
        use crate::store::Action;
        for more in ["", "alone_from = \"critical\""] {
            // Somebody was on it and left it, all before the worker looked.
            let story = Story::new(true, more);
            story.at(0, a(Severity::Critical)).await;
            story.wait_until(51 * 60);
            story.act(Action::Acknowledge).await;
            story.act(Action::Release).await;
            assert_eq!(heard(&story, 51..=200).await, [111], "{more}");

            // Or it got better, and worse again.
            let story = Story::new(true, more);
            story.at(0, a(Severity::Critical)).await;
            story.arrive(51, a(Severity::Warning)).await;
            story.arrive(51, a(Severity::Critical)).await;
            assert_eq!(heard(&story, 51..=200).await, [111], "{more}");
        }
    }

    #[tokio::test]
    async fn once_the_oldest_ends_the_reminders_are_those_of_the_next() {
        let story = Story::new(true, LONG);
        story.at(0, vec![other("a", Severity::Critical)]).await;
        assert_eq!(heard(&story, 1..=249).await, [60, 240]);
        story.at(250, vec![other("b", Severity::Critical)]).await;
        story.at(260, vec![Event::resolved("a")]).await;
        assert_eq!(heard(&story, 261..=600).await, [310, 490]);
    }

    #[tokio::test]
    async fn a_reminder_names_first_what_it_is_about() {
        use crate::store::Action;
        let more = format!("list = 1\nremind_from = \"warning\"\ntell_from = \"info\"\n{LONG}");
        let story = Story::new(true, &more);
        story.at(0, a(Severity::Critical)).await;
        story.act(Action::Acknowledge).await;
        story.at(1, vec![other("b", Severity::Warning)]).await;
        assert_eq!(heard(&story, 2..=100).await, [61]);
        let group = story.fake.group.lock().unwrap().clone().unwrap();
        let named = group.listed();
        assert_eq!((named.len(), named[0].severity), (1, Severity::Warning));
        assert!(named[0].still_open().is_some());
        // The icon and the color are still those of the worst.
        assert_eq!(group.incidents[0].severity, Severity::Critical);
    }

    #[tokio::test]
    async fn a_reminder_that_is_tried_again_says_the_same() {
        for more in ["", "alone_from = \"critical\""] {
            let story = Story::new(false, more);
            story.at(0, a(Severity::Critical)).await;
            // It may have arrived, and an email that is the same is not sent twice.
            *story.fake.errors.lock().unwrap() = vec![ChannelError::Failed("broken".into())];
            assert!(story.at(60, vec![]).await.is_empty());
            assert_eq!(sounds(&story.at(62, vec![]).await), 1);
            let said = |story: &Story| story.fake.shown.lock().unwrap().last()?.still_open();
            assert_eq!(said(&story).unwrap(), "Still open after 1h 0m");

            // But not if it is much later.
            let story = Story::new(false, more);
            story.at(0, a(Severity::Critical)).await;
            assert_eq!(sounds(&story.at(200, vec![]).await), 1);
            assert_eq!(said(&story).unwrap(), "Still open after 3h 20m");
        }
    }

    #[tokio::test]
    async fn a_reminder_does_not_come_just_after_an_email_that_something_ended() {
        let story = Story::new(false, LONG);
        story.at(0, a(Severity::Critical)).await;
        story.at(1, vec![other("b", Severity::Critical)]).await;
        assert_eq!(sounds(&story.at(58, vec![Event::resolved("b")]).await), 1);
        assert_eq!(heard(&story, 59..=250).await, [88, 240]);
    }

    #[derive(Clone, Copy, Default)]
    struct Known {
        critical: bool,
        acknowledged: bool,
        /// If it was critical then. If not, being critical is not silenced.
        silenced: Option<bool>,
        since: i64,
    }

    impl Known {
        fn needs_reminders(&self) -> bool {
            self.critical && !self.acknowledged && self.silenced != Some(true)
        }
    }

    /// Whatever people and sources do, nobody waits too long for a reminder, and none
    /// comes too soon.
    #[tokio::test]
    async fn whatever_happens_the_reminders_come_when_they_should() {
        use crate::store::Action;
        for seed in 1..=50_u64 {
            let more = "quiet_after = 0\ngrow_at = []\nmax_alerts = 500";
            let story = Story::new(seed % 2 == 0, &format!("{more}\n{LONG}"));
            let mut state = seed;
            let mut random = |most: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (state >> 33) % most
            };
            let keys = ["a", "b", "c"];
            let mut known: [Option<Known>; 3] = [None; 3];
            let (mut minute, mut sounded) = (0, Vec::<i64>::new());
            // The oldest that needs reminders, and when that was last another one.
            let (mut oldest, mut changed, mut unsilenced) = (None, 0, -100);
            // While they share a message: another one would have its own reminders.
            while minute < 1_300 {
                for _ in 0..=random(3) {
                    let which = random(3) as usize;
                    let one = &mut known[which];
                    let action = match (random(7), &mut *one) {
                        (0, Some(_)) => {
                            *one = None;
                            story
                                .arrive(minute, vec![Event::resolved(keys[which])])
                                .await;
                            continue;
                        }
                        (1, Some(one)) if !one.acknowledged => {
                            one.acknowledged = true;
                            Action::Acknowledge
                        }
                        (2, Some(one)) if one.acknowledged => {
                            (one.acknowledged, one.since) = (false, minute);
                            Action::Release
                        }
                        (3, Some(one)) if one.silenced.is_none() => {
                            one.silenced = Some(one.critical);
                            Action::Silence(None)
                        }
                        (4, Some(one)) if one.silenced.is_some() => {
                            (one.silenced, unsilenced) = (None, minute);
                            Action::Unsilence
                        }
                        (what, _) => {
                            let critical = what != 5;
                            let one = one.get_or_insert_default();
                            if critical && !one.critical {
                                one.since = minute;
                            }
                            one.critical = critical;
                            let severity = [Severity::Warning, Severity::Critical];
                            let severity = severity[usize::from(critical)];
                            let details =
                                Details::new(keys[which], Nature::Task, severity, keys[which]);
                            story.arrive(minute, vec![Event::Firing(details)]).await;
                            continue;
                        }
                    };
                    story.wait_until(minute * 60);
                    let store = &story.worker.store;
                    let open = store.incidents(true, Default::default(), 5).await.unwrap();
                    let open = open.iter().find(|one| one.title == keys[which]).unwrap();
                    let target = Target::Incident(open.id);
                    let done = store.act(None, target, action, "Mira", story.now());
                    assert!(done.await.unwrap());
                }
                if sounds(&story.at(minute, vec![]).await) > 0 {
                    sounded.push(minute);
                }
                let needs = known.iter().flatten();
                let needs = needs.filter(|one| one.needs_reminders());
                let now = needs.map(|one| one.since).min();
                if now != oldest {
                    (oldest, changed) = (now, minute);
                }
                let next = minute + [1, 7, 20, 65, 300][random(5) as usize];
                for at in heard(&story, minute + 1..=next - 1).await {
                    let what = format!("seed {seed}, minute {at}, {oldest:?} {sounded:?}");
                    let least = oldest.map(|since| since + 60);
                    assert!(
                        least.is_some_and(|least| at >= least),
                        "for nothing: {what}"
                    );
                    let last = sounded.last().copied().unwrap_or(-100);
                    assert!(at - last >= 30 || at - unsilenced <= 30, "too soon: {what}");
                    sounded.push(at);
                }
                if let Some(since) = oldest {
                    for step in [60, 240, 1_440, 2_880, 4_320].map(|step| since + step) {
                        let near = |at: &i64| (step - 30..=step + 31).contains(at);
                        let told = sounded.iter().any(near);
                        let wanted = step >= changed + 30 && step + 31 < next;
                        assert!(told || !wanted, "seed {seed}, none at {step}: {sounded:?}");
                    }
                }
                minute = next;
            }
        }
    }

    #[tokio::test]
    async fn when_it_grows_can_be_chosen() {
        for (more, expected) in [
            ("grow_at = [3]", 1),
            ("grow_at = []", 0),
            ("grow_at = []\ntell_from = \"warning\"", 1),
            ("tell_from = \"never\"", 1),
        ] {
            let story = Story::new(true, more);
            grow(&story, 0, 0..1).await;
            assert_eq!(sounds(&grow(&story, 1, 1..6).await), expected, "{more}");
        }
    }

    #[tokio::test]
    async fn silenced_ones_do_not_make_it_grow() {
        let story = Story::new(true, "");
        grow(&story, 0, 0..1).await;
        story.act(crate::store::Action::Silence(None)).await;
        story.work().await;
        // The first of these is the first that somebody wants to hear of.
        grow(&story, 1, 1..2).await;
        assert_eq!(sounds(&grow(&story, 1, 2..5).await), 0);
        assert_eq!(sounds(&grow(&story, 1, 5..6).await), 1);
    }

    #[tokio::test]
    async fn it_grows_once_even_if_the_message_fails() {
        let story = Story::new(true, "");
        grow(&story, 0, 0..1).await;
        let broken = ChannelError::Failed("broken".into());
        story.fake.errors.lock().unwrap().push(broken);
        assert!(grow(&story, 1, 1..5).await.is_empty());
        assert_eq!(sounds(&story.at(2, vec![]).await), 1);
        assert_eq!(sounds(&grow(&story, 3, 5..6).await), 0);
    }

    #[tokio::test]
    async fn without_editing_a_group_that_grows_is_news() {
        let story = Story::new(false, "");
        grow(&story, 0, 0..1).await;
        assert_eq!(grow(&story, 1, 1..4).await, ["send 4 open, news info"]);
        assert_eq!(grow(&story, 1, 4..5).await, ["send 5 open, news warning"]);
        assert_eq!(grow(&story, 1, 5..6).await, ["send 6 open, news info"]);
    }
}
