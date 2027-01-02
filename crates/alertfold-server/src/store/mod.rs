//! Everything that is kept. [`Store`] is what the rest of Alertfold asks for, and
//! [`sqlite`] is the only module that knows about SQL.

mod migrations;
pub mod sqlite;
#[cfg(any(test, feature = "testing"))]
pub mod suite;

use std::{path::PathBuf, sync::Arc};

use alertfold_sdk::{Details, Event, Nature, Severity};
use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};

use crate::{
    checks::{Failure, Parts, Reading, Seen},
    grouping::Grouping,
    incident::{Change, Incident, Related, Span, Status},
    subjects::{Hosts, Known},
};
pub use sqlite::Sqlite;

/// After a long outage, an incident change can skip the remaining backoff.
pub const RESET_AFTER: i64 = 100;
/// About ten minutes of failures: a short cut of the network is not a problem.
pub const MANY_ATTEMPTS: i64 = 7;
/// Repeats closer than this to the first of them, in milliseconds, are kept
/// together.
pub const REPEATS: i64 = 3_600_000;
/// A problem that comes back sooner than this after it ended is the same one again.
/// One that stopped making a sound because of that makes it if it lasts this long.
pub const CALM: SignedDuration = SignedDuration::from_mins(30);
/// How long what runs on a server has to start again, once the server is back.
pub const STARTS_AGAIN: SignedDuration = SignedDuration::from_mins(5);
/// Who checks a server may be the last one to say that it is down. This is how long what
/// fails on it waits to know, for a destination that waits for servers.
pub const SAID_LAST: SignedDuration = SignedDuration::from_mins(1);
/// Nothing waits for a server that is down for longer than this.
pub const LONGEST_HOLD: SignedDuration = SignedDuration::from_hours(24);

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Database(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the database is from a newer Alertfold (schema {0})")]
    Newer(i64),
    #[error(
        "the database is from before the first release (schema {0}): move it away to start with a new one"
    )]
    Older(i64),
    #[error("cannot update the database to schema {0}, so it stays as it was: {1}")]
    Migration(i64, #[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("cannot copy the database to {} before updating it: {error}", to.display())]
    Copy {
        to: PathBuf,
        #[source]
        error: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("a database task did not finish")]
    Task,
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// An event and where its incident has to be told.
pub struct Routed {
    pub event: Event,
    /// Which of the programs that say the same said it, if there are several.
    pub copy: Option<String>,
    /// Why it is about each server.
    pub hosts: Hosts,
    pub destinations: Vec<String>,
}

/// What a copy still reports of an open incident.
#[derive(Debug, Clone)]
pub struct Report {
    pub incident: i64,
    pub source: String,
    pub copy: String,
    pub details: Details,
}

/// An incident that a destination has not been told about, or not all of it.
#[derive(Debug, Clone)]
pub struct Pending {
    pub incident: Incident,
    pub revision: i64,
    /// The one the destination knows.
    pub told_revision: i64,
    pub attempts: i64,
    /// What the destination was last told, if anything.
    pub told: Option<(Status, Severity)>,
    pub refs: Vec<String>,
    /// The most severe that the destination was told with a sound, of all the times in
    /// a row.
    pub heard: Option<Severity>,
    /// It was told, with a sound, that it keeps coming back. One that has this before
    /// it is told comes back without a sound.
    pub knows: bool,
    /// How many times somebody silenced it. If there is one more once it is told, what
    /// it says of `heard` and `knows` is old.
    pub silences: i64,
    /// How many times it had to be told as if it was new, on its own.
    pub again: i64,
    /// Since when it is this severe, or worse, and nobody was on it and left it. Only of
    /// one that may have a reminder: of the rest, since it opened.
    pub since: Timestamp,
    /// The most severe that it was. Only looked at if it may be left out: of the rest, how
    /// severe it is.
    pub worst: Severity,
    /// The worst that was heard of it since it keeps coming back, wherever it was, and
    /// since the last silence. Only for one that ended, if `skip_brief` is on.
    pub heard_before: Option<Severity>,
    /// When to tell what was left for later.
    pub tell_at: Option<Timestamp>,
    /// It is time to.
    pub due: bool,
}

impl Pending {
    /// Whether the destination does not know all of it, regardless of previous failures.
    pub fn waits(&self) -> bool {
        self.changed() || self.due
    }

    /// Whether something about it changed since the destination was told.
    pub fn changed(&self) -> bool {
        self.told_revision < self.revision
    }
}

/// A message about several incidents that is not up to date.
#[derive(Debug, Clone)]
pub struct PendingGroup {
    pub id: i64,
    pub nature: Nature,
    pub refs: Vec<String>,
    /// Silences that ended since it was last told.
    pub again: i64,
    /// How many were open, at most, when it was last told with a sound.
    pub grown: u32,
    /// When a new message told it, if it was just now.
    pub sounded: Option<Timestamp>,
    /// All it tells, the open ones and the most severe first.
    pub members: Vec<Pending>,
}

#[derive(Debug, Clone)]
pub enum Next {
    One(Box<Pending>),
    Group(PendingGroup),
}

/// What a button is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Incident(i64),
    /// All the open ones that the message has told.
    Group(i64),
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub server: Option<String>,
    pub software: Option<String>,
    pub app: Option<String>,
    pub status: Option<Status>,
    pub nature: Option<Nature>,
    pub severity: Option<Severity>,
    pub source: Option<String>,
    pub acknowledged: Option<bool>,
    pub silenced: Option<bool>,
    /// Without what these sent.
    pub except: Vec<String>,
}

/// Which ones of a long list.
#[derive(Debug, Default, Clone, Copy)]
pub struct Page {
    pub sort: Option<Sort>,
    pub skip: u32,
    pub limit: u32,
}

impl Page {
    /// As many as these, as they come.
    pub fn first(limit: u32) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sort {
    pub by: SortBy,
    pub descending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortBy {
    Severity,
    Nature,
    Source,
    Count,
    /// When it began if it is open, or when it ended.
    When,
    /// Those that nobody is on come first.
    Handled,
}

impl Sort {
    /// What goes in the `ORDER BY` of any store. `exact` is how it compares texts by their
    /// bytes, if it has to be told.
    pub fn sql(self, exact: &str) -> String {
        let by = match self.by {
            SortBy::Severity => {
                "CASE severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END".to_owned()
            }
            SortBy::Nature => format!("nature{exact}"),
            SortBy::Source => format!("source{exact}"),
            SortBy::Count => "count".to_owned(),
            SortBy::When => "CASE WHEN status = 'open' THEN first_seen
                                  ELSE coalesce(resolved_at, last_seen) END"
                .to_owned(),
            SortBy::Handled => {
                "(acknowledged_by IS NOT NULL OR silenced_by IS NOT NULL)".to_owned()
            }
        };
        format!("{by} {}", if self.descending { "DESC" } else { "ASC" })
    }
}

/// What somebody does about an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Acknowledge,
    Release,
    /// For some seconds, or until it ends.
    Silence(Option<i64>),
    Unsilence,
}

/// How many incidents are alike.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Tally {
    pub status: Status,
    pub nature: Nature,
    pub severity: Severity,
    pub source: String,
    pub acknowledged: bool,
    pub silenced: bool,
    #[cfg_attr(test, ts(type = "number"))]
    pub count: usize,
}

/// Count each incident once, even when it concerns multiple servers or apps.
#[derive(serde::Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AlertTally {
    #[serde(flatten)]
    pub tally: Tally,
    pub server: Vec<String>,
    pub software: Vec<String>,
    pub app: Vec<String>,
}

/// One of several programs that report the same to a source.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "AlertCopy"))]
pub struct CopyState {
    /// Empty for whoever reported it without one.
    pub name: String,
    /// It has not said that it is over.
    pub failing: bool,
    /// When it last reported it, or said that it was over.
    #[cfg_attr(test, ts(type = "string"))]
    pub at: Timestamp,
}

/// How a destination is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub waiting: i64,
    pub last_error: Option<String>,
}

/// How one that counts something is told.
#[derive(Debug, Clone, Default)]
pub struct Tells {
    /// How many there are, for those that hear of it as something new.
    pub many: i64,
    /// Who hears of it as if it was new if it is open, unless somebody is on it or
    /// silenced it.
    pub again: Vec<String>,
}

/// How many there were when a destination was last told as if it was new, and when.
#[derive(Debug, Clone, PartialEq)]
pub struct ToldMany {
    pub incident: i64,
    pub destination: String,
    pub many: i64,
    pub at: Timestamp,
    /// It still has to be sent.
    pub waits: bool,
}

/// Where incidents and their deliveries are kept. Each method is done as a whole or
/// not at all. What they have to do is in `suite`, which tests any of them.
#[async_trait]
pub trait Store: Send + Sync {
    /// Forget deliveries, groups and saved channel state for absent destinations.
    /// Returns the number of delivery records removed, including completed ones.
    async fn retain_destinations(&self, names: Vec<String>) -> Result<u64>;

    /// What the destination has or waits for of these natures was for somebody else: whoever
    /// has its name now only hears of what is reported again. Something can be on its way.
    /// Returns how many deliveries there are no more.
    async fn hand_over(&self, destination: &str, natures: Vec<Nature>) -> Result<u64>;

    /// What did not end or still has to be told of each source is only for these destinations.
    /// The others keep the messages that they have, as they are. It is for when nothing is
    /// on its way. Returns how many deliveries there are no more.
    async fn retain_allowed(&self, sources: Vec<(String, Vec<String>)>) -> Result<u64>;

    /// Writes what incidents are about with the names of now, in case somebody said
    /// that two of them are the same server. What is no longer said is not undone.
    async fn rename(&self, known: Known) -> Result<()>;

    /// Records what a source sent: all of it, or nothing. What some copies reported is over
    /// once all of them say so, or somebody without a name does. What was reported without a
    /// name is of one more copy.
    async fn ingest(&self, source: &str, events: Vec<Routed>, now: Timestamp) -> Result<()>;

    /// Closes what a source has not repeated since `before`. When it was last
    /// seen stays as it was: that is how to tell it from what really ended.
    async fn close_quiet(&self, source: &str, before: Timestamp, now: Timestamp) -> Result<usize>;

    /// Closes what is over for a copy, when the ones that still report it have been silent
    /// since then, and it was already over for another: they may be there no more. As with
    /// `close_quiet`, when it was last seen stays as it was.
    async fn close_left(&self, before: Timestamp, now: Timestamp) -> Result<usize>;

    /// Before one with a name says something of these: what was reported of them without a name
    /// is of one more copy from now on. Returns it, to say again where it goes, as that may not
    /// be where it went.
    async fn set_apart(
        &self,
        source: &str,
        keys: Vec<String>,
        now: Timestamp,
    ) -> Result<Vec<Report>>;

    /// What each copy still reports, to say again where it goes.
    async fn reports(&self) -> Result<Vec<Report>>;

    /// Where each of these goes from now on, once somebody reports it again or it is what is
    /// left of its incident. Not if its copy has said something else since it was asked.
    async fn send_reports(&self, all: Vec<(Report, Vec<String>)>) -> Result<()>;

    /// What each copy says of an open incident, if they have names.
    async fn copies(&self, id: i64) -> Result<Vec<CopyState>>;

    /// What somebody does about open incidents, from a destination that has them or
    /// from the page, which has them all. False if there are none.
    async fn act(
        &self,
        destination: Option<&str>,
        target: Target,
        action: Action,
        who: &str,
        now: Timestamp,
    ) -> Result<bool>;

    /// Ends the silences whose time is over. What is still going on is told again,
    /// as if it was new.
    async fn wake(&self, now: Timestamp) -> Result<usize>;

    /// The same with only one, that takes the place of others: who was told of them has
    /// the same message for this one.
    async fn ingest_instead(
        &self,
        source: &str,
        event: Routed,
        of: Vec<i64>,
        tells: Tells,
        now: Timestamp,
    ) -> Result<()>;

    /// What these destinations were last told of how many there are, in each of these
    /// incidents. Nothing of those that do not hear of it.
    async fn told_many(&self, ids: Vec<i64>, destinations: Vec<String>) -> Result<Vec<ToldMany>>;

    /// For those of `told_many` that still wait for the message: it will say how many there
    /// are now, so they count from now.
    async fn count_again(&self, of: Vec<ToldMany>, many: i64, now: Timestamp) -> Result<()>;

    /// Only these destinations hear any more of each incident. The others keep the messages
    /// that they have, as they are.
    async fn only_for(&self, each: Vec<(i64, Vec<String>)>) -> Result<()>;

    /// The next thing to tell a destination, the most severe first.
    async fn next_pending(
        &self,
        destination: &str,
        grouping: Arc<Grouping>,
        now: Timestamp,
    ) -> Result<Option<Next>>;

    /// When the next failed delivery has to be tried again.
    async fn next_attempt(&self, destination: &str) -> Result<Option<Timestamp>>;

    /// The destination knows this revision now.
    async fn delivered(
        &self,
        destination: &str,
        pending: &Pending,
        refs: Vec<String>,
    ) -> Result<()>;

    /// The destination knows all that this message tells. The next change waits
    /// until `not_before`.
    async fn group_delivered(
        &self,
        destination: &str,
        group: PendingGroup,
        refs: Vec<String>,
        not_before: Timestamp,
    ) -> Result<()>;

    /// With how severe each one was in the message that could not be sent: it may be more
    /// by now.
    async fn failed(
        &self,
        destination: &str,
        incidents: Vec<(i64, Severity)>,
        error: String,
        next: Timestamp,
    ) -> Result<()>;

    /// Forgets the failures of a destination that has been fixed.
    async fn retry_now(&self, destination: &str) -> Result<()>;

    /// Some of the open ones, the most severe first, or of the others, the latest first,
    /// if they are not asked for in another order.
    async fn page(&self, open: bool, filter: Filter, page: Page) -> Result<Vec<Incident>>;

    /// The first ones.
    async fn incidents(&self, open: bool, filter: Filter, limit: u32) -> Result<Vec<Incident>> {
        self.page(open, filter, Page::first(limit)).await
    }

    async fn selection(&self, filter: Filter, limit: u32) -> Result<Vec<i64>>;

    async fn act_many(
        &self,
        ids: Vec<i64>,
        action: Action,
        who: String,
        now: Timestamp,
    ) -> Result<usize>;

    /// Everything there is, counted by all that a `Filter` looks at.
    async fn alert_tallies(&self) -> Result<Vec<AlertTally>>;

    async fn tallies(&self) -> Result<Vec<Tally>>;

    async fn incident(&self, id: i64) -> Result<Option<Incident>>;

    /// What has to do with an incident. An attack is only related to what else its
    /// attacker does, or it would be next to all the others.
    async fn related(&self, id: i64) -> Result<Related>;

    /// What happened to an incident, in order.
    async fn changes(&self, id: i64) -> Result<Vec<Change>>;

    /// When each incident that was going on after `from` began and ended: the open
    /// ones first, and then the latest.
    async fn spans(&self, from: Timestamp, filter: Filter, limit: u32) -> Result<Vec<Span>>;

    /// What these sources first told after `from`, the latest first.
    async fn since(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>>;

    /// What these sources told before the one with this number, or the latest without
    /// it, the last one first. To read a lot without having all of it in memory.
    async fn told_before(
        &self,
        sources: Vec<String>,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Incident>>;

    /// What these sources have open, however old it is, and what they last said after
    /// `from`. In the same order.
    async fn current(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>>;

    /// Only what they last said from then on, open or not. In the same order.
    async fn heard(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>>;

    /// Whether something that the destination has to know keeps failing.
    async fn stuck(&self, destination: &str) -> Result<bool>;

    async fn health(&self, destination: &str) -> Result<Health>;

    async fn last_event(&self, source: &str) -> Result<Option<Timestamp>>;

    /// Deletes what ended before `before`, unless some destination still has to hear of
    /// it. An open incident is never deleted.
    async fn prune(&self, before: Timestamp) -> Result<usize>;

    /// The same, also what some destination never heard of. Returns how many.
    async fn give_up(&self, before: Timestamp) -> Result<usize>;

    /// Keeps what a source says of some websites, which it said at `now`. A check that is
    /// already there is the same one. Of a website that is not new for the source, those
    /// from before what is kept are left out.
    async fn keep_checks(&self, source: &str, sites: Vec<Reading>, now: Timestamp) -> Result<()>;

    /// How each website was the last time that each source said it.
    async fn sites(&self) -> Result<Vec<Seen>>;

    /// What `count` parts of this many hours were like, from the hour of `from`. Of only
    /// one website, or of all.
    async fn site_parts(
        &self,
        site: Option<String>,
        from: Timestamp,
        hours: u32,
        count: usize,
    ) -> Result<Parts>;

    /// The latest checks of a website that went wrong, of these sources, the last one first.
    async fn failures(&self, site: &str, sources: &[String], limit: u32) -> Result<Vec<Failure>>;

    /// The last check that is kept of each website and copy of a source.
    async fn last_checks(&self, source: &str) -> Result<Vec<(String, String, Timestamp)>>;

    /// Deletes the checks that are only kept by hour, and what is from before `before`.
    async fn prune_checks(&self, before: Timestamp, now: Timestamp) -> Result<()>;

    async fn channel_state(&self, destination: &str, key: &str) -> Result<Option<String>>;

    /// `None` forgets it.
    async fn set_channel_state(
        &self,
        destination: &str,
        key: &str,
        value: Option<String>,
    ) -> Result<()>;
}
