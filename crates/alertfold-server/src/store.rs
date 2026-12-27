//! Everything that is kept. The only module that knows about SQL.

use std::{
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex, PoisonError},
};

use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, types::Type};
use serde::de::DeserializeOwned;

use crate::{
    grouping::Grouping,
    incident::{Change, ChangeKind, Incident, Silence, Span, Status},
};

const SCHEMA: &str = include_str!("schema.sql");
const SILENCES: &str = include_str!("silences.sql");
const SHARED: &str = include_str!("shared.sql");
const HISTORY: &str = include_str!("history.sql");
const SCHEMA_VERSION: i64 = 5;

/// After this many failures, about a day, a delivery waits for the next change
/// of its incident.
pub const MAX_ATTEMPTS: i64 = 100;
/// About ten minutes of failures: a short cut of the network is not a problem.
const MANY_ATTEMPTS: i64 = 7;
/// Repeats closer than this to the first of them are kept together.
const REPEATS: i64 = 3_600_000;

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the database is from a newer Alertfold (schema {0})")]
    Newer(i64),
    #[error("a database task did not finish")]
    Task,
}

type Result<T> = std::result::Result<T, StoreError>;

/// An event and where its incident has to be told.
pub struct Routed {
    pub event: Event,
    pub destinations: Vec<String>,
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
}

impl Pending {
    /// Whether the destination does not know all of it, and it is not given up.
    pub fn waits(&self) -> bool {
        self.told_revision < self.revision && self.attempts < MAX_ATTEMPTS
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
    pub status: Option<Status>,
    pub nature: Option<Nature>,
    pub severity: Option<Severity>,
    pub source: Option<String>,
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
    #[cfg_attr(test, ts(type = "number"))]
    pub count: usize,
}

/// How a destination is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub waiting: i64,
    pub last_error: Option<String>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::prepare(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(mut connection: Connection) -> Result<Self> {
        connection.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                let transaction = connection.transaction()?;
                transaction.execute_batch(SCHEMA)?;
                transaction.execute_batch(SILENCES)?;
                transaction.execute_batch(SHARED)?;
                transaction.execute_batch(HISTORY)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                transaction.commit()?;
            }
            1 => upgrade_1(&mut connection)?,
            2 => upgrade_2(&mut connection)?,
            3 => upgrade_3(&mut connection)?,
            4 => upgrade_4(&mut connection)?,
            SCHEMA_VERSION => {}
            newer => return Err(StoreError::Newer(newer)),
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Runs a transaction where blocking is allowed.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = Arc::clone(&self.connection);
        tokio::task::spawn_blocking(move || {
            // A panic rolls its transaction back, so the connection is still good.
            let mut connection = connection.lock().unwrap_or_else(PoisonError::into_inner);
            let transaction = connection.transaction()?;
            let value = work(&transaction)?;
            transaction.commit()?;
            Ok(value)
        })
        .await
        .map_err(|_| StoreError::Task)?
    }

    /// Records what a source sent: all of it, or nothing.
    pub async fn ingest(&self, source: &str, events: Vec<Routed>, now: Timestamp) -> Result<()> {
        let source = source.to_owned();
        self.run(move |t| {
            t.execute(
                "INSERT INTO source_activity (source, last_event_at) VALUES (?1, ?2)
                 ON CONFLICT DO UPDATE SET last_event_at = excluded.last_event_at",
                params![source, now.as_millisecond()],
            )?;
            for Routed {
                event,
                destinations,
            } in &events
            {
                let at = Place {
                    source: &source,
                    now: now.as_millisecond(),
                };
                match event {
                    Event::Firing(details) => at.report(t, Status::Open, details, destinations)?,
                    Event::Notice(details) => {
                        at.report(t, Status::Notice, details, destinations)?
                    }
                    Event::Resolved { key } => at.resolve(t, key)?,
                }
            }
            Ok(())
        })
        .await
    }

    /// Closes what a source has not repeated since `before`. When it was last
    /// seen stays as it was: that is how to tell it from what really ended.
    pub async fn close_quiet(
        &self,
        source: &str,
        before: Timestamp,
        now: Timestamp,
    ) -> Result<usize> {
        let source = source.to_owned();
        self.run(move |t| {
            let now = now.as_millisecond();
            let closed = t
                .prepare(
                    "UPDATE incidents SET status = 'resolved', resolved_at = ?3,
                            revision = revision + 1
                     WHERE source = ?1 AND status = 'open' AND last_seen <= ?2
                     RETURNING id",
                )?
                .query_map(params![source, before.as_millisecond(), now], |row| {
                    row.get(0)
                })?
                .collect::<std::result::Result<Vec<i64>, _>>()?;
            let at = Place {
                source: &source,
                now,
            };
            for id in &closed {
                at.record(t, *id, ChangeKind::Quiet, None)?;
                at.ended(t, *id)?;
            }
            Ok(closed.len())
        })
        .await
    }

    /// What somebody does about open incidents, from a destination that has them.
    /// False if there are none.
    pub async fn act(
        &self,
        destination: &str,
        target: Target,
        action: Action,
        who: &str,
        now: Timestamp,
    ) -> Result<bool> {
        let (destination, who) = (destination.to_owned(), who.to_owned());
        self.run(move |t| {
            let ids = match target {
                Target::Incident(id) => vec![id],
                // Not the ones that nobody has seen yet.
                Target::Group(id) => t
                    .prepare(
                        "SELECT incident_id FROM deliveries
                         WHERE shared_id = ?1 AND status IS NOT NULL",
                    )?
                    .query_map(params![id], |row| row.get(0))?
                    .collect::<std::result::Result<Vec<i64>, _>>()?,
            };
            let mut done = false;
            for id in ids {
                done |= act(t, &destination, id, action, &who, now)?;
            }
            Ok(done)
        })
        .await
    }

    /// Ends the silences whose time is over. What is still going on is told again,
    /// as if it was new.
    pub async fn wake(&self, now: Timestamp) -> Result<usize> {
        self.run(move |t| {
            let now = now.as_millisecond();
            let open = t
                .prepare("SELECT id FROM known_incidents WHERE silenced_until <= ?1")?
                .query_map(params![now], |row| row.get(0))?
                .collect::<std::result::Result<Vec<i64>, _>>()?;
            for id in open {
                record(t, id, ChangeKind::SilenceEnded, now, None)?;
                t.execute(
                    "UPDATE incidents SET revision = revision + 1 WHERE id = ?1",
                    params![id],
                )?;
                t.execute(
                    "UPDATE shared_messages SET again = again + 1, not_before = 0
                     WHERE id IN (SELECT shared_id FROM deliveries
                                  WHERE incident_id = ?1 AND status IS NOT NULL)",
                    params![id],
                )?;
                t.execute(
                    "UPDATE deliveries SET attempts = 0, next_attempt_at = ?2,
                            status = iif(shared_id IS NULL, NULL, status),
                            severity = iif(shared_id IS NULL, NULL, severity)
                     WHERE incident_id = ?1",
                    params![id, now],
                )?;
            }
            Ok(t.execute("DELETE FROM silences WHERE until <= ?1", params![now])?)
        })
        .await
    }

    /// The next thing to tell a destination, the most severe first.
    pub async fn next_pending(
        &self,
        destination: &str,
        grouping: Arc<Grouping>,
        now: Timestamp,
    ) -> Result<Option<Next>> {
        let destination = destination.to_owned();
        self.run(move |t| {
            // At once, or what comes in between would not share.
            share(t, &destination, &grouping, now)?;
            let next = t
                .query_row(
                    "SELECT i.*, d.attempts, d.revision AS told_revision, d.status AS told_status, d.severity AS told_severity,
                            d.refs, d.shared_id
                     FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
                         LEFT JOIN shared_messages s ON s.id = d.shared_id
                     WHERE d.destination = ?1 AND d.revision < i.revision
                       AND d.attempts < ?2 AND d.next_attempt_at <= ?3
                       AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
                       AND (s.id IS NULL OR s.not_before <= ?3)
                     ORDER BY i.severity = 'critical' DESC, i.severity = 'warning' DESC, i.id
                     LIMIT 1",
                    params![destination, MAX_ATTEMPTS, now.as_millisecond()],
                    |row| Ok((pending(row)?, row.get::<_, Option<i64>>("shared_id")?)),
                )
                .optional()?;
            match next {
                None => Ok(None),
                Some((one, None)) => Ok(Some(Next::One(Box::new(one)))),
                Some((_, Some(id))) => Ok(Some(Next::Group(group(t, id)?))),
            }
        })
        .await
    }

    /// When the next failed delivery has to be tried again.
    pub async fn next_attempt(&self, destination: &str) -> Result<Option<Timestamp>> {
        let destination = destination.to_owned();
        self.run(move |t| {
            let next: Option<i64> = t.query_row(
                "SELECT min(max(d.next_attempt_at, ifnull(s.not_before, 0)))
                 FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
                     LEFT JOIN shared_messages s ON s.id = d.shared_id
                 WHERE d.destination = ?1 AND d.revision < i.revision
                   AND d.attempts < ?2
                   AND (d.status IS NOT NULL OR i.silenced_by IS NULL)",
                params![destination, MAX_ATTEMPTS],
                |row| row.get(0),
            )?;
            Ok(next.and_then(|at| Timestamp::from_millisecond(at).ok()))
        })
        .await
    }

    /// The destination knows this revision now.
    pub async fn delivered(
        &self,
        destination: &str,
        pending: &Pending,
        refs: Vec<String>,
    ) -> Result<()> {
        let (destination, pending) = (destination.to_owned(), pending.clone());
        self.run(move |t| told(t, &destination, &pending, &refs))
            .await
    }

    /// The destination knows all that this message tells. The next change waits
    /// until `not_before`.
    pub async fn group_delivered(
        &self,
        destination: &str,
        group: PendingGroup,
        refs: Vec<String>,
        not_before: Timestamp,
    ) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            for member in &group.members {
                told(t, &destination, member, &[])?;
            }
            t.execute(
                "UPDATE shared_messages SET refs = ?2, sent = 1, again = again - ?3,
                        not_before = ?4
                 WHERE id = ?1",
                params![
                    group.id,
                    to_json(&refs)?,
                    group.again,
                    not_before.as_millisecond()
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn failed(
        &self,
        destination: &str,
        incidents: Vec<i64>,
        error: String,
        next: Timestamp,
    ) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            for incident in incidents {
                t.execute(
                    "UPDATE deliveries SET attempts = attempts + 1, last_error = ?3,
                            next_attempt_at = ?4
                     WHERE incident_id = ?1 AND destination = ?2",
                    params![incident, destination, error, next.as_millisecond()],
                )?;
            }
            Ok(())
        })
        .await
    }

    /// Forgets the failures of a destination that has been fixed.
    pub async fn retry_now(&self, destination: &str) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            t.execute(
                "UPDATE deliveries SET attempts = 0, next_attempt_at = 0
                 WHERE destination = ?1",
                params![destination],
            )?;
            Ok(())
        })
        .await
    }

    /// The open ones, the most severe first, or the others, the latest first.
    pub async fn incidents(&self, open: bool, filter: Filter, limit: u32) -> Result<Vec<Incident>> {
        self.run(move |t| {
            let mut statement = t.prepare(
                "SELECT * FROM known_incidents
                 WHERE (status = 'open') = ?1
                   AND (?2 IS NULL OR nature = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                   AND (?4 IS NULL OR source = ?4)
                   AND (?5 IS NULL OR status = ?5)
                 ORDER BY CASE WHEN ?1 THEN
                              CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END
                          END, last_seen DESC, id DESC
                 LIMIT ?6",
            )?;
            let rows = statement.query_map(
                params![
                    open,
                    filter.nature.map(Nature::as_str),
                    filter.severity.map(Severity::as_str),
                    filter.source,
                    filter.status.map(Status::as_str),
                    limit
                ],
                incident,
            )?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    /// Everything there is, counted by all that a `Filter` looks at.
    pub async fn tallies(&self) -> Result<Vec<Tally>> {
        self.run(|t| {
            let mut statement = t.prepare(
                "SELECT status, nature, severity, source, count(*) AS count FROM incidents
                 GROUP BY status, nature, severity, source",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(Tally {
                    status: required(row, "status", status)?,
                    nature: required(row, "nature", parse)?,
                    severity: required(row, "severity", parse)?,
                    source: row.get("source")?,
                    count: row.get::<_, u32>("count")? as usize,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    pub async fn incident(&self, id: i64) -> Result<Option<Incident>> {
        self.run(move |t| {
            Ok(t.query_row(
                "SELECT * FROM known_incidents WHERE id = ?1",
                params![id],
                incident,
            )
            .optional()?)
        })
        .await
    }

    /// What happened to an incident, in order.
    pub async fn changes(&self, id: i64) -> Result<Vec<Change>> {
        self.run(move |t| {
            let mut statement =
                t.prepare("SELECT * FROM changes WHERE incident_id = ?1 ORDER BY id")?;
            let rows = statement.query_map(params![id], |row| {
                Ok(Change {
                    kind: required(row, "kind", ChangeKind::read)?,
                    at: time(row.get("at")?)?,
                    last_at: time(row.get("last_at")?)?,
                    count: row.get("count")?,
                    severity: required(row, "severity", parse)?,
                    author: row.get("author")?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    /// When each incident that was going on after `from` began and ended: the open
    /// ones first, and then the latest.
    pub async fn spans(&self, from: Timestamp, filter: Filter, limit: u32) -> Result<Vec<Span>> {
        self.run(move |t| {
            let mut statement = t.prepare(
                "SELECT id, source, service, title, status, nature, severity, count,
                        first_seen, resolved_at, resolved_at > last_seen AS quiet
                 FROM incidents
                 WHERE (status = 'open' OR coalesce(resolved_at, first_seen) >= ?1)
                   AND (?2 IS NULL OR nature = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                   AND (?4 IS NULL OR source = ?4)
                   AND (?5 IS NULL OR status = ?5)
                 ORDER BY status = 'open' DESC, first_seen DESC, id DESC
                 LIMIT ?6",
            )?;
            let rows = statement.query_map(
                params![
                    from.as_millisecond(),
                    filter.nature.map(Nature::as_str),
                    filter.severity.map(Severity::as_str),
                    filter.source,
                    filter.status.map(Status::as_str),
                    limit
                ],
                |row| {
                    let end: Option<i64> = row.get("resolved_at")?;
                    Ok(Span {
                        id: row.get("id")?,
                        source: row.get("source")?,
                        service: row.get("service")?,
                        title: row.get("title")?,
                        status: required(row, "status", status)?,
                        nature: required(row, "nature", parse)?,
                        severity: required(row, "severity", parse)?,
                        count: row.get("count")?,
                        start: time(row.get("first_seen")?)?,
                        end: end.map(time).transpose()?,
                        quiet: row.get::<_, Option<bool>>("quiet")?.unwrap_or_default(),
                    })
                },
            )?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    /// Whether something that the destination has to know keeps failing, or was
    /// given up.
    pub async fn stuck(&self, destination: &str) -> Result<bool> {
        let destination = destination.to_owned();
        self.run(move |t| {
            Ok(t.query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
                     WHERE d.destination = ?1 AND d.revision < i.revision AND d.attempts >= ?2
                       AND (d.status IS NOT NULL OR i.silenced_by IS NULL))",
                params![destination, MANY_ATTEMPTS],
                |row| row.get(0),
            )?)
        })
        .await
    }

    pub async fn health(&self, destination: &str) -> Result<Health> {
        let destination = destination.to_owned();
        self.run(move |t| {
            let health = t.query_row(
                "SELECT count(*), max(d.last_error)
                 FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
                 WHERE d.destination = ?1 AND d.revision < i.revision
                   AND (d.status IS NOT NULL OR i.silenced_by IS NULL)",
                params![destination],
                |row| {
                    Ok(Health {
                        waiting: row.get(0)?,
                        last_error: row.get(1)?,
                    })
                },
            )?;
            Ok(health)
        })
        .await
    }

    pub async fn last_event(&self, source: &str) -> Result<Option<Timestamp>> {
        let source = source.to_owned();
        self.run(move |t| {
            let last: Option<i64> = t
                .query_row(
                    "SELECT last_event_at FROM source_activity WHERE source = ?1",
                    params![source],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(last.and_then(|at| Timestamp::from_millisecond(at).ok()))
        })
        .await
    }

    /// Deletes what ended before `before`. An open incident is never deleted.
    pub async fn prune(&self, before: Timestamp) -> Result<usize> {
        self.run(move |t| {
            let before = before.as_millisecond();
            let deleted = t.execute(
                "DELETE FROM incidents WHERE status <> 'open' AND last_seen < ?1",
                params![before],
            )?;
            t.execute(
                "DELETE FROM shared_messages WHERE joined_at < ?1 AND NOT EXISTS (
                     SELECT 1 FROM deliveries WHERE shared_id = shared_messages.id)",
                params![before],
            )?;
            Ok(deleted)
        })
        .await
    }

    pub async fn channel_state(&self, destination: &str, key: &str) -> Result<Option<String>> {
        let (destination, key) = (destination.to_owned(), key.to_owned());
        self.run(move |t| {
            Ok(t.query_row(
                "SELECT value FROM channel_state
                 WHERE destination = ?1 AND key = ?2",
                params![destination, key],
                |row| row.get(0),
            )
            .optional()?)
        })
        .await
    }

    /// `None` forgets it.
    pub async fn set_channel_state(
        &self,
        destination: &str,
        key: &str,
        value: Option<String>,
    ) -> Result<()> {
        let (destination, key) = (destination.to_owned(), key.to_owned());
        self.run(move |t| {
            match value {
                Some(value) => t.execute(
                    "INSERT INTO channel_state (destination, key, value)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT DO UPDATE SET value = excluded.value",
                    params![destination, key, value],
                )?,
                None => t.execute(
                    "DELETE FROM channel_state WHERE destination = ?1 AND key = ?2",
                    params![destination, key],
                )?,
            };
            Ok(())
        })
        .await
    }
}

/// Leaves a copy of the database next to it: an older Alertfold does not open
/// one that was upgraded.
fn copy(connection: &Connection, version: i64) -> Result<()> {
    if let Some(path) = connection.path().filter(|path| !path.is_empty()) {
        let copy = format!("{path}.v{version}");
        if !Path::new(&copy).exists() {
            connection.execute("VACUUM INTO ?1", [copy])?;
        }
    }
    Ok(())
}

/// Adds the history. What happened before is not known.
fn upgrade_4(connection: &mut Connection) -> Result<()> {
    copy(connection, 4)?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(HISTORY)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

/// Adds the messages about several incidents.
fn upgrade_3(connection: &mut Connection) -> Result<()> {
    copy(connection, 3)?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(SHARED)?;
    transaction.execute_batch(HISTORY)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

/// Adds what people do about an incident.
fn upgrade_2(connection: &mut Connection) -> Result<()> {
    copy(connection, 2)?;
    let transaction = connection.transaction()?;
    transaction.execute_batch("ALTER TABLE incidents ADD acknowledged_by TEXT;")?;
    transaction.execute_batch(SILENCES)?;
    transaction.execute_batch(SHARED)?;
    transaction.execute_batch(HISTORY)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

/// Rebuilds the tables of a database from before the first release, after
/// leaving a copy of it next to it.
fn upgrade_1(connection: &mut Connection) -> Result<()> {
    copy(connection, 1)?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(
        "DROP INDEX incidents_live; DROP INDEX incidents_recent;
         ALTER TABLE incidents RENAME TO old_incidents;
         ALTER TABLE deliveries RENAME TO old_deliveries;
         ALTER TABLE channel_state RENAME TO old_channel_state;
         ALTER TABLE source_activity RENAME TO old_source_activity;",
    )?;
    transaction.execute_batch(SCHEMA)?;
    transaction.execute_batch(SILENCES)?;
    transaction.execute_batch(SHARED)?;
    transaction.execute_batch(HISTORY)?;
    for (table, columns) in [
        (
            "incidents",
            "id, source, key, status, nature, severity, title, summary, service, labels, links,
             count, revision, first_seen, last_seen, resolved_at",
        ),
        (
            "deliveries",
            "incident_id, destination, revision, status, severity, refs, attempts,
             next_attempt_at, last_error",
        ),
        ("channel_state", "destination, key, value"),
        ("source_activity", "source, last_event_at"),
    ] {
        transaction.execute_batch(&format!(
            "INSERT INTO {table} ({columns}) SELECT {columns} FROM old_{table};"
        ))?;
    }
    transaction.execute_batch(
        "DROP TABLE old_deliveries; DROP TABLE old_incidents;
         DROP TABLE old_channel_state; DROP TABLE old_source_activity;",
    )?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

/// What somebody does about one incident. False if the destination does not have it
/// open.
fn act(
    t: &Transaction<'_>,
    destination: &str,
    id: i64,
    action: Action,
    who: &str,
    now: Timestamp,
) -> Result<bool> {
    let source: Option<String> = t
        .query_row(
            "SELECT source FROM incidents i WHERE id = ?1 AND status = 'open' AND EXISTS (
                 SELECT 1 FROM deliveries WHERE incident_id = ?1 AND destination = ?2)",
            params![id, destination],
            |row| row.get(0),
        )
        .optional()?;
    let Some(source) = source else {
        return Ok(false);
    };
    let at = Place {
        source: &source,
        now: now.as_millisecond(),
    };
    let kind = match action {
        Action::Acknowledge => ChangeKind::Acknowledged,
        Action::Release => ChangeKind::Released,
        Action::Silence(_) => ChangeKind::Silenced,
        Action::Unsilence => ChangeKind::Unsilenced,
    };
    at.record(t, id, kind, Some(who))?;
    match action {
        Action::Acknowledge | Action::Release => {
            let who = (action == Action::Acknowledge).then_some(who);
            t.execute(
                "UPDATE incidents SET acknowledged_by = ?2 WHERE id = ?1",
                params![id, who],
            )?;
        }
        Action::Silence(seconds) => {
            let until = seconds
                .and_then(|s| now.checked_add(SignedDuration::from_secs(s)).ok())
                .map(Timestamp::as_millisecond);
            t.execute(
                "INSERT OR REPLACE INTO silences (source, key, severity, until, author)
                 SELECT source, key, severity, ?2, ?3 FROM incidents WHERE id = ?1",
                params![id, until, who],
            )?;
        }
        Action::Unsilence => {
            t.execute(
                "DELETE FROM silences WHERE (source, key) IN (
                     SELECT source, key FROM incidents WHERE id = ?1)",
                params![id],
            )?;
        }
    }
    t.execute(
        "UPDATE incidents SET revision = revision + 1 WHERE id = ?1",
        params![id],
    )?;
    // Whoever pressed a button is looking at the message.
    t.execute(
        "UPDATE shared_messages SET not_before = 0
         WHERE sent AND id IN (SELECT shared_id FROM deliveries WHERE incident_id = ?1)",
        params![id],
    )?;
    at.revive(t, id)?;
    Ok(true)
}

struct Place<'a> {
    source: &'a str,
    now: i64,
}

impl Place<'_> {
    /// Opens the incident, or updates the one there is.
    fn report(
        &self,
        t: &Transaction<'_>,
        status: Status,
        details: &Details,
        destinations: &[String],
    ) -> Result<()> {
        let (labels, links) = (to_json(&details.labels)?, to_json(&details.links)?);
        let before: Option<String> = t
            .query_row(
                "SELECT severity FROM incidents WHERE source = ?1 AND key = ?2 AND status = ?3
                     AND status IN ('open', 'notice')",
                params![self.source, details.key, status.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        // Labels may change without anybody needing to know.
        let id: i64 = t.query_row(
            "INSERT INTO incidents (source, key, status, nature, severity, title, summary,
                                    service, labels, links, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
             ON CONFLICT (source, key, status) WHERE status IN ('open', 'notice')
             DO UPDATE SET
                 count = count + 1, last_seen = excluded.last_seen, labels = excluded.labels,
                 revision = revision + ((nature, severity, title, summary, links)
                     IS NOT (excluded.nature, excluded.severity, excluded.title,
                             excluded.summary, excluded.links)
                     OR service IS NOT excluded.service),
                 nature = excluded.nature, severity = excluded.severity, title = excluded.title,
                 summary = excluded.summary, service = excluded.service, links = excluded.links
             RETURNING id",
            params![
                self.source,
                details.key,
                status.as_str(),
                details.nature.as_str(),
                details.severity.as_str(),
                details.title,
                details.summary,
                details.service,
                labels,
                links,
                self.now,
            ],
            |row| row.get(0),
        )?;
        let kind = match before {
            None => ChangeKind::Opened,
            Some(severity) if severity != details.severity.as_str() => ChangeKind::Severity,
            Some(_) => ChangeKind::Repeated,
        };
        self.record(t, id, kind, None)?;
        for destination in destinations {
            t.execute(
                "INSERT INTO deliveries (incident_id, destination, next_attempt_at)
                 VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                params![id, destination, self.now],
            )?;
        }
        self.revive(t, id)
    }

    fn resolve(&self, t: &Transaction<'_>, key: &str) -> Result<()> {
        let id: Option<i64> = t
            .query_row(
                "UPDATE incidents SET status = 'resolved', resolved_at = ?3, last_seen = ?3,
                        revision = revision + 1
                 WHERE source = ?1 AND key = ?2 AND status = 'open'
                 RETURNING id",
                params![self.source, key, self.now],
                |row| row.get(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(());
        };
        self.record(t, id, ChangeKind::Resolved, None)?;
        self.ended(t, id)
    }

    fn record(
        &self,
        t: &Transaction<'_>,
        id: i64,
        kind: ChangeKind,
        author: Option<&str>,
    ) -> Result<()> {
        record(t, id, kind, self.now, author)
    }

    /// Whoever was not told of it because of a silence does not hear of its end.
    fn ended(&self, t: &Transaction<'_>, id: i64) -> Result<()> {
        t.execute(
            "DELETE FROM deliveries WHERE incident_id = ?1 AND status IS NULL AND EXISTS (
                 SELECT 1 FROM incidents i JOIN silences s ON s.source = i.source AND s.key = i.key
                 WHERE i.id = ?1
                   AND (s.severity = 'critical' OR i.severity = 'info' OR i.severity = s.severity))",
            params![id],
        )?;
        t.execute(
            "DELETE FROM silences WHERE until IS NULL
                 AND (source, key) IN (SELECT source, key FROM incidents WHERE id = ?1)",
            params![id],
        )?;
        self.revive(t, id)
    }

    /// Gives deliveries that were given up on another chance.
    fn revive(&self, t: &Transaction<'_>, id: i64) -> Result<()> {
        t.execute(
            "UPDATE deliveries SET attempts = 0, next_attempt_at = ?2
             WHERE incident_id = ?1 AND attempts >= ?3",
            params![id, self.now, MAX_ATTEMPTS],
        )?;
        Ok(())
    }
}

/// Writes down what happened to an incident, once it is as it says.
fn record(
    t: &Transaction<'_>,
    id: i64,
    kind: ChangeKind,
    now: i64,
    author: Option<&str>,
) -> Result<()> {
    if kind == ChangeKind::Repeated {
        let joined = t.execute(
            "UPDATE changes SET count = count + 1, last_at = ?2
             WHERE id = (SELECT max(id) FROM changes WHERE incident_id = ?1)
               AND kind = ?3 AND at > ?2 - ?4",
            params![id, now, kind.as_str(), REPEATS],
        )?;
        if joined > 0 {
            return Ok(());
        }
    }
    t.execute(
        "INSERT INTO changes (incident_id, kind, at, last_at, severity, author)
         SELECT id, ?2, ?3, ?3, severity, ?4 FROM incidents WHERE id = ?1",
        params![id, kind.as_str(), now, author],
    )?;
    Ok(())
}

/// Finds a message to share for what a destination has not been told about. The
/// rest is left alone.
fn share(
    t: &Transaction<'_>,
    destination: &str,
    grouping: &Grouping,
    now: Timestamp,
) -> Result<()> {
    if grouping.is_empty() {
        return Ok(());
    }
    let new = t
        .prepare(
            "SELECT i.* FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.destination = ?1 AND d.shared_id IS NULL AND d.status IS NULL
               AND d.refs = '[]' AND i.silenced_by IS NULL
             ORDER BY i.id",
        )?
        .query_map(params![destination], incident)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let now = now.as_millisecond();
    for incident in new {
        let Some(rules) = grouping.get(&incident.nature) else {
            continue;
        };
        if rules.alone_from.includes(incident.severity) {
            continue;
        }
        let key = rules.key(&incident);
        // One that has not been sent, as when the network is down, takes
        // whatever comes.
        let there_is: Option<i64> = t
            .query_row(
                "SELECT id FROM shared_messages s
                 WHERE destination = ?1 AND nature = ?2 AND key = ?3
                   AND (NOT sent OR (joined_at >= ?4 AND created_at >= ?5))
                   AND (SELECT count(*) FROM deliveries WHERE shared_id = s.id) < ?6
                 ORDER BY id DESC LIMIT 1",
                params![
                    destination,
                    incident.nature.as_str(),
                    key,
                    now - i64::from(rules.window_seconds) * 1_000,
                    now - i64::from(rules.max_minutes) * 60_000,
                    rules.max_alerts,
                ],
                |row| row.get(0),
            )
            .optional()?;
        let urgent = rules.tell_from.includes(incident.severity);
        let id = match there_is {
            Some(id) => {
                t.execute(
                    "UPDATE shared_messages SET joined_at = ?2,
                            not_before = iif(?3 AND NOT sent, ?2, not_before)
                     WHERE id = ?1",
                    params![id, now, urgent],
                )?;
                id
            }
            None => {
                let wait = if urgent { 0 } else { rules.wait_seconds };
                t.execute(
                    "INSERT INTO shared_messages
                         (destination, nature, key, created_at, joined_at, not_before)
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
                    params![
                        destination,
                        incident.nature.as_str(),
                        key,
                        now,
                        now + i64::from(wait) * 1_000,
                    ],
                )?;
                t.last_insert_rowid()
            }
        };
        t.execute(
            "UPDATE deliveries SET shared_id = ?3
             WHERE incident_id = ?1 AND destination = ?2",
            params![incident.id, destination, id],
        )?;
    }
    Ok(())
}

/// A row of `known_incidents` with what its delivery says.
fn pending(row: &Row<'_>) -> rusqlite::Result<Pending> {
    let status = optional(row, "told_status", status)?;
    let severity = optional(row, "told_severity", parse)?;
    Ok(Pending {
        incident: incident(row)?,
        revision: row.get("revision")?,
        told_revision: row.get("told_revision")?,
        attempts: row.get("attempts")?,
        told: status.zip(severity),
        refs: json(row, "refs")?,
    })
}

fn group(t: &Transaction<'_>, id: i64) -> Result<PendingGroup> {
    let members = t
        .prepare(
            "SELECT i.*, d.attempts, d.revision AS told_revision, d.status AS told_status, d.severity AS told_severity, d.refs
             FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.shared_id = ?1 AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
             ORDER BY i.status = 'open' DESC, i.status = 'notice' DESC,
                      i.severity = 'critical' DESC, i.severity = 'warning' DESC, i.id",
        )?
        .query_map(params![id], pending)?
        .collect::<std::result::Result<_, _>>()?;
    Ok(t.query_row(
        "SELECT * FROM shared_messages WHERE id = ?1",
        params![id],
        |row| {
            Ok(PendingGroup {
                id,
                nature: required(row, "nature", parse)?,
                refs: json(row, "refs")?,
                again: row.get("again")?,
                members,
            })
        },
    )?)
}

fn told(t: &Transaction<'_>, destination: &str, pending: &Pending, refs: &[String]) -> Result<()> {
    let incident = &pending.incident;
    t.execute(
        "UPDATE deliveries SET revision = ?3, status = ?4, severity = ?5, refs = ?6,
                attempts = 0, last_error = NULL
         WHERE incident_id = ?1 AND destination = ?2",
        params![
            incident.id,
            destination,
            pending.revision,
            incident.status.as_str(),
            incident.severity.as_str(),
            to_json(&refs)?
        ],
    )?;
    Ok(())
}

fn incident(row: &Row<'_>) -> rusqlite::Result<Incident> {
    Ok(Incident {
        id: row.get("id")?,
        source: row.get("source")?,
        status: required(row, "status", status)?,
        nature: required(row, "nature", parse)?,
        severity: required(row, "severity", parse)?,
        title: row.get("title")?,
        summary: row.get("summary")?,
        service: row.get("service")?,
        labels: json(row, "labels")?,
        links: json(row, "links")?,
        count: row.get("count")?,
        first_seen: time(row.get("first_seen")?)?,
        last_seen: time(row.get("last_seen")?)?,
        resolved_at: row
            .get::<_, Option<i64>>("resolved_at")?
            .map(time)
            .transpose()?,
        acknowledged_by: row.get("acknowledged_by")?,
        silenced: match row.get("silenced_by")? {
            Some(by) => Some(Silence {
                by,
                until: row
                    .get::<_, Option<i64>>("silenced_until")?
                    .map(time)
                    .transpose()?,
            }),
            None => None,
        },
    })
}

fn status(text: &str) -> Option<Status> {
    Status::ALL.iter().copied().find(|s| s.as_str() == text)
}

fn parse<T: FromStr>(text: &str) -> Option<T> {
    text.parse().ok()
}

fn optional<T>(
    row: &Row<'_>,
    column: &str,
    read: impl Fn(&str) -> Option<T>,
) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(column)?;
    text.map(|text| read(&text).ok_or_else(|| corrupt(format!("{column} is {text:?}"))))
        .transpose()
}

fn required<T>(
    row: &Row<'_>,
    column: &str,
    read: impl Fn(&str) -> Option<T>,
) -> rusqlite::Result<T> {
    optional(row, column, read)?.ok_or_else(|| corrupt(format!("{column} is null")))
}

fn json<T: DeserializeOwned>(row: &Row<'_>, column: &str) -> rusqlite::Result<T> {
    serde_json::from_str(&row.get::<_, String>(column)?).map_err(corrupt)
}

fn to_json(value: &impl serde::Serialize) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
}

fn time(at: i64) -> rusqlite::Result<Timestamp> {
    Timestamp::from_millisecond(at).map_err(corrupt)
}

fn corrupt(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, Type::Text, error.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + second).unwrap()
    }

    fn details(key: &str, severity: Severity) -> Details {
        Details::new(key, Nature::Outage, severity, format!("{key} is down"))
    }

    async fn send(store: &Store, event: Event, second: i64) {
        let events = vec![Routed {
            event,
            destinations: vec!["ops".into()],
        }];
        store.ingest("test", events, at(second)).await.unwrap();
    }

    async fn all(store: &Store) -> Vec<Incident> {
        let mut all = Vec::new();
        for open in [true, false] {
            let found = store.incidents(open, Filter::default(), 100).await;
            all.extend(found.unwrap());
        }
        all
    }

    async fn pending(store: &Store, second: i64) -> Option<Pending> {
        match store
            .next_pending("ops", Arc::default(), at(second))
            .await
            .unwrap()?
        {
            Next::One(pending) => Some(*pending),
            Next::Group(group) => panic!("{group:?}"),
        }
    }

    #[tokio::test]
    async fn repeats_are_one_incident_and_one_delivery() {
        let store = Store::in_memory().unwrap();
        for second in 0..3 {
            send(
                &store,
                Event::Firing(details("db", Severity::Critical)),
                second,
            )
            .await;
        }
        let [incident] = &all(&store).await[..] else {
            panic!()
        };
        assert_eq!(
            (incident.count, incident.first_seen, incident.last_seen),
            (3, at(0), at(2))
        );

        let first = pending(&store, 3).await.unwrap();
        assert_eq!((first.revision, first.told), (1, None));
        store
            .delivered("ops", &first, vec!["m1".into()])
            .await
            .unwrap();
        send(&store, Event::Firing(details("db", Severity::Critical)), 4).await;
        assert!(pending(&store, 5).await.is_none());
    }

    #[tokio::test]
    async fn what_is_not_repeated_is_closed_without_an_end() {
        let store = Store::in_memory().unwrap();
        for key in ["db", "web"] {
            send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
        }
        store.ingest("other", vec![], at(0)).await.unwrap();
        send(
            &store,
            Event::Firing(details("web", Severity::Warning)),
            3_600,
        )
        .await;
        let close = async |source, now| {
            let before = at(now - 3_600);
            store.close_quiet(source, before, at(now)).await.unwrap()
        };
        assert_eq!(close("other", 3_600).await, 0);
        assert_eq!(close("test", 3_599).await, 0);
        assert_eq!(close("test", 3_600).await, 1);
        assert_eq!(close("test", 3_600).await, 0);

        let all = all(&store).await;
        let closed = all.iter().find(|i| i.title == "db is down").unwrap();
        assert_eq!(closed.status, Status::Resolved);
        assert_eq!(closed.quiet().as_deref(), Some("1h 0m"));
        assert_eq!((closed.duration(), closed.last_seen), (None, at(0)));

        // If it was still going on, it is a new one.
        send(
            &store,
            Event::Firing(details("db", Severity::Warning)),
            3_700,
        )
        .await;
        let open = store.incidents(true, Filter::default(), 9).await.unwrap();
        assert_eq!(open.len(), 2);
    }

    #[tokio::test]
    async fn a_change_and_the_end_are_delivered() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        let first = pending(&store, 0).await.unwrap();
        store
            .delivered("ops", &first, vec!["m1".into()])
            .await
            .unwrap();

        send(&store, Event::Firing(details("db", Severity::Critical)), 1).await;
        let change = pending(&store, 1).await.unwrap();
        assert_eq!(change.told, Some((Status::Open, Severity::Warning)));
        assert_eq!(change.refs, ["m1"]);
        store
            .delivered("ops", &change, change.refs.clone())
            .await
            .unwrap();

        send(&store, Event::resolved("db"), 61).await;
        let end = pending(&store, 61).await.unwrap();
        assert_eq!(end.incident.status, Status::Resolved);
        assert_eq!(end.incident.duration().as_deref(), Some("1m"));
    }

    /// A change that arrives while the message is on its way is not lost.
    #[tokio::test]
    async fn a_change_during_a_delivery_stays_pending() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        let first = pending(&store, 0).await.unwrap();
        send(&store, Event::resolved("db"), 1).await;
        store
            .delivered("ops", &first, vec!["m1".into()])
            .await
            .unwrap();
        assert_eq!(
            pending(&store, 1).await.unwrap().incident.status,
            Status::Resolved
        );
    }

    #[tokio::test]
    async fn a_problem_that_comes_back_is_a_new_incident() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::resolved("db"), 0).await;
        assert!(all(&store).await.is_empty());
        for second in [1, 3] {
            send(
                &store,
                Event::Firing(details("db", Severity::Critical)),
                second,
            )
            .await;
            send(&store, Event::resolved("db"), second + 1).await;
        }
        assert_eq!(all(&store).await.len(), 2);
    }

    #[tokio::test]
    async fn a_notice_is_told_once() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Notice(details("nginx@1", Severity::Info)), 0).await;
        store
            .delivered("ops", &pending(&store, 0).await.unwrap(), vec![])
            .await
            .unwrap();
        send(&store, Event::Notice(details("nginx@1", Severity::Info)), 1).await;
        assert!(pending(&store, 1).await.is_none());
        assert_eq!(all(&store).await[0].status, Status::Notice);
    }

    #[tokio::test]
    async fn the_most_severe_goes_first() {
        let store = Store::in_memory().unwrap();
        for (key, severity) in [
            ("a", Severity::Info),
            ("b", Severity::Critical),
            ("c", Severity::Warning),
        ] {
            send(&store, Event::Firing(details(key, severity)), 0).await;
        }
        let mut order = Vec::new();
        while let Some(next) = pending(&store, 1).await {
            order.push(next.incident.severity);
            store.delivered("ops", &next, vec![]).await.unwrap();
        }
        assert_eq!(
            order,
            [Severity::Critical, Severity::Warning, Severity::Info]
        );
    }

    #[tokio::test]
    async fn a_failure_waits_and_giving_up_ends_with_a_change() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        let id = pending(&store, 0).await.unwrap().incident.id;
        store
            .failed("ops", vec![id], "no".into(), at(10))
            .await
            .unwrap();
        assert!(pending(&store, 9).await.is_none());
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(10)));
        assert_eq!(pending(&store, 10).await.unwrap().attempts, 1);
        let health = store.health("ops").await.unwrap();
        assert_eq!(
            health,
            Health {
                waiting: 1,
                last_error: Some("no".into())
            }
        );

        for _ in 1..MAX_ATTEMPTS {
            store
                .failed("ops", vec![id], "no".into(), at(10))
                .await
                .unwrap();
        }
        assert!(pending(&store, 1_000).await.is_none());
        send(&store, Event::resolved("db"), 1_000).await;
        assert!(pending(&store, 1_000).await.is_some());

        store
            .failed("ops", vec![id], "no".into(), at(5_000))
            .await
            .unwrap();
        store.retry_now("ops").await.unwrap();
        assert!(pending(&store, 1_000).await.is_some());
    }

    #[tokio::test]
    async fn only_what_ended_is_pruned() {
        let store = Store::in_memory().unwrap();
        send(
            &store,
            Event::Firing(details("open", Severity::Critical)),
            0,
        )
        .await;
        send(&store, Event::Notice(details("old", Severity::Info)), 0).await;
        send(&store, Event::Notice(details("new", Severity::Info)), 100).await;
        assert_eq!(store.prune(at(50)).await.unwrap(), 1);
        let titles: Vec<_> = all(&store).await.into_iter().map(|i| i.title).collect();
        assert_eq!(titles, ["open is down", "new is down"]);
    }

    #[tokio::test]
    async fn filters_combine() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("a", Severity::Critical)), 0).await;
        send(&store, Event::Firing(details("b", Severity::Info)), 0).await;
        send(&store, Event::Notice(details("c", Severity::Info)), 0).await;
        let any = Filter::default;
        let nature = |nature| Filter {
            nature: Some(nature),
            ..any()
        };
        let severity = |severity| Filter {
            severity: Some(severity),
            ..any()
        };
        let source = |source: &str| Filter {
            source: Some(source.to_owned()),
            ..any()
        };
        let status = |status| Filter {
            status: Some(status),
            ..any()
        };
        // Those that are open, and the others.
        let count = async |filter: Filter| {
            let open = store.incidents(true, filter.clone(), 10).await.unwrap();
            let others = store.incidents(false, filter, 10).await.unwrap();
            (open.len(), others.len())
        };
        assert_eq!(count(any()).await, (2, 1));
        assert_eq!(count(nature(Nature::Outage)).await, (2, 1));
        assert_eq!(count(nature(Nature::Task)).await, (0, 0));
        assert_eq!(count(severity(Severity::Critical)).await, (1, 0));
        assert_eq!(count(severity(Severity::Info)).await, (1, 1));
        assert_eq!(count(source("test")).await, (2, 1));
        assert_eq!(count(source("other")).await, (0, 0));
        assert_eq!(count(status(Status::Notice)).await, (0, 1));
        let both = Filter {
            severity: Some(Severity::Critical),
            ..status(Status::Notice)
        };
        assert_eq!(count(both).await, (0, 0));
        let tallies = store.tallies().await.unwrap();
        assert_eq!(tallies.iter().map(|tally| tally.count).sum::<usize>(), 3);
        assert_eq!(tallies.len(), 3);
    }

    async fn act(store: &Store, id: i64, action: Action, second: i64) -> bool {
        store
            .act("ops", Target::Incident(id), action, "Ana", at(second))
            .await
            .unwrap()
    }

    async fn told(store: &Store, second: i64) -> Option<Pending> {
        let next = pending(store, second).await?;
        store
            .delivered("ops", &next, vec!["m1".into()])
            .await
            .unwrap();
        Some(next)
    }

    #[tokio::test]
    async fn only_an_open_incident_of_the_destination_can_be_acted_on() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
        let other = store.act(
            "other",
            Target::Incident(1),
            Action::Acknowledge,
            "Eve",
            at(1),
        );
        assert!(!other.await.unwrap());
        assert!(!act(&store, 2, Action::Acknowledge, 1).await);

        assert!(act(&store, 1, Action::Acknowledge, 1).await);
        let next = told(&store, 1).await.unwrap().incident;
        assert_eq!(next.acknowledged_by.as_deref(), Some("Ana"));
        assert!(act(&store, 1, Action::Release, 2).await);
        let next = told(&store, 2).await.unwrap().incident;
        assert_eq!(next.acknowledged_by, None);

        send(&store, Event::resolved("db"), 3).await;
        assert!(!act(&store, 1, Action::Acknowledge, 4).await);
    }

    #[tokio::test]
    async fn a_silenced_problem_that_comes_back_is_told_when_the_silence_ends() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
        act(&store, 1, Action::Silence(Some(3_600)), 1).await;
        let silence = told(&store, 1).await.unwrap().incident.silenced.unwrap();
        assert_eq!(
            (silence.by.as_str(), silence.until),
            ("Ana", Some(at(3_601)))
        );
        send(&store, Event::resolved("db"), 2).await;
        assert_eq!(
            told(&store, 2).await.unwrap().incident.status,
            Status::Resolved
        );

        // Again and gone: nobody hears of either.
        send(&store, Event::Firing(details("db", Severity::Warning)), 3).await;
        assert!(pending(&store, 3).await.is_none());
        assert_eq!(store.health("ops").await.unwrap().waiting, 0);
        send(&store, Event::resolved("db"), 4).await;
        assert!(pending(&store, 4).await.is_none());

        // Again, and still there when the silence ends.
        send(&store, Event::Firing(details("db", Severity::Warning)), 5).await;
        assert_eq!(store.wake(at(3_600)).await.unwrap(), 0);
        assert!(pending(&store, 3_600).await.is_none());
        assert_eq!(store.wake(at(3_601)).await.unwrap(), 1);
        let next = told(&store, 3_601).await.unwrap();
        assert_eq!((next.told, next.incident.silenced), (None, None));
    }

    #[tokio::test]
    async fn a_silence_does_not_hide_what_gets_worse() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
        act(&store, 1, Action::Silence(None), 1).await;
        told(&store, 1).await.unwrap();
        send(&store, Event::Firing(details("db", Severity::Critical)), 2).await;
        assert_eq!(told(&store, 2).await.unwrap().incident.silenced, None);

        // Until it ends means that the next time it is told.
        act(&store, 1, Action::Silence(None), 3).await;
        assert!(told(&store, 3).await.unwrap().incident.silenced.is_some());
        send(&store, Event::resolved("db"), 4).await;
        told(&store, 4).await.unwrap();
        send(&store, Event::Firing(details("db", Severity::Critical)), 5).await;
        assert_eq!(told(&store, 5).await.unwrap().incident.silenced, None);
    }

    #[tokio::test]
    async fn the_database_from_before_the_buttons_is_upgraded() {
        let name = format!("alertfold-{}-buttons.db", std::process::id());
        let path = std::env::temp_dir().join(name);
        let store = Store::open(&path).unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
        store
            .run(|t| {
                t.execute_batch(
                    "DROP TABLE changes; DROP INDEX deliveries_shared; ALTER TABLE deliveries DROP shared_id;
                     DROP TABLE shared_messages; DROP VIEW known_incidents; DROP TABLE silences;
                     ALTER TABLE incidents DROP acknowledged_by; PRAGMA user_version = 2;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert!(path.with_extension("db.v2").exists());
        assert!(pending(&store, 1).await.is_none());
        assert!(act(&store, 1, Action::Acknowledge, 1).await);
        assert_eq!(told(&store, 1).await.unwrap().refs, ["m1"]);
        drop(store);
        for end in ["db", "db.v2", "db-wal", "db-shm"] {
            let _ = std::fs::remove_file(path.with_extension(end));
        }
    }

    #[tokio::test]
    async fn the_history_says_what_happened() {
        let store = Store::in_memory().unwrap();
        let firing = |severity| Event::Firing(details("db", severity));
        send(&store, firing(Severity::Warning), 0).await;
        send(&store, firing(Severity::Warning), 60).await;
        send(&store, firing(Severity::Warning), 120).await;
        // Too late to go with the others.
        send(&store, firing(Severity::Warning), 3_700).await;
        send(&store, firing(Severity::Critical), 3_800).await;
        assert!(act(&store, 1, Action::Acknowledge, 3_900).await);
        send(&store, Event::resolved("db"), 4_000).await;

        let changes = store.changes(1).await.unwrap();
        let kinds: Vec<_> = changes.iter().map(|c| (c.kind, c.count)).collect();
        assert_eq!(
            kinds,
            [
                (ChangeKind::Opened, 1),
                (ChangeKind::Repeated, 2),
                (ChangeKind::Repeated, 1),
                (ChangeKind::Severity, 1),
                (ChangeKind::Acknowledged, 1),
                (ChangeKind::Resolved, 1),
            ]
        );
        assert_eq!((changes[1].at, changes[1].last_at), (at(60), at(120)));
        assert_eq!(changes[2].severity, Severity::Warning);
        assert_eq!(changes[3].severity, Severity::Critical);
        assert!(changes[4].author.is_some());

        // It goes with its incident.
        store.prune(at(5_000)).await.unwrap();
        assert!(store.changes(1).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn spans_are_those_going_on_since_then() {
        let store = Store::in_memory().unwrap();
        for (key, start) in [("old", 0), ("late", 10), ("open", 20)] {
            send(
                &store,
                Event::Firing(details(key, Severity::Warning)),
                start,
            )
            .await;
        }
        send(&store, Event::resolved("old"), 50).await;
        send(&store, Event::resolved("late"), 150).await;
        send(&store, Event::Notice(details("n", Severity::Info)), 160).await;

        let spans = store.spans(at(100), Filter::default(), 10).await.unwrap();
        let found: Vec<_> = spans.iter().map(|s| (s.id, s.start, s.end)).collect();
        assert_eq!(
            found,
            [
                (3, at(20), None),
                (4, at(160), None),
                (2, at(10), Some(at(150)))
            ]
        );
        let filter = Filter {
            status: Some(Status::Notice),
            ..Filter::default()
        };
        assert_eq!(store.spans(at(0), filter, 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_database_from_before_the_history_is_upgraded() {
        let name = format!("alertfold-{}-history.db", std::process::id());
        let path = std::env::temp_dir().join(name);
        let store = Store::open(&path).unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        store
            .run(|t| {
                t.execute_batch("DROP TABLE changes; PRAGMA user_version = 4;")?;
                Ok(())
            })
            .await
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert!(path.with_extension("db.v4").exists());
        assert!(store.changes(1).await.unwrap().is_empty());
        send(&store, Event::resolved("db"), 1).await;
        let changes = store.changes(1).await.unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, ChangeKind::Resolved);
        drop(store);
        for end in ["db", "db.v4", "db-wal", "db-shm"] {
            let _ = std::fs::remove_file(path.with_extension(end));
        }
    }

    #[tokio::test]
    async fn a_destination_is_stuck_until_something_arrives() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        for _ in 0..MANY_ATTEMPTS {
            assert!(!store.stuck("ops").await.unwrap());
            store
                .failed("ops", vec![1], "no".into(), at(0))
                .await
                .unwrap();
        }
        assert!(store.stuck("ops").await.unwrap());
        assert!(!store.stuck("other").await.unwrap());
        told(&store, 0).await.unwrap();
        assert!(!store.stuck("ops").await.unwrap());
    }

    #[tokio::test]
    async fn an_old_database_keeps_everything() {
        let name = format!("alertfold-{}-upgrade.db", std::process::id());
        let path = std::env::temp_dir().join(name);
        let copy = path.with_extension("db.v1");
        let store = Store::open(&path).unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        let first = pending(&store, 0).await.unwrap();
        let refs = vec!["m1".into()];
        store.delivered("ops", &first, refs).await.unwrap();
        store
            .set_channel_state("ops", "chat", Some("7".into()))
            .await
            .unwrap();
        store
            .run(|t| {
                t.execute_batch(
                    "DROP TABLE changes; DROP INDEX deliveries_shared; ALTER TABLE deliveries DROP shared_id;
                     DROP TABLE shared_messages; DROP VIEW known_incidents; DROP TABLE silences;
                     ALTER TABLE incidents ADD unused TEXT; PRAGMA user_version = 1;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert!(copy.exists());
        let chat = store.channel_state("ops", "chat").await.unwrap();
        assert_eq!(chat.as_deref(), Some("7"));
        assert_eq!(store.last_event("test").await.unwrap(), Some(at(0)));
        assert!(pending(&store, 1).await.is_none());
        // It is still the same incident, with its message.
        send(&store, Event::resolved("db"), 1).await;
        let end = pending(&store, 1).await.unwrap();
        assert_eq!((end.incident.id, end.refs), (1, vec!["m1".to_owned()]));

        drop(store);
        drop(Store::open(&path).unwrap());
        for end in ["db", "db.v1", "db-wal", "db-shm"] {
            let _ = std::fs::remove_file(path.with_extension(end));
        }
    }

    #[tokio::test]
    async fn the_database_from_before_the_groups_is_upgraded() {
        let name = format!("alertfold-{}-groups.db", std::process::id());
        let path = std::env::temp_dir().join(name);
        let store = Store::open(&path).unwrap();
        send(&store, Event::Firing(details("db", Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
        store
            .run(|t| {
                t.execute_batch(
                    "DROP TABLE changes; DROP INDEX deliveries_shared; ALTER TABLE deliveries DROP shared_id;
                     DROP TABLE shared_messages; PRAGMA user_version = 3;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert!(path.with_extension("db.v3").exists());
        // What has a message keeps it, and only what is new shares one.
        send(&store, Event::Firing(details("web", Severity::Warning)), 1).await;
        send(&store, Event::resolved("db"), 1).await;
        share(&store, "", 1).await;
        assert_eq!(told(&store, 1).await.unwrap().refs, ["m1"]);
        assert_eq!(keys(&store, 1).await, ["web is down"]);
        drop(store);
        for end in ["db", "db.v3", "db-wal", "db-shm"] {
            let _ = std::fs::remove_file(path.with_extension(end));
        }
    }

    async fn share(store: &Store, config: &str, second: i64) {
        let config: crate::grouping::GroupingConfig = toml::from_str(config).unwrap();
        let grouping = Arc::new(config.rules(true));
        let shared = store.run(move |t| super::share(t, "ops", &grouping, at(second)));
        shared.await.unwrap();
    }

    async fn next_group(store: &Store, second: i64) -> Option<PendingGroup> {
        match store
            .next_pending("ops", Arc::default(), at(second))
            .await
            .unwrap()?
        {
            Next::Group(group) => Some(group),
            Next::One(one) => panic!("{one:?}"),
        }
    }

    /// Tells the next group, and says what is in it.
    async fn keys(store: &Store, second: i64) -> Vec<String> {
        let Some(group) = next_group(store, second).await else {
            return Vec::new();
        };
        let titles = group.members.iter().map(|m| m.incident.title.clone());
        let titles = titles.collect();
        store
            .group_delivered("ops", group, vec!["m1".into()], at(second))
            .await
            .unwrap();
        titles
    }

    /// Two alerts with these seconds between them: how many messages they get.
    async fn messages(config: &str, seconds: i64, change: impl Fn(&mut Details)) -> usize {
        let store = Store::in_memory().unwrap();
        let mut second = details("b", Severity::Warning);
        change(&mut second);
        let mut ids = std::collections::BTreeSet::new();
        let first = details("a", Severity::Warning).service("shop");
        for (at, details) in [(0, first), (seconds, second)] {
            send(&store, Event::Firing(details), at).await;
            share(&store, config, at).await;
            match store
                .next_pending("ops", Arc::default(), super::tests::at(at))
                .await
                .unwrap()
                .unwrap()
            {
                Next::Group(group) => {
                    ids.insert(group.id);
                    store
                        .group_delivered("ops", group, vec![], super::tests::at(at))
                        .await
                        .unwrap();
                }
                Next::One(one) => {
                    ids.insert(-one.incident.id);
                    store.delivered("ops", &one, vec![]).await.unwrap();
                }
            }
        }
        ids.len()
    }

    #[tokio::test]
    async fn who_shares_a_message_can_be_chosen() {
        let same = |_: &mut Details| {};
        assert_eq!(messages("", 60, same).await, 1);
        assert_eq!(messages("", 121, same).await, 2);
        assert_eq!(messages("window_seconds = 300", 121, same).await, 1);
        let short = "window_seconds = 300\nmax_minutes = 1";
        assert_eq!(messages(short, 121, same).await, 2);
        assert_eq!(messages("enabled = false", 0, same).await, 2);
        assert_eq!(messages("natures.outage.enabled = false", 0, same).await, 2);
        assert_eq!(messages("natures.task.enabled = false", 0, same).await, 1);

        assert_eq!(messages("", 0, |d| d.nature = Nature::Task).await, 2);
        let critical = |d: &mut Details| d.severity = Severity::Critical;
        assert_eq!(messages("", 0, critical).await, 1);
        assert_eq!(messages("alone_from = \"critical\"", 0, critical).await, 2);
        assert_eq!(messages("by = [\"severity\"]", 0, critical).await, 2);
        assert_eq!(messages("by = [\"source\"]", 0, same).await, 1);
        assert_eq!(messages("by = [\"service\"]", 0, same).await, 2);
        let shop = |d: &mut Details| d.service = Some("shop".into());
        assert_eq!(messages("by = [\"service\"]", 0, shop).await, 1);
        let team = |d: &mut Details| {
            d.labels.insert("team".into(), "web".into());
        };
        assert_eq!(messages("by = [\"labels.team\"]", 0, same).await, 1);
        assert_eq!(messages("by = [\"labels.team\"]", 0, team).await, 2);
    }

    #[tokio::test]
    async fn a_message_does_not_take_more_than_it_may() {
        let store = Store::in_memory().unwrap();
        for key in ["a", "b", "c"] {
            send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
        }
        share(&store, "max_alerts = 2", 0).await;
        assert_eq!(keys(&store, 0).await, ["a is down", "b is down"]);
        assert_eq!(keys(&store, 0).await, ["c is down"]);
        assert!(keys(&store, 0).await.is_empty());
    }

    #[tokio::test]
    async fn the_first_one_can_wait_but_not_if_it_is_urgent() {
        let store = Store::in_memory().unwrap();
        let wait = "wait_seconds = 30";
        send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
        share(&store, wait, 0).await;
        assert!(next_group(&store, 29).await.is_none());
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(30)));
        assert!(next_group(&store, 30).await.is_some());

        send(&store, Event::Firing(details("b", Severity::Critical)), 5).await;
        share(&store, wait, 5).await;
        assert_eq!(keys(&store, 5).await, ["b is down", "a is down"]);
    }

    #[tokio::test]
    async fn what_could_not_be_sent_goes_together() {
        let store = Store::in_memory().unwrap();
        for (key, second) in [("a", 0), ("b", 1_000), ("c", 5_000)] {
            let event = Event::Firing(details(key, Severity::Warning));
            send(&store, event, second).await;
            share(&store, "", second).await;
        }
        assert_eq!(keys(&store, 5_000).await.len(), 3);
    }

    #[tokio::test]
    async fn a_button_of_a_group_is_for_the_ones_it_shows() {
        let store = Store::in_memory().unwrap();
        for key in ["a", "b", "c"] {
            send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
        }
        share(&store, "", 0).await;
        keys(&store, 0).await;
        send(&store, Event::resolved("a"), 1).await;
        send(&store, Event::Firing(details("late", Severity::Warning)), 1).await;
        share(&store, "", 1).await;

        let ack = |destination, id| {
            let target = Target::Group(id);
            store.act(destination, target, Action::Acknowledge, "Ana", at(1))
        };
        assert!(!ack("other", 1).await.unwrap());
        assert!(!ack("ops", 2).await.unwrap());
        assert!(ack("ops", 1).await.unwrap());
        for incident in all(&store).await {
            let expected = ["b is down", "c is down"].contains(&incident.title.as_str());
            assert_eq!(incident.acknowledged_by.is_some(), expected, "{incident:?}");
            // The history of each one has it.
            let changes = store.changes(incident.id).await.unwrap();
            let kept = changes.iter().any(|c| c.kind == ChangeKind::Acknowledged);
            assert_eq!(kept, expected, "{incident:?}");
        }
    }

    #[tokio::test]
    async fn a_group_is_deleted_after_its_incidents() {
        let store = Store::in_memory().unwrap();
        send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let count = async || {
            store
                .run(|t| Ok(t.query_row("SELECT count(*) FROM shared_messages", [], |r| r.get(0))?))
                .await
                .unwrap()
        };
        store.prune(at(10)).await.unwrap();
        let left: i64 = count().await;
        assert_eq!(left, 1);
        send(&store, Event::resolved("a"), 1).await;
        store.prune(at(10)).await.unwrap();
        let left: i64 = count().await;
        assert_eq!(left, 0);
    }
}
