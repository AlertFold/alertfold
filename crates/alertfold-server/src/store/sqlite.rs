//! Keeps everything in a file, with nothing to install.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex, PoisonError},
};

use alertfold_sdk::{Details, Event, Nature, Severity, Subject, SubjectKind};
use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, types::Type};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    Action, AlertTally, CALM, CopyState, Filter, Health, LONGEST_HOLD, MANY_ATTEMPTS, Next, Page,
    Pending, PendingGroup, REPEATS, RESET_AFTER, Report, Result, Routed, SAID_LAST, STARTS_AGAIN,
    Store, StoreError, Tally, Target, Tells, ToldMany, migrations::migrate,
};
use crate::{
    checks::{
        self, AHEAD, Check, Failure, HOUR, KEPT, Last, Minutes, Moment, OLDEST, Parts, Reading,
        Seen, Totals, Which,
    },
    grouping::{self, By, Grouping, Key, Rules},
    incident::{Change, ChangeKind, Incident, Related, Relative, Relatives, Silence, Span, Status},
    modules::attacks::watch,
    subjects::{Hosts, Known},
};

/// How many relatives of each sort are read.
const MAX_RELATIVES: usize = 5;
/// One that began this long before or after another ended, in milliseconds, was at
/// about the same time.
const NEARBY: i64 = 1_800_000;
const LAST_OF_SOURCE: &str =
    "SELECT id FROM incidents WHERE id < ?1 AND source = ?2 ORDER BY id DESC LIMIT ?3";

pub struct Sqlite {
    connection: Arc<Mutex<Connection>>,
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.into())
    }
}

impl Sqlite {
    pub fn open(path: &Path) -> Result<Self> {
        Self::prepare(Connection::open(path)?, Some(path))
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?, None)
    }

    fn prepare(mut connection: Connection, path: Option<&Path>) -> Result<Self> {
        connection.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )?;
        // To prepare a query takes longer than most take to run, so they are kept. There is
        // room for all of them: with the usual 16, each would push out another.
        connection.set_prepared_statement_cache_capacity(256);
        migrate(&mut connection, path)?;
        // The list, its counts and bulk selection use the same exact names.
        connection.execute_batch(
            "CREATE TEMP VIEW alert_filters AS
             SELECT i.*,
               (SELECT json_group_array(value) FROM subjects
                WHERE incident_id = i.id AND kind = 'server') AS servers,
               (SELECT json_group_array(DISTINCT value) FROM subjects
                WHERE incident_id = i.id AND kind IN ('image', 'repository')) AS software,
               (SELECT json_group_array(value) FROM (
                  SELECT value FROM subjects WHERE incident_id = i.id AND kind IN ('site', 'repository', 'image')
                  UNION SELECT i.service
                  UNION SELECT json_extract(i.labels, '$.app')
                  UNION SELECT json_extract(i.labels, '$.application')
                  UNION SELECT json_extract(i.labels, '$.\"app.kubernetes.io/name\"')
               ) WHERE value IS NOT NULL AND value <> '') AS apps
             FROM known_incidents i;",
        )?;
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
            transact(&mut connection, work)
        })
        .await
        .map_err(|_| StoreError::Task)?
    }
}

/// Everything that the store does goes through here, so it is measured as a whole.
#[hotpath::measure]
fn transact<T>(
    connection: &mut Connection,
    work: impl FnOnce(&Transaction<'_>) -> Result<T>,
) -> Result<T> {
    let transaction = connection.transaction()?;
    let value = work(&transaction)?;
    transaction.commit()?;
    Ok(value)
}

fn acknowledge(t: &Transaction<'_>, id: i64, who: Option<&str>) -> Result<()> {
    t.prepare_cached("UPDATE incidents SET acknowledged_by = ?2 WHERE id = ?1")?
        .execute(params![id, who])?;
    Ok(())
}

fn silence(t: &Transaction<'_>, id: i64, until: Option<i64>, who: &str) -> Result<()> {
    t.prepare_cached(
        "INSERT OR REPLACE INTO silences (source, key, severity, until, author)
                 SELECT source, key, severity, ?2, ?3 FROM incidents WHERE id = ?1",
    )?
    .execute(params![id, until, who])?;
    Ok(())
}

/// After some deliveries are deleted, with the messages that they shared.
fn shrink(t: &Transaction<'_>, messages: &[i64]) -> Result<()> {
    // What comes later is not a change of a message that is about nothing.
    t.prepare_cached(
        "DELETE FROM shared_messages WHERE NOT EXISTS (
             SELECT 1 FROM deliveries WHERE shared_id = shared_messages.id)",
    )?
    .execute([])?;
    // The others grow from how many they are, not from how many there were.
    t.prepare_cached(
        "UPDATE shared_messages SET grown = min(grown, (
             SELECT count(*) FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.shared_id = shared_messages.id AND d.status = 'open'
               AND i.status = 'open' AND i.silenced_by IS NULL AND NOT d.knows))
         WHERE id IN (SELECT value FROM json_each(?1))",
    )?
    .execute(params![to_json(&messages)?])?;
    Ok(())
}

#[async_trait]
impl Store for Sqlite {
    async fn retain_destinations(&self, names: Vec<String>) -> Result<u64> {
        let names = to_json(&names)?;
        self.run(move |t| {
            let removed = t.prepare_cached(
                "DELETE FROM deliveries WHERE destination NOT IN (SELECT value FROM json_each(?1))",
            )?
            .execute(params![names])?;
            t.prepare_cached(
                "DELETE FROM shared_messages WHERE destination NOT IN (SELECT value FROM json_each(?1))",
            )?
            .execute(params![names])?;
            t.prepare_cached(
                "DELETE FROM channel_state WHERE destination NOT IN (SELECT value FROM json_each(?1))",
            )?
            .execute(params![names])?;
            t.prepare_cached(
                "DELETE FROM withdrawn WHERE destination NOT IN (SELECT value FROM json_each(?1))",
            )?
            .execute(params![names])?;
            // One that comes back later does not hear of the days that it was not there.
            t.prepare_cached(
                "DELETE FROM source_activity
                 WHERE substr(source, 1, length(?2)) = ?2
                   AND substr(source, length(?2) + 1) NOT IN (SELECT value FROM json_each(?1))",
            )?
            .execute(params![names, format!("{}/", watch::SOURCE)])?;
            Ok(removed as u64)
        }).await
    }

    async fn hand_over(&self, destination: &str, natures: Vec<Nature>) -> Result<u64> {
        let destination = destination.to_owned();
        let natures: Vec<_> = natures.iter().map(|nature| nature.as_str()).collect();
        let natures = to_json(&natures)?;
        self.run(move |t| {
            // An alert can have another nature since it was in a message.
            const THEIRS: &str = "destination = ?1 AND (
                EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_id
                            AND i.nature IN (SELECT value FROM json_each(?2)))
                OR EXISTS (SELECT 1 FROM shared_messages s WHERE s.id = shared_id
                               AND s.nature IN (SELECT value FROM json_each(?2))))";
            // So that one that is on its way does not come back.
            t.prepare_cached(&format!(
                "INSERT INTO withdrawn (incident_id, destination)
                 SELECT incident_id, destination FROM deliveries WHERE {THEIRS}
                 ON CONFLICT DO NOTHING"
            ))?
            .execute(params![destination, natures])?;
            let shared = t
                .prepare_cached(&format!(
                    "DELETE FROM deliveries WHERE {THEIRS} RETURNING shared_id"
                ))?
                .query_map(params![destination, natures], |row| row.get(0))?
                .collect::<std::result::Result<Vec<Option<i64>>, _>>()?;
            shrink(t, &shared.iter().copied().flatten().collect::<Vec<_>>())?;
            Ok(shared.len() as u64)
        })
        .await
    }

    async fn rename(&self, known: Known) -> Result<()> {
        let hosts = known.hosts();
        if hosts.is_empty() {
            return Ok(());
        }
        let (hosts, others) = (to_json(&hosts)?, to_json(&known.others())?);
        self.run(move |t| {
            let mut all = BTreeMap::<i64, (Vec<Subject>, Hosts)>::new();
            // Only what may change, with all the rest that it is about, which counts for
            // how many it may be.
            let mut rows = t.prepare_cached(
                "SELECT incident_id, kind, value, hosts FROM subjects WHERE incident_id IN (
                     SELECT incident_id FROM subjects WHERE kind IN ('server', 'site')
                         AND value IN (SELECT value FROM json_each(?1))
                     UNION
                     SELECT incident_id FROM subjects s WHERE hosts IS NOT NULL
                         AND EXISTS (SELECT 1 FROM json_each(s.hosts) h
                                     WHERE h.value IN (SELECT value FROM json_each(?2))))",
            )?;
            let mut rows = rows.query(params![others, hosts])?;
            while let Some(row) = rows.next()? {
                let kind = required(row, "kind", parse)?;
                let value: String = row.get("value")?;
                let (about, servers) = all.entry(row.get("incident_id")?).or_default();
                if kind != SubjectKind::Server {
                    about.push(Subject { kind, value });
                    continue;
                }
                let hosts = match row.get::<_, Option<String>>("hosts")? {
                    Some(hosts) => serde_json::from_str(&hosts).map_err(corrupt)?,
                    None => [value.clone()].into(),
                };
                servers.insert(value, hosts);
            }
            let mut messages = BTreeMap::<i64, String>::new();
            for (id, (about, before)) in all {
                let mut old = about.clone();
                old.extend(before.keys().map(|name| Subject {
                    kind: SubjectKind::Server,
                    value: name.clone(),
                }));
                old.sort();
                let (new, hosts) = known.settle_again(about, &before);
                // Nearly always, because it is done each time that it starts.
                if new == old && hosts == before {
                    continue;
                }
                t.prepare_cached("DELETE FROM subjects WHERE incident_id = ?1")?
                    .execute(params![id])?;
                is_about(t, id, &new, &hosts)?;
                if new == old {
                    continue;
                }
                let mut its = t.prepare_cached(
                    // One without a key is only there until its end is told.
                    "UPDATE shared_messages SET renamed = renamed | 1
                     WHERE id IN (SELECT shared_id FROM deliveries WHERE incident_id = ?1)
                       AND key <> ''
                     RETURNING id, ifnull(new_key, key) AS key",
                )?;
                let mut its = its.query(params![id])?;
                while let Some(row) = its.next()? {
                    messages.insert(row.get("id")?, row.get("key")?);
                }
            }
            // What each copy said may be told again.
            let mut said = t.prepare_cached(
                "SELECT c.incident_id, c.copy, c.said FROM copies c
                 JOIN incidents i ON i.id = c.incident_id
                 WHERE i.status = 'open' AND c.said IS NOT NULL",
            )?;
            let said = said.query_map([], |row| {
                let which = (row.get::<_, i64>(0)?, row.get::<_, String>(1)?);
                Ok((which, json::<Said>(row, "said")?))
            })?;
            let said = said.collect::<std::result::Result<Vec<_>, _>>()?;
            for ((id, copy), mut said) in said {
                if rename_said(&known, &mut said) {
                    t.prepare_cached(
                        "UPDATE copies SET said = ?3 WHERE incident_id = ?1 AND copy = ?2",
                    )?
                    .execute(params![id, copy, to_json(&said)?])?;
                }
            }
            for (id, key) in messages {
                if let Some(key) = grouping::renamed(&key, &known) {
                    t.prepare_cached("UPDATE shared_messages SET new_key = ?2 WHERE id = ?1")?
                        .execute(params![id, key])?;
                }
            }
            Ok(())
        })
        .await
    }

    async fn ingest(&self, source: &str, events: Vec<Routed>, now: Timestamp) -> Result<()> {
        let source = source.to_owned();
        self.run(move |t| take_in(t, &source, &events, now)).await
    }

    async fn ingest_instead(
        &self,
        source: &str,
        event: Routed,
        of: Vec<i64>,
        tells: Tells,
        now: Timestamp,
    ) -> Result<()> {
        let source = source.to_owned();
        self.run(move |t| {
            take_in(t, &source, std::slice::from_ref(&event), now)?;
            let known: Option<(i64, bool, bool)> = t
                .prepare_cached(
                    "SELECT id, status = 'open' AND acknowledged_by IS NULL
                                AND silenced_by IS NULL AS again, count = 1 AS is_new
                     FROM known_incidents
                     WHERE source = ?1 AND key = ?2 AND status IN ('open', 'notice')",
                )?
                .query_row(params![source, event.event.key()], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .optional()?;
            let Some((id, mut may_be_again, is_new)) = known else {
                return Ok(());
            };
            for old in of {
                let mut taken = false;
                for destination in &event.destinations {
                    taken |= take_over(t, old, id, destination)?;
                }
                if taken && is_new && inherit(t, old, id)? {
                    may_be_again = false;
                }
            }
            let again = if may_be_again {
                tells.again
            } else {
                Vec::new()
            };
            let nobody = again.is_empty();
            let again = to_json(&again)?;
            t.prepare_cached(
                "UPDATE deliveries SET told_many = ?2, told_many_at = ?3
                 WHERE incident_id = ?1
                   AND (told_many IS NULL OR destination IN (SELECT value FROM json_each(?4)))",
            )?
            .execute(params![id, tells.many, now.as_millisecond(), again])?;
            if !nobody {
                t.prepare_cached("UPDATE incidents SET revision = revision + 1 WHERE id = ?1")?
                    .execute(params![id])?;
                tell_as_new(t, id, Some(&again), now.as_millisecond())?;
            }
            Ok(())
        })
        .await
    }

    async fn told_many(&self, ids: Vec<i64>, destinations: Vec<String>) -> Result<Vec<ToldMany>> {
        self.run(move |t| {
            let mut told = t.prepare_cached(
                "SELECT incident_id, destination, told_many, told_many_at, status IS NULL
                 FROM deliveries
                 WHERE incident_id IN (SELECT value FROM json_each(?1))
                   AND destination IN (SELECT value FROM json_each(?2))
                   AND told_many IS NOT NULL",
            )?;
            let told = told.query_map(params![to_json(&ids)?, to_json(&destinations)?], |row| {
                Ok(ToldMany {
                    incident: row.get(0)?,
                    destination: row.get(1)?,
                    many: row.get(2)?,
                    at: time(row.get(3)?)?,
                    waits: row.get(4)?,
                })
            })?;
            Ok(told.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn count_again(&self, of: Vec<ToldMany>, many: i64, now: Timestamp) -> Result<()> {
        self.run(move |t| {
            for one in of {
                t.prepare_cached(
                    "UPDATE deliveries SET told_many = ?3, told_many_at = ?4
                     WHERE incident_id = ?1 AND destination = ?2 AND status IS NULL",
                )?
                .execute(params![
                    one.incident,
                    one.destination,
                    many,
                    now.as_millisecond()
                ])?;
            }
            Ok(())
        })
        .await
    }

    async fn only_for(&self, each: Vec<(i64, Vec<String>)>) -> Result<()> {
        self.run(move |t| {
            let others = "destination NOT IN (SELECT value FROM json_each(?2))";
            for (id, destinations) in each {
                withdraw(t, id, others, &to_json(&destinations)?)?;
            }
            Ok(())
        })
        .await
    }

    async fn close_quiet(&self, source: &str, before: Timestamp, now: Timestamp) -> Result<usize> {
        let source = source.to_owned();
        self.run(move |t| {
            let now = now.as_millisecond();
            let closed = t
                .prepare_cached(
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

    async fn close_left(&self, before: Timestamp, now: Timestamp) -> Result<usize> {
        self.run(move |t| {
            // From the copies, which are few, and never through all the incidents.
            let left = t
                .prepare_cached(
                    "SELECT DISTINCT i.id, i.source
                     FROM copies c CROSS JOIN incidents i ON i.id = c.incident_id
                     WHERE NOT c.failing AND c.at <= ?1 AND i.status = 'open'
                       AND NOT EXISTS (SELECT 1 FROM copies
                                       WHERE incident_id = i.id AND failing AND at > ?1)",
                )?
                .query_map(params![before.as_millisecond()], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<std::result::Result<Vec<(i64, String)>, _>>()?;
            for (id, source) in &left {
                let now = now.as_millisecond();
                Place { source, now }.close(t, *id)?;
            }
            Ok(left.len())
        })
        .await
    }

    async fn set_apart(
        &self,
        source: &str,
        keys: Vec<String>,
        now: Timestamp,
    ) -> Result<Vec<Report>> {
        let source = source.to_owned();
        self.run(move |t| {
            let at = Place {
                source: &source,
                now: now.as_millisecond(),
            };
            let mut found = Vec::new();
            for key in &keys {
                found.extend(at.had_no_name(t, key)?);
            }
            Ok(found)
        })
        .await
    }

    async fn reports(&self) -> Result<Vec<Report>> {
        self.run(|t| {
            let mut statement = t.prepare_cached(
                "SELECT c.incident_id, i.source, c.copy, c.said
                 FROM copies c JOIN incidents i ON i.id = c.incident_id
                 WHERE c.said IS NOT NULL",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(Report {
                    incident: row.get(0)?,
                    source: row.get(1)?,
                    copy: row.get(2)?,
                    details: json::<Said>(row, "said")?.details,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn send_reports(&self, all: Vec<(Report, Vec<String>)>) -> Result<()> {
        self.run(move |t| {
            for (report, destinations) in all {
                let which = params![report.incident, report.copy];
                let said = t
                    .prepare_cached(
                        "SELECT said FROM copies
                         WHERE incident_id = ?1 AND copy = ?2 AND said IS NOT NULL",
                    )?
                    .query_row(which, |row| json::<Said>(row, "said"))
                    .optional()?;
                // It may have said something else since, and that has its own.
                let Some(mut said) = said.filter(|said| said.details == report.details) else {
                    continue;
                };
                said.destinations = destinations;
                t.prepare_cached(
                    "UPDATE copies SET said = ?3 WHERE incident_id = ?1 AND copy = ?2",
                )?
                .execute(params![
                    report.incident,
                    report.copy,
                    to_json(&said)?
                ])?;
            }
            Ok(())
        })
        .await
    }

    async fn copies(&self, id: i64) -> Result<Vec<CopyState>> {
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT copy, failing, at FROM copies WHERE incident_id = ?1
                 ORDER BY failing DESC, copy",
            )?;
            let rows = statement.query_map(params![id], |row| {
                Ok(CopyState {
                    name: row.get(0)?,
                    failing: row.get(1)?,
                    at: time(row.get(2)?)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn act(
        &self,
        destination: Option<&str>,
        target: Target,
        action: Action,
        who: &str,
        now: Timestamp,
    ) -> Result<bool> {
        let (destination, who) = (destination.map(str::to_owned), who.to_owned());
        self.run(move |t| {
            let ids = match target {
                Target::Incident(id) => vec![id],
                // Not the ones that nobody has seen yet.
                Target::Group(id) => t
                    .prepare_cached(
                        "SELECT incident_id FROM deliveries
                         WHERE shared_id = ?1 AND status IS NOT NULL",
                    )?
                    .query_map(params![id], |row| row.get(0))?
                    .collect::<std::result::Result<Vec<i64>, _>>()?,
            };
            let mut done = false;
            for id in ids {
                done |= act(t, destination.as_deref(), id, action, &who, now)?;
            }
            Ok(done)
        })
        .await
    }

    async fn wake(&self, now: Timestamp) -> Result<usize> {
        self.run(move |t| {
            let now = now.as_millisecond();
            let open = t
                .prepare_cached("SELECT id FROM known_incidents WHERE silenced_until <= ?1")?
                .query_map(params![now], |row| row.get(0))?
                .collect::<std::result::Result<Vec<i64>, _>>()?;
            for &id in &open {
                record(t, id, ChangeKind::SilenceEnded, now, None)?;
                t.prepare_cached("UPDATE incidents SET revision = revision + 1 WHERE id = ?1")?
                    .execute(params![id])?;
                tell_as_new(t, id, None, now)?;
            }
            let ended = t
                .prepare_cached("DELETE FROM silences WHERE until <= ?1")?
                .execute(params![now])?;
            for id in open {
                is_back(t, id)?;
            }
            Ok(ended)
        })
        .await
    }

    async fn retain_allowed(&self, sources: Vec<(String, Vec<String>)>) -> Result<u64> {
        self.run(move |t| {
            let mut removed = 0;
            let mut smaller = Vec::new();
            for (source, allowed) in sources {
                // One that is over stays too if it has its own message, as nothing tells of it.
                let mut left_out = t.prepare_cached(
                    "DELETE FROM deliveries
                     WHERE destination NOT IN (SELECT value FROM json_each(?2))
                       AND EXISTS (
                           SELECT 1 FROM incidents i
                           WHERE i.id = incident_id AND i.source = ?1
                             AND (i.status <> 'resolved' OR i.revision > deliveries.revision
                                  OR deliveries.tell_at IS NOT NULL
                                  OR deliveries.shared_id IS NOT NULL))
                     RETURNING shared_id",
                )?;
                let shared = left_out
                    .query_map(params![source, to_json(&allowed)?], |row| row.get(0))?
                    .collect::<std::result::Result<Vec<Option<i64>>, _>>()?;
                removed += shared.len();
                smaller.extend(shared.into_iter().flatten());
            }
            if removed > 0 {
                shrink(t, &smaller)?;
            }
            Ok(removed as u64)
        })
        .await
    }

    async fn next_pending(
        &self,
        destination: &str,
        grouping: Arc<Grouping>,
        now: Timestamp,
    ) -> Result<Option<Next>> {
        let destination = destination.to_owned();
        self.run(move |t| {
            let expects = hold(t, &destination, &grouping, now.as_millisecond())?;
            // At once, or what comes in between would not share.
            share(t, &destination, &grouping, now)?;
            if expects {
                // The server may be now in a message that failed, and nothing waits for it.
                hold(t, &destination, &grouping, now.as_millisecond())?;
                share(t, &destination, &grouping, now)?;
            }
            let next = t.prepare_cached(
                "SELECT i.*, d.attempts, d.revision AS told_revision, d.status AS told_status, d.severity AS told_severity, d.again AS told_again,
                            d.refs, d.heard, d.knows, d.tell_at, ifnull(d.late_at <= ?2 AND i.silenced_by IS NULL, 0) AS due, d.continued, d.back_as,
                            (SELECT count(*) FROM changes WHERE incident_id = i.id AND kind = 'silenced') AS silences, d.shared_id
                     FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
                         LEFT JOIN shared_messages s ON s.id = d.shared_id
                     WHERE d.destination = ?1 AND (d.revision < i.revision
                           -- What was left for later waits for a silence to end.
                           OR d.late_at <= ?2 AND i.silenced_by IS NULL)
                       AND d.next_attempt_at <= ?2
                       AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
                       AND (s.id IS NULL OR s.not_before <= ?2)
                       -- A message is tried again as a whole.
                       AND NOT EXISTS (
                           SELECT 1 FROM known_deliveries o JOIN known_incidents k ON k.id = o.incident_id
                           WHERE o.shared_id = d.shared_id
                             AND (o.revision < k.revision OR o.late_at <= ?2 AND k.silenced_by IS NULL)
                             AND o.next_attempt_at > ?2
                             AND (o.status IS NOT NULL OR k.silenced_by IS NULL))
                     -- What is new goes before how the last time went on.
                     ORDER BY d.continued AND d.status IS 'resolved',
                              i.severity = 'critical' DESC, i.severity = 'warning' DESC, i.id
                     LIMIT 1",
            )?
            .query_row(params![destination, now.as_millisecond()],
                    |row| Ok((pending(row)?, row.get::<_, Option<i64>>("shared_id")?)))
                .optional()?;
            let mut next = match next {
                None => return Ok(None),
                Some((one, None)) => Next::One(Box::new(one)),
                Some((_, Some(id))) => Next::Group(group(t, id, now)?),
            };
            let members = match &mut next {
                Next::One(one) => std::slice::from_mut(&mut **one),
                Next::Group(group) => &mut group.members,
            };
            // Only for those that need it, as it reads all their changes.
            for member in members {
                let incident = &member.incident;
                let rules = grouping.get(&incident.nature);
                if incident.status == Status::Resolved
                    && member.told.is_none()
                    && rules.is_some_and(|rules| rules.skip_brief)
                {
                    member.worst = worst(t, incident)?;
                }
                if incident.status == Status::Resolved
                    && rules.is_some_and(|rules| rules.skip_brief)
                {
                    member.heard_before = heard_before(t, &destination, incident)?;
                }
                if incident.status == Status::Open
                    && incident.acknowledged_by.is_none()
                    && incident.silenced.is_none()
                    && rules.is_some_and(|rules| rules.reminds(incident.severity))
                {
                    member.since = since(t, incident)?;
                }
            }
            Ok(Some(next))
        })
        .await
    }

    async fn next_attempt(&self, destination: &str) -> Result<Option<Timestamp>> {
        let destination = destination.to_owned();
        self.run(move |t| {
            let next: Option<i64> = t
                .prepare_cached(
                    "SELECT min(due) FROM (
                     SELECT max(max(d.next_attempt_at, ifnull(s.not_before, 0))) AS due
                     FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
                         LEFT JOIN shared_messages s ON s.id = d.shared_id
                     WHERE d.destination = ?1
                       -- Or what was left for later, and failed when it was time.
                       AND (d.revision < i.revision
                           OR d.next_attempt_at > d.late_at AND i.silenced_by IS NULL)
                       AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
                     -- What shares a message goes when the last of it can.
                     GROUP BY ifnull(d.shared_id, -d.incident_id)
                     UNION ALL
                     SELECT max(d.late_at, d.next_attempt_at, ifnull(s.not_before, 0), ifnull((
                         SELECT max(o.next_attempt_at)
                         FROM known_deliveries o JOIN known_incidents k ON k.id = o.incident_id
                         WHERE o.shared_id = d.shared_id
                           AND (o.revision < k.revision
                               OR o.next_attempt_at > o.late_at AND k.silenced_by IS NULL)
                           AND (o.status IS NOT NULL OR k.silenced_by IS NULL)), 0))
                     FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
                         LEFT JOIN shared_messages s ON s.id = d.shared_id
                     WHERE d.destination = ?1 AND d.late_at IS NOT NULL AND i.silenced_by IS NULL)",
                )?
                .query_row(params![destination], |row| row.get(0))?;
            Ok(next.and_then(|at| Timestamp::from_millisecond(at).ok()))
        })
        .await
    }

    async fn delivered(
        &self,
        destination: &str,
        pending: &Pending,
        refs: Vec<String>,
    ) -> Result<()> {
        let (destination, pending) = (destination.to_owned(), pending.clone());
        self.run(move |t| told(t, &destination, &pending, &refs, None))
            .await
    }

    async fn group_delivered(
        &self,
        destination: &str,
        group: PendingGroup,
        refs: Vec<String>,
        not_before: Timestamp,
    ) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            // Cleanup may have deleted it while the message was on its way. It comes
            // back only for its end, if an incident is still there: with these times,
            // nothing else joins it.
            let ids: Vec<i64> = group.members.iter().map(|m| m.incident.id).collect();
            let alive: bool = t.prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM incidents WHERE id IN (SELECT value FROM json_each(?1)))",
            )?
            .query_row(params![to_json(&ids)?],
                |row| row.get(0))?;
            if !alive {
                t.prepare_cached(
                    "DELETE FROM shared_messages WHERE id = ?1
                         AND NOT EXISTS (SELECT 1 FROM deliveries WHERE shared_id = ?1)",
                )?
                .execute(params![group.id])?;
                let still_there: bool = t.prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM shared_messages WHERE id = ?1)",
                )?
                .query_row(params![group.id],
                    |row| row.get(0))?;
                if !still_there {
                    return Ok(());
                }
            }
            t.prepare_cached(
                "INSERT INTO shared_messages
                     (id, destination, nature, key, created_at, joined_at, not_before, again)
                 VALUES (?1, ?2, ?3, '', ?5, ?5, 0, ?4) ON CONFLICT DO NOTHING",
            )?
            .execute(params![
                    group.id,
                    destination,
                    group.nature.as_str(),
                    group.again,
                    Timestamp::MIN.as_millisecond(),
                ])?;
            for member in &group.members {
                told(t, &destination, member, &[], Some(group.id))?;
            }
            // Nothing joins one that was left out: it would not wait for others. One that has
            // something for later, such as an end once it is calm, was not.
            let mut members = group.members.iter();
            let left_out = refs.is_empty()
                && members.all(|member| {
                    member.incident.status == Status::Resolved && member.tell_at.is_none()
                });
            let critical = group.members.iter().any(|member| {
                let incident = &member.incident;
                incident.severity == Severity::Critical && incident.silenced.is_none()
            });
            t.prepare_cached(
                "UPDATE shared_messages SET refs = ?2, again = again - ?3,
                        key = iif(NOT sent AND ?6, '', key), sent = 1,
                        -- There is no message to change too often.
                        not_before = iif(NOT sent AND ?6, 0, ?4), tried_early = 0, grown = ?5,
                        put_off_until = NULL,
                        critical_from = iif(?7 IS NOT NULL AND (?8 OR critical_from > 0),
                                            ?7, critical_from)
                 WHERE id = ?1",
            )?
            .execute(params![
                    group.id,
                    to_json(&refs)?,
                    group.again,
                    not_before.as_millisecond(),
                    group.grown,
                    left_out,
                    group.sounded.map(|at| at.as_millisecond() + BETWEEN_CRITICAL.as_millis() as i64),
                    critical,
                ])?;
            Ok(())
        })
        .await
    }

    async fn failed(
        &self,
        destination: &str,
        incidents: Vec<(i64, Severity)>,
        error: String,
        next: Timestamp,
    ) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            for (incident, severity) in incidents {
                t.prepare_cached(
                    "UPDATE deliveries SET attempts = attempts + 1, last_error = ?3,
                            next_attempt_at = ?4,
                            failed_as = ?5
                     WHERE incident_id = ?1 AND destination = ?2",
                )?
                .execute(params![
                    incident,
                    destination,
                    error,
                    next.as_millisecond(),
                    severity.as_str()
                ])?;
            }
            Ok(())
        })
        .await
    }

    async fn retry_now(&self, destination: &str) -> Result<()> {
        let destination = destination.to_owned();
        self.run(move |t| {
            t.prepare_cached(
                "UPDATE deliveries SET attempts = 0, next_attempt_at = 0
                 WHERE destination = ?1",
            )?
            .execute(params![destination])?;
            t.prepare_cached("UPDATE shared_messages SET tried_early = 0 WHERE destination = ?1")?
                .execute(params![destination])?;
            Ok(())
        })
        .await
    }

    async fn page(&self, open: bool, filter: Filter, page: Page) -> Result<Vec<Incident>> {
        self.run(move |t| matching(t, open, &filter, page, INCIDENT_COLUMNS, incident))
            .await
    }

    async fn selection(&self, filter: Filter, limit: u32) -> Result<Vec<i64>> {
        let page = Page::first(limit);
        self.run(move |t| matching(t, true, &filter, page, "id", |row| row.get(0)))
            .await
    }

    async fn act_many(
        &self,
        ids: Vec<i64>,
        action: Action,
        who: String,
        now: Timestamp,
    ) -> Result<usize> {
        self.run(move |t| {
            // Check eligibility in the same transaction, including changes since selection.
            let (ack, muted) = match action {
                Action::Acknowledge => (Some(false), None),
                Action::Release => (Some(true), None),
                Action::Silence(_) => (None, Some(false)),
                Action::Unsilence => (None, Some(true)),
            };
            let eligible = t
                .prepare_cached(
                    "SELECT id FROM known_incidents
                     WHERE status = 'open' AND id IN (SELECT value FROM json_each(?1))
                       AND (?2 IS NULL OR (acknowledged_by IS NOT NULL) = ?2)
                       AND (?3 IS NULL OR (silenced_by IS NOT NULL) = ?3)",
                )?
                .query_map(params![to_json(&ids)?, ack, muted], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<i64>>>()?;
            for &id in &eligible {
                act(t, None, id, action, &who, now)?;
            }
            Ok(eligible.len())
        })
        .await
    }

    async fn alert_tallies(&self) -> Result<Vec<AlertTally>> {
        self.run(|t| {
            let mut statement = t.prepare_cached(
                "SELECT status, nature, severity, source,
                        acknowledged_by IS NOT NULL AS acknowledged,
                        silenced_by IS NOT NULL AS silenced,
                        servers, software, apps, count(*) AS count
                 FROM alert_filters
                 GROUP BY status, nature, severity, source, acknowledged, silenced, servers, software, apps",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(AlertTally {
                    tally: tally(row)?,
                    server: json(row, "servers")?,
                    software: json(row, "software")?,
                    app: json(row, "apps")?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn tallies(&self) -> Result<Vec<Tally>> {
        self.run(|t| {
            let mut statement = t.prepare_cached(
                "SELECT status, nature, severity, source,
                        acknowledged_by IS NOT NULL AS acknowledged,
                        silenced_by IS NOT NULL AS silenced,
                        count(*) AS count
                 FROM known_incidents
                 GROUP BY status, nature, severity, source, acknowledged, silenced",
            )?;
            let rows = statement.query_map([], tally)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn incident(&self, id: i64) -> Result<Option<Incident>> {
        self.run(move |t| {
            Ok(
                t.prepare_cached("SELECT * FROM known_incidents WHERE id = ?1")?
                    .query_row(params![id], incident)
                    .optional()?,
            )
        })
        .await
    }

    async fn related(&self, id: i64) -> Result<Related> {
        self.run(move |t| {
            // Attacks have an address, and nothing else does.
            Ok(Related {
                same: relatives(
                    t,
                    "SELECT o.incident_id, o.kind, o.value
                     FROM subjects m JOIN subjects o ON o.kind = m.kind AND o.value = m.value
                     WHERE m.incident_id = ?1 AND CASE
                         WHEN EXISTS (SELECT 1 FROM subjects
                                      WHERE incident_id = ?1 AND kind = 'address')
                         THEN m.kind = 'address'
                         ELSE m.kind <> 'server' AND NOT EXISTS (
                             SELECT 1 FROM subjects
                             WHERE incident_id = o.incident_id AND kind = 'address') END",
                    params![id],
                )?,
                nearby: relatives(
                    t,
                    // What only happened, and has no end, was when it was first told.
                    "SELECT o.incident_id, o.kind, o.value
                     FROM subjects m JOIN subjects o ON o.kind = m.kind AND o.value = m.value
                         JOIN incidents mine ON mine.id = m.incident_id
                         JOIN incidents other ON other.id = o.incident_id
                     WHERE m.incident_id = ?1 AND m.kind = 'server'
                       AND (mine.status = 'open'
                            OR other.first_seen <= coalesce(mine.resolved_at, mine.first_seen) + ?2)
                       AND (other.status = 'open'
                            OR coalesce(other.resolved_at, other.first_seen) >= mine.first_seen - ?2)
                       AND NOT EXISTS (
                           SELECT 1 FROM subjects WHERE kind = 'address'
                               AND incident_id IN (m.incident_id, o.incident_id))
                       -- Those are in the other list.
                       AND NOT EXISTS (
                           SELECT 1 FROM subjects a JOIN subjects b
                               ON b.kind = a.kind AND b.value = a.value
                           WHERE a.incident_id = m.incident_id AND a.kind <> 'server'
                             AND b.incident_id = o.incident_id)",
                    params![id, NEARBY],
                )?,
            })
        })
        .await
    }

    async fn changes(&self, id: i64) -> Result<Vec<Change>> {
        self.run(move |t| {
            let mut statement =
                t.prepare_cached("SELECT * FROM changes WHERE incident_id = ?1 ORDER BY id")?;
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

    async fn spans(&self, from: Timestamp, filter: Filter, limit: u32) -> Result<Vec<Span>> {
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT id, source, service, title, status, nature, severity, count,
                        first_seen, resolved_at, resolved_at > last_seen AS quiet
                 FROM alert_filters
                 WHERE (status = 'open' OR coalesce(resolved_at, first_seen) >= ?1)
                   AND (?2 IS NULL OR nature = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                   AND (?4 IS NULL OR source = ?4)
                   AND (?5 IS NULL OR status = ?5)
                   AND (?8 IS NULL OR (acknowledged_by IS NOT NULL) = ?8)
                   AND (?9 IS NULL OR (silenced_by IS NOT NULL) = ?9)
                   AND source NOT IN (SELECT value FROM json_each(?7))
                   AND (?10 IS NULL OR ?10 IN (SELECT value FROM json_each(servers)))
                   AND (?11 IS NULL OR ?11 IN (SELECT value FROM json_each(software)))
                   AND (?12 IS NULL OR ?12 IN (SELECT value FROM json_each(apps)))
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
                    limit,
                    to_json(&filter.except)?,
                    filter.acknowledged,
                    filter.silenced,
                    filter.server,
                    filter.software,
                    filter.app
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

    async fn since(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>> {
        self.run(move |t| {
            // It was last seen after it was first seen, and that has an index.
            let mut statement = t.prepare_cached(
                "SELECT * FROM known_incidents
                 WHERE last_seen >= ?1 AND first_seen >= ?1
                   AND source IN (SELECT value FROM json_each(?2))
                 ORDER BY first_seen DESC, id DESC",
            )?;
            let rows = statement
                .query_map(params![from.as_millisecond(), to_json(&sources)?], incident)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn told_before(
        &self,
        sources: Vec<String>,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<Incident>> {
        self.run(move |t| {
            let before = before.unwrap_or(i64::MAX);
            // Each source apart, as one with few of them would go through those of others.
            let mut ids = Vec::new();
            let mut statement = t.prepare_cached(LAST_OF_SOURCE)?;
            for source in &sources {
                let some = statement.query_map(params![before, source, limit], |row| row.get(0))?;
                ids.extend(some.collect::<std::result::Result<Vec<i64>, _>>()?);
            }
            ids.sort_unstable_by_key(|id| Reverse(*id));
            ids.truncate(limit as usize);
            let mut statement = t.prepare_cached(
                "SELECT * FROM known_incidents
                 WHERE id IN (SELECT value FROM json_each(?1)) ORDER BY id DESC",
            )?;
            let rows = statement.query_map([to_json(&ids)?], incident)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn current(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>> {
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT * FROM known_incidents
                 WHERE (status = 'open' OR last_seen >= ?1)
                   AND source IN (SELECT value FROM json_each(?2))
                 ORDER BY first_seen DESC, id DESC",
            )?;
            let rows = statement
                .query_map(params![from.as_millisecond(), to_json(&sources)?], incident)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn heard(&self, sources: Vec<String>, from: Timestamp) -> Result<Vec<Incident>> {
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT * FROM known_incidents
                 WHERE last_seen >= ?1
                   AND source IN (SELECT value FROM json_each(?2))
                 ORDER BY first_seen DESC, id DESC",
            )?;
            let rows = statement
                .query_map(params![from.as_millisecond(), to_json(&sources)?], incident)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn stuck(&self, destination: &str) -> Result<bool> {
        let destination = destination.to_owned();
        self.run(move |t| {
            Ok(t.prepare_cached(
                "SELECT EXISTS (
                     SELECT 1 FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
                     WHERE d.destination = ?1 AND d.attempts >= ?2
                       AND (d.revision < i.revision OR d.late_at IS NOT NULL AND i.silenced_by IS NULL)
                       AND (d.status IS NOT NULL OR i.silenced_by IS NULL))",
            )?
            .query_row(params![destination, MANY_ATTEMPTS],
                |row| row.get(0))?)
        })
        .await
    }

    async fn health(&self, destination: &str) -> Result<Health> {
        let destination = destination.to_owned();
        self.run(move |t| {
            let health = t
                .prepare_cached(
                    "SELECT count(*), max(d.last_error)
                 FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
                 WHERE d.destination = ?1
                   -- That is on purpose.
                   AND d.held_until IS NULL
                   -- Or what was left for later, and failed when it was time.
                   AND (d.revision < i.revision
                       OR d.attempts > 0 AND d.late_at IS NOT NULL AND i.silenced_by IS NULL)
                   AND (d.status IS NOT NULL OR i.silenced_by IS NULL)",
                )?
                .query_row(params![destination], |row| {
                    Ok(Health {
                        waiting: row.get(0)?,
                        last_error: row.get(1)?,
                    })
                })?;
            Ok(health)
        })
        .await
    }

    async fn last_event(&self, source: &str) -> Result<Option<Timestamp>> {
        let source = source.to_owned();
        self.run(move |t| {
            let last: Option<i64> = t
                .prepare_cached("SELECT last_event_at FROM source_activity WHERE source = ?1")?
                .query_row(params![source], |row| row.get(0))
                .optional()?;
            Ok(last.and_then(|at| Timestamp::from_millisecond(at).ok()))
        })
        .await
    }

    async fn prune(&self, before: Timestamp) -> Result<usize> {
        self.run(move |t| delete_ended(t, before, false)).await
    }

    async fn give_up(&self, before: Timestamp) -> Result<usize> {
        self.run(move |t| delete_ended(t, before, true)).await
    }

    async fn keep_checks(&self, source: &str, sites: Vec<Reading>, now: Timestamp) -> Result<()> {
        let source = source.to_owned();
        self.run(move |t| {
            for reading in &sites {
                keep_site(t, &source, reading, now)?;
            }
            Ok(())
        })
        .await
    }

    async fn sites(&self) -> Result<Vec<Seen>> {
        self.run(move |t| {
            let mut statement = t.prepare_cached("SELECT * FROM sites ORDER BY site, source")?;
            let rows = statement.query_map([], seen)?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn site_parts(
        &self,
        site: Option<String>,
        from: Timestamp,
        hours: u32,
        count: usize,
    ) -> Result<Parts> {
        self.run(move |t| {
            let from = checks::hour(from.as_millisecond());
            let size = i64::from(hours.max(1)) * HOUR;
            let to = from + size * i64::try_from(count).unwrap_or(i64::MAX / size);
            let mut parts = Parts::default();
            // By website first, which is how they are kept.
            let mut statement = t.prepare_cached(
                "SELECT s.site, (h.hour - ?2) / ?3, sum(h.known), sum(h.up)
                 FROM (SELECT DISTINCT site FROM sites WHERE ?1 IS NULL OR site = ?1) s
                 CROSS JOIN site_hours h ON h.site = s.site AND h.hour >= ?2 AND h.hour < ?4
                 GROUP BY 1, 2",
            )?;
            let mut rows = statement.query(params![site, from, size, to])?;
            while let Some(row) = rows.next()? {
                let minutes = Minutes {
                    known: row.get(2)?,
                    up: row.get(3)?,
                };
                parts
                    .minutes
                    .insert((row.get(0)?, row.get::<_, u32>(1)? as usize), minutes);
            }
            let mut statement = t.prepare_cached(
                "SELECT s.site, h.source, (h.hour - ?2) / ?3,
                        sum(h.checks), sum(h.ok), sum(h.took), max(h.slowest)
                 FROM (SELECT DISTINCT site FROM sites WHERE ?1 IS NULL OR site = ?1) s
                 CROSS JOIN check_hours h ON h.site = s.site AND h.hour >= ?2 AND h.hour < ?4
                 GROUP BY 1, 2, 3",
            )?;
            let mut rows = statement.query(params![site, from, size, to])?;
            while let Some(row) = rows.next()? {
                let totals = Totals {
                    checks: row.get(3)?,
                    ok: row.get(4)?,
                    took: row.get(5)?,
                    slowest: row.get(6)?,
                };
                let which = (row.get(0)?, row.get(1)?, row.get::<_, u32>(2)? as usize);
                parts.checks.insert(which, totals);
            }
            Ok(parts)
        })
        .await
    }

    async fn failures(&self, site: &str, sources: &[String], limit: u32) -> Result<Vec<Failure>> {
        let site = site.to_owned();
        let sources = to_json(&sources)?;
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT at, source, copy, why FROM checks WHERE site = ?1 AND NOT ok
                     AND source IN (SELECT value FROM json_each(?2))
                 ORDER BY at DESC, source LIMIT ?3",
            )?;
            let rows = statement.query_map(params![site, sources, limit], |row| {
                Ok(Failure {
                    at: exact(row.get(0)?)?,
                    source: row.get(1)?,
                    copy: row.get(2)?,
                    why: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn last_checks(&self, source: &str) -> Result<Vec<(String, String, Timestamp)>> {
        let source = source.to_owned();
        self.run(move |t| {
            let mut statement = t.prepare_cached(
                "SELECT site, copy, coalesce((SELECT since FROM missing_checks
                                              WHERE site = c.site AND source = ?1 AND copy = c.copy),
                                             max(at))
                 FROM checks c WHERE source = ?1 GROUP BY site, copy",
            )?;
            let rows = statement.query_map(params![source], |row| {
                Ok((row.get(0)?, row.get(1)?, exact(row.get(2)?)?))
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
        .await
    }

    async fn prune_checks(&self, before: Timestamp, now: Timestamp) -> Result<()> {
        self.run(move |t| {
            // More than what is taken, so that no hour is counted again with only a part of
            // the checks that say how it was: those just before it, and of a copy that has
            // few of them, for as long as they are looked for.
            let from = whole_from(now);
            t.prepare_cached("DELETE FROM checks WHERE at < ?1")?
                .execute(params![(from - KEPT.as_millis() as i64) * 1_000])?;
            t.prepare_cached(
                "DELETE FROM checks AS old WHERE at < ?1 AND EXISTS (
                     SELECT 1 FROM checks
                     WHERE site = old.site AND source = old.source AND copy = old.copy
                         AND at > old.at AND at < old.at + ?2
                     LIMIT 1 OFFSET 1)",
            )?
            .execute(params![
                (from - checks::BEFORE) * 1_000,
                checks::BEFORE * 1_000
            ])?;
            t.prepare_cached("DELETE FROM missing_checks WHERE since < ?1")?
                .execute(params![(from - KEPT.as_millis() as i64) * 1_000])?;
            let before = before.as_millisecond();
            t.prepare_cached("DELETE FROM check_hours WHERE hour < ?1")?
                .execute(params![before])?;
            t.prepare_cached("DELETE FROM site_hours WHERE hour < ?1")?
                .execute(params![before])?;
            t.prepare_cached("DELETE FROM sites WHERE read_at < ?1")?
                .execute(params![before])?;
            Ok(())
        })
        .await
    }

    async fn channel_state(&self, destination: &str, key: &str) -> Result<Option<String>> {
        let (destination, key) = (destination.to_owned(), key.to_owned());
        self.run(move |t| {
            Ok(t.prepare_cached(
                "SELECT value FROM channel_state
                 WHERE destination = ?1 AND key = ?2",
            )?
            .query_row(params![destination, key], |row| row.get(0))
            .optional()?)
        })
        .await
    }

    async fn set_channel_state(
        &self,
        destination: &str,
        key: &str,
        value: Option<String>,
    ) -> Result<()> {
        let (destination, key) = (destination.to_owned(), key.to_owned());
        self.run(move |t| {
            match value {
                Some(value) => t
                    .prepare_cached(
                        "INSERT INTO channel_state (destination, key, value)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT DO UPDATE SET value = excluded.value",
                    )?
                    .execute(params![destination, key, value])?,
                None => t
                    .prepare_cached(
                        "DELETE FROM channel_state WHERE destination = ?1 AND key = ?2",
                    )?
                    .execute(params![destination, key])?,
            };
            Ok(())
        })
        .await
    }
}

/// What somebody does about one incident. False if the destination does not have it
/// open.
fn act(
    t: &Transaction<'_>,
    destination: Option<&str>,
    id: i64,
    action: Action,
    who: &str,
    now: Timestamp,
) -> Result<bool> {
    let source: Option<String> = t.prepare_cached(
        "SELECT source FROM incidents i WHERE id = ?1 AND status = 'open' AND (?2 IS NULL OR EXISTS (
                 SELECT 1 FROM deliveries WHERE incident_id = ?1 AND destination = ?2))",
    )?
    .query_row(params![id, destination],
            |row| row.get(0))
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
            acknowledge(t, id, who)?;
        }
        Action::Silence(seconds) => {
            let until = seconds
                .and_then(|s| now.checked_add(SignedDuration::from_secs(s)).ok())
                .map(Timestamp::as_millisecond);
            silence(t, id, until, who)?;
            // They will hear of it when the silence ends, or if it gets worse than what is
            // silenced, however bad it was before. So the severity they were told is at most
            // the one that is silenced: any is more than info, and only critical is more
            // than warning. One that was not told has none. The same if it failed.
            t.prepare_cached(
                "UPDATE deliveries SET knows = 0, heard = NULL,
                        severity = CASE
                            WHEN i.severity = 'info' AND deliveries.severity IS NOT NULL
                                OR deliveries.severity = 'critical' THEN i.severity
                            ELSE deliveries.severity END,
                        failed_as = CASE
                            WHEN i.severity = 'info' AND deliveries.failed_as IS NOT NULL
                                OR deliveries.failed_as = 'critical' THEN i.severity
                            ELSE deliveries.failed_as END
                 FROM incidents i WHERE i.id = ?1 AND deliveries.incident_id = i.id",
            )?
            .execute(params![id])?;
        }
        Action::Unsilence => {
            t.prepare_cached(
                "DELETE FROM silences WHERE (source, key) IN (
                     SELECT source, key FROM incidents WHERE id = ?1)",
            )?
            .execute(params![id])?;
            is_back(t, id)?;
        }
    }
    t.prepare_cached("UPDATE incidents SET revision = revision + 1 WHERE id = ?1")?
        .execute(params![id])?;
    // Whoever pressed a button is looking at the message.
    t.prepare_cached(
        "UPDATE shared_messages SET not_before = 0
         WHERE sent AND id IN (SELECT shared_id FROM deliveries WHERE incident_id = ?1)",
    )?
    .execute(params![id])?;
    at.revive(t, id)?;
    Ok(true)
}

/// With the names of now, and whether they are others.
fn rename_said(known: &Known, said: &mut Said) -> bool {
    let (servers, about): (Vec<_>, Vec<_>) = said
        .details
        .about
        .iter()
        .cloned()
        .partition(|subject| subject.kind == SubjectKind::Server);
    let hosts = servers.into_iter().map(|Subject { value, .. }| {
        let its = said.hosts.get(&value).cloned();
        let its = its.unwrap_or_else(|| [value.clone()].into());
        (value, its)
    });
    let hosts: Hosts = hosts.collect();
    let (mut about, hosts) = known.settle_again(about, &hosts);
    about.sort();
    let mut before = said.details.about.clone();
    before.sort();
    if about == before && hosts == said.hosts {
        return false;
    }
    said.details.about = about;
    said.hosts = hosts;
    true
}

/// What was reported, and where that goes by the configuration of now.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Said {
    details: Details,
    hosts: Hosts,
    destinations: Vec<String>,
}

struct Place<'a> {
    source: &'a str,
    now: i64,
}

impl Place<'_> {
    /// Opens the incident, or updates the one there is. It `is_new` if somebody reports it now,
    /// and not if it is what is left once another one says that it ended.
    #[hotpath::measure]
    fn report(&self, t: &Transaction<'_>, status: Status, said: &Said, is_new: bool) -> Result<()> {
        let Said {
            details,
            hosts,
            destinations,
        } = said;
        let (labels, links) = (to_json(&details.labels)?, to_json(&details.links)?);
        let before: Option<String> = t
            .prepare_cached(
                "SELECT severity FROM incidents WHERE source = ?1 AND key = ?2 AND status = ?3
                     AND status IN ('open', 'notice')",
            )?
            .query_row(params![self.source, details.key, status.as_str()], |row| {
                row.get(0)
            })
            .optional()?;
        // It ended a moment ago, and here it is again.
        let run: Option<(i64, i64, i64)> = if before.is_none() && status == Status::Open {
            t.prepare_cached(
                "SELECT episode, ifnull(recurring_since, first_seen), id FROM incidents
                 WHERE source = ?1 AND key = ?2 AND status = 'resolved' AND resolved_at >= ?3
                 ORDER BY id DESC LIMIT 1",
            )?
            .query_row(
                params![self.source, details.key, self.now - CALM.as_millis() as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
        } else {
            None
        };
        // Labels may change without anybody needing to know.
        let id: i64 = t
            .prepare_cached(
                "INSERT INTO incidents (source, key, status, nature, severity, title, summary,
                                    service, labels, links, first_seen, last_seen,
                                    episode, recurring_since)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, ?13)
             ON CONFLICT (source, key, status) WHERE status IN ('open', 'notice')
             DO UPDATE SET
                 count = count + ?14, last_seen = iif(?14, excluded.last_seen, last_seen),
                 labels = excluded.labels,
                 revision = revision + ((nature, severity, title, summary, links)
                     IS NOT (excluded.nature, excluded.severity, excluded.title,
                             excluded.summary, excluded.links)
                     OR service IS NOT excluded.service),
                 nature = excluded.nature, severity = excluded.severity, title = excluded.title,
                 summary = excluded.summary, service = excluded.service, links = excluded.links
             RETURNING id",
            )?
            .query_row(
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
                    run.map_or(1, |(episode, _, _)| episode + 1),
                    run.map(|(_, since, _)| since),
                    is_new,
                ],
                |row| row.get(0),
            )?;
        if let Some((_, _, last)) = run {
            t.prepare_cached("UPDATE incidents SET returned_as = ?2 WHERE id = ?1")?
                .execute(params![last, details.severity.as_str()])?;
        }
        let kind = match before {
            None => ChangeKind::Opened,
            Some(severity) if severity != details.severity.as_str() => ChangeKind::Severity,
            Some(_) => ChangeKind::Repeated,
        };
        if is_new || kind != ChangeKind::Repeated {
            self.record(t, id, kind, None)?;
        }
        self.is_now_about(t, id, &details.about, hosts)?;
        let mut added = 0;
        for destination in destinations {
            let new = t
                .prepare_cached(
                    "INSERT INTO deliveries (incident_id, destination, next_attempt_at)
                 VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                )?
                .execute(params![id, destination, self.now])?;
            if new > 0 {
                let mut back = t.prepare_cached(
                    "DELETE FROM withdrawn WHERE incident_id = ?1 AND destination = ?2",
                )?;
                back.execute(params![id, destination])?;
            }
            added += new;
        }
        if added > 0 || kind == ChangeKind::Severity {
            is_back(t, id)?;
        }
        self.revive(t, id)
    }

    /// Nobody needs to know if this changes, but it may not go in the same message.
    fn is_now_about(
        &self,
        t: &Transaction<'_>,
        id: i64,
        about: &[Subject],
        hosts: &Hosts,
    ) -> Result<()> {
        let mut old = t
            .prepare_cached("SELECT kind, value FROM subjects WHERE incident_id = ?1")?
            .query_map(params![id], |row| {
                let (kind, value) = (required(row, "kind", parse)?, row.get("value")?);
                Ok(Subject { kind, value })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        old.sort();
        let mut new = about.to_vec();
        new.sort();
        new.dedup();
        if new == old {
            // It may be said now by who knows it.
            for subject in &new {
                t.prepare_cached(
                    "UPDATE subjects SET hosts = ?4
                     WHERE incident_id = ?1 AND kind = ?2 AND value = ?3 AND hosts IS NOT ?4",
                )?
                .execute(params![
                    id,
                    subject.kind.as_str(),
                    subject.value,
                    hosts_of(subject, hosts)?
                ])?;
            }
            return Ok(());
        }
        t.prepare_cached("DELETE FROM subjects WHERE incident_id = ?1")?
            .execute(params![id])?;
        is_about(t, id, &new, hosts)?;
        // What a message told stays in it.
        t.prepare_cached(
            "UPDATE deliveries SET moved = 1
             WHERE incident_id = ?1 AND shared_id IS NOT NULL AND status IS NULL",
        )?
        .execute(params![id])?;
        t.prepare_cached(
            "UPDATE shared_messages SET renamed = renamed | 2
             WHERE key <> ''
               AND id IN (SELECT shared_id FROM deliveries WHERE incident_id = ?1 AND moved)",
        )?
        .execute(params![id])?;
        Ok(())
    }

    /// Nobody said that it ended, so when it was last seen stays as it was.
    fn close(&self, t: &Transaction<'_>, id: i64) -> Result<()> {
        t.prepare_cached(
            "UPDATE incidents SET status = 'resolved', resolved_at = ?2, revision = revision + 1
             WHERE id = ?1",
        )?
        .execute(params![id, self.now])?;
        self.record(t, id, ChangeKind::Quiet, None)?;
        self.ended(t, id)
    }

    /// What was reported without a name, before anybody with one said something, is of one
    /// more copy. Before what is said now is written, or it would seem to be from now.
    fn had_no_name(&self, t: &Transaction<'_>, key: &str) -> Result<Option<Report>> {
        let known = t
            .prepare_cached(
                "SELECT * FROM incidents i WHERE source = ?1 AND key = ?2 AND status = 'open'
                   AND NOT EXISTS (SELECT 1 FROM copies WHERE incident_id = i.id)",
            )?
            .query_row(params![self.source, key], |row| {
                let details = Details {
                    key: key.to_owned(),
                    nature: required(row, "nature", parse)?,
                    severity: required(row, "severity", parse)?,
                    title: row.get("title")?,
                    summary: row.get("summary")?,
                    service: row.get("service")?,
                    labels: json(row, "labels")?,
                    links: json(row, "links")?,
                    about: Vec::new(),
                };
                Ok((
                    row.get::<_, i64>("id")?,
                    row.get::<_, i64>("last_seen")?,
                    details,
                ))
            })
            .optional()?;
        let Some((id, last_seen, mut details)) = known else {
            return Ok(None);
        };
        let mut all = Hosts::new();
        let mut subjects = t.prepare_cached("SELECT * FROM subjects WHERE incident_id = ?1")?;
        let mut rows = subjects.query(params![id])?;
        while let Some(row) = rows.next()? {
            let (kind, value) = (
                required(row, "kind", parse)?,
                row.get::<_, String>("value")?,
            );
            if row.get::<_, Option<String>>("hosts")?.is_some() {
                all.insert(value.clone(), json(row, "hosts")?);
            }
            details.about.push(Subject { kind, value });
        }
        let destinations = t
            .prepare_cached("SELECT destination FROM deliveries WHERE incident_id = ?1")?
            .query_map(params![id], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let said = Said {
            details,
            hosts: all,
            destinations,
        };
        t.prepare_cached(
            "INSERT INTO copies (incident_id, copy, failing, at, said) VALUES (?1, '', 1, ?2, ?3)",
        )?
        .execute(params![id, last_seen, to_json(&said)?])?;
        Ok(Some(Report {
            incident: id,
            source: self.source.to_owned(),
            copy: String::new(),
            details: said.details,
        }))
    }

    fn has_copies(&self, t: &Transaction<'_>, key: &str) -> Result<bool> {
        let mut statement = t.prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM incidents i JOIN copies c ON c.incident_id = i.id
                            WHERE i.source = ?1 AND i.key = ?2 AND i.status = 'open')",
        )?;
        Ok(statement.query_row(params![self.source, key], |row| row.get(0))?)
    }

    /// Keeps what a copy reports, if its incident is there. Empty is one without a name.
    fn is_reported_by(&self, t: &Transaction<'_>, copy: Option<&str>, said: &Said) -> Result<()> {
        t.prepare_cached(
            "INSERT INTO copies (incident_id, copy, failing, at, said)
             SELECT id, ?3, 1, ?4, ?5 FROM incidents
             WHERE source = ?1 AND key = ?2 AND status = 'open'
             ON CONFLICT DO UPDATE SET failing = 1, at = excluded.at, said = excluded.said",
        )?
        .execute(params![
            self.source,
            said.details.key,
            copy.unwrap_or_default(),
            self.now,
            to_json(said)?
        ])?;
        Ok(())
    }

    /// The worst that the copies still report, and the last one of those that are as bad.
    /// None if none of them does.
    fn worst(&self, t: &Transaction<'_>, key: &str) -> Result<Option<Said>> {
        let mut statement = t.prepare_cached(
            "SELECT c.said FROM copies c JOIN incidents i ON i.id = c.incident_id
             WHERE i.source = ?1 AND i.key = ?2 AND i.status = 'open'
               AND c.failing AND c.said IS NOT NULL
             ORDER BY c.at, c.copy",
        )?;
        let all =
            statement.query_map(params![self.source, key], |row| json::<Said>(row, "said"))?;
        let all = all.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(all.into_iter().max_by_key(|said| said.details.severity))
    }

    /// A copy that says less than another one does not change what is known, nor who hears of
    /// it: what is told is what the other one says, and it may not be for them.
    fn fires(&self, t: &Transaction<'_>, copy: Option<&str>, said: &Said) -> Result<()> {
        let key = &said.details.key;
        if copy.is_some() {
            self.had_no_name(t, key)?;
        } else if !self.has_copies(t, key)? {
            // Without names there is nothing to keep apart.
            return self.report(t, Status::Open, said, true);
        }
        self.is_reported_by(t, copy, said)?;
        let worst = self.worst(t, key)?;
        self.report(t, Status::Open, worst.as_ref().unwrap_or(said), true)?;
        if worst.is_none() {
            // It was not there until now.
            self.is_reported_by(t, copy, said)?;
        }
        Ok(())
    }

    /// Whether no other copy still reports it, now that this one says that it ended.
    fn is_over_for(&self, t: &Transaction<'_>, key: &str, copy: &str) -> Result<bool> {
        self.had_no_name(t, key)?;
        // It may say it again and again, and it is over since the first time. One that never
        // reported it may speak of another time, unless it did so before it had a name.
        t.prepare_cached(
            "INSERT INTO copies (incident_id, copy, failing, at)
             SELECT id, ?3, 0, ?4 FROM incidents i
             WHERE source = ?1 AND key = ?2 AND status = 'open'
               AND EXISTS (SELECT 1 FROM copies
                           WHERE incident_id = i.id AND (copy = ?3 OR copy = '' AND failing))
             ON CONFLICT DO UPDATE SET failing = 0, at = excluded.at, said = NULL
                 WHERE failing",
        )?
        .execute(params![self.source, key, copy, self.now])?;
        let others: bool = t
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM copies c JOIN incidents i ON i.id = c.incident_id
                                WHERE i.source = ?1 AND i.key = ?2 AND i.status = 'open'
                                  AND c.failing)",
            )?
            .query_row(params![self.source, key], |row| row.get(0))?;
        Ok(!others)
    }

    fn resolve(&self, t: &Transaction<'_>, key: &str) -> Result<()> {
        let id: Option<i64> = t
            .prepare_cached(
                "UPDATE incidents SET status = 'resolved', resolved_at = ?3, last_seen = ?3,
                        revision = revision + 1
                 WHERE source = ?1 AND key = ?2 AND status = 'open'
                 RETURNING id",
            )?
            .query_row(params![self.source, key, self.now], |row| row.get(0))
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

    /// Whoever was not told of it because of a silence does not hear of its end. One
    /// with messages was told before, and `told` brings back one that was on its way.
    fn ended(&self, t: &Transaction<'_>, id: i64) -> Result<()> {
        t.prepare_cached("DELETE FROM copies WHERE incident_id = ?1")?
            .execute(params![id])?;
        t.prepare_cached(
            "DELETE FROM deliveries WHERE incident_id = ?1 AND status IS NULL AND refs = '[]' AND EXISTS (
                 SELECT 1 FROM incidents i JOIN silences s ON s.source = i.source AND s.key = i.key
                 WHERE i.id = ?1
                   AND (s.severity = 'critical' OR i.severity = 'info' OR i.severity = s.severity))",
        )?
        .execute(params![id])?;
        t.prepare_cached(
            "DELETE FROM silences WHERE until IS NULL
                 AND (source, key) IN (SELECT source, key FROM incidents WHERE id = ?1)",
        )?
        .execute(params![id])?;
        self.revive(t, id)
    }

    /// Expedite an update after repeated failures.
    fn revive(&self, t: &Transaction<'_>, id: i64) -> Result<()> {
        // With all that shares its message: it would wait for them, and each of them
        // could skip the next wait again. They still count as many failures.
        t.prepare_cached(
            "UPDATE deliveries SET attempts = min(attempts, ?4),
                    next_attempt_at = min(next_attempt_at, ?2)
             WHERE shared_id IN (
                 SELECT shared_id FROM deliveries WHERE incident_id = ?1 AND attempts >= ?3)",
        )?
        .execute(params![id, self.now, RESET_AFTER, MANY_ATTEMPTS])?;
        t.prepare_cached(
            "UPDATE deliveries SET attempts = 0, next_attempt_at = ?2
             WHERE incident_id = ?1 AND attempts >= ?3",
        )?
        .execute(params![id, self.now, RESET_AFTER])?;
        Ok(())
    }
}

fn is_about(t: &Transaction<'_>, id: i64, about: &[Subject], hosts: &Hosts) -> Result<()> {
    let mut insert = t.prepare_cached(
        "INSERT OR IGNORE INTO subjects (incident_id, kind, value, hosts) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for subject in about {
        let hosts = hosts_of(subject, hosts)?;
        insert.execute(params![id, subject.kind.as_str(), subject.value, hosts])?;
    }
    Ok(())
}

/// Nothing if only its name was said, as of nearly all.
fn hosts_of(subject: &Subject, hosts: &Hosts) -> Result<Option<String>> {
    let hosts = (subject.kind == SubjectKind::Server)
        .then(|| hosts.get(&subject.value))
        .flatten()
        .filter(|hosts| !hosts.iter().eq([&subject.value]));
    Ok(hosts.map(to_json).transpose()?)
}

/// Keeps what a source sent.
fn take_in(t: &Transaction<'_>, source: &str, events: &[Routed], now: Timestamp) -> Result<()> {
    t.prepare_cached(
        "INSERT INTO source_activity (source, last_event_at) VALUES (?1, ?2)
         ON CONFLICT DO UPDATE SET last_event_at = excluded.last_event_at",
    )?
    .execute(params![source, now.as_millisecond()])?;
    for Routed {
        event,
        copy,
        hosts,
        destinations,
    } in events
    {
        let at = Place {
            source,
            now: now.as_millisecond(),
        };
        let said = |details: &Details| Said {
            details: details.clone(),
            hosts: hosts.clone(),
            destinations: destinations.clone(),
        };
        match event {
            Event::Firing(details) => at.fires(t, copy.as_deref(), &said(details))?,
            Event::Notice(details) => at.report(t, Status::Notice, &said(details), true)?,
            Event::Resolved { key } => {
                let is_over = match copy {
                    Some(copy) => at.is_over_for(t, key, copy)?,
                    None => true,
                };
                if is_over {
                    at.resolve(t, key)?;
                } else if let Some(worst) = at.worst(t, key)? {
                    at.report(t, Status::Open, &worst, false)?;
                }
            }
        }
    }
    Ok(())
}

/// The message that a destination has about one is about the other from now on.
fn take_over(t: &Transaction<'_>, old: i64, new: i64, destination: &str) -> Result<bool> {
    let had = t
        .prepare_cached(
            "INSERT INTO withdrawn (incident_id, destination, taken_by)
         SELECT incident_id, destination, ?2 FROM deliveries
         WHERE incident_id = ?1 AND destination = ?3
         ON CONFLICT DO UPDATE SET taken_by = excluded.taken_by",
        )?
        .execute(params![old, new, destination])?;
    if had == 0 {
        return Ok(false);
    }
    // Also the message of one that this one took the place of before.
    t.prepare_cached(
        "UPDATE withdrawn SET taken_by = ?2 WHERE taken_by = ?1 AND destination = ?3",
    )?
    .execute(params![old, new, destination])?;
    t.prepare_cached(
        "UPDATE deliveries
         SET (status, severity, refs, heard, knows, told_many, told_many_at, again) = (
             SELECT o.status, o.severity, o.refs, o.heard, o.knows, o.told_many,
                    o.told_many_at, o.again
             FROM deliveries o
             WHERE o.incident_id = ?1 AND o.destination = ?3)
         WHERE incident_id = ?2 AND destination = ?3 AND status IS NULL AND refs = '[]'",
    )?
    .execute(params![old, new, destination])?;
    t.prepare_cached("DELETE FROM deliveries WHERE incident_id = ?1 AND destination = ?2")?
        .execute(params![old, destination])?;
    Ok(true)
}

/// Whoever is on one is on the one that takes its place, and it is as silent. Says whether
/// it is any of them.
fn inherit(t: &Transaction<'_>, old: i64, new: i64) -> Result<bool> {
    let states = "SELECT acknowledged_by, silenced_by, silenced_until
                  FROM known_incidents WHERE id = ?1";
    let state = |id: i64| {
        t.prepare_cached(states)?.query_row(params![id], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
    };
    let (on_it, silenced_by, until) = state(old)?;
    let (already_on_it, already_silenced, _) = state(new)?;
    if on_it.is_some() && already_on_it.is_none() {
        acknowledge(t, new, on_it.as_deref())?;
    }
    if let (Some(who), None) = (&silenced_by, &already_silenced) {
        silence(t, new, until, who)?;
    }
    let all = [on_it, silenced_by, already_on_it, already_silenced];
    Ok(all.iter().any(Option::is_some))
}

/// It hears no more of it, not even if a message is on its way. `which` is always one of a
/// few, as each one is a query that is kept.
fn withdraw(t: &Transaction<'_>, id: i64, which: &'static str, value: &str) -> Result<()> {
    t.prepare_cached(&format!(
        "INSERT INTO withdrawn (incident_id, destination)
             SELECT incident_id, destination FROM deliveries
             WHERE incident_id = ?1 AND {which}
             ON CONFLICT DO NOTHING"
    ))?
    .execute(params![id, value])?;
    t.prepare_cached(&format!(
        "DELETE FROM deliveries WHERE incident_id = ?1 AND {which}"
    ))?
    .execute(params![id, value])?;
    Ok(())
}

/// Makes a sound with it, as if nobody had heard of it.
fn tell_as_new(t: &Transaction<'_>, id: i64, only: Option<&str>, now: i64) -> Result<()> {
    t.prepare_cached(
        "UPDATE shared_messages SET again = again + 1, not_before = 0
         WHERE id IN (SELECT shared_id FROM deliveries
                      WHERE incident_id = ?1 AND status IS NOT NULL
                        AND (?2 IS NULL OR destination IN (SELECT value FROM json_each(?2))))",
    )?
    .execute(params![id, only])?;
    t.prepare_cached(
        "UPDATE deliveries SET attempts = 0, next_attempt_at = ?2,
                again = again + (shared_id IS NULL),
                status = iif(shared_id IS NULL, NULL, status),
                severity = iif(shared_id IS NULL, NULL, severity)
         WHERE incident_id = ?1
           AND (?3 IS NULL OR destination IN (SELECT value FROM json_each(?3)))",
    )?
    .execute(params![id, now, only])?;
    Ok(())
}

/// The message about the last time has to say how this one came back, in each destination
/// that is about to be told of it: not while it is silenced, nor where it does not go.
fn is_back(t: &Transaction<'_>, id: i64) -> Result<()> {
    let mut back: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    let pairs = t
        .prepare_cached(
            "SELECT p.id, d.destination
             FROM known_incidents i JOIN deliveries o ON o.incident_id = i.id
                 JOIN incidents p ON p.source = i.source AND p.key = i.key AND p.id < i.id
                 JOIN deliveries d ON d.incident_id = p.id AND d.destination = o.destination
             WHERE i.id = ?1 AND i.status = 'open' AND i.silenced_by IS NULL
               AND o.status IS NULL
               AND p.status = 'resolved' AND p.first_seen >= i.recurring_since
               AND NOT EXISTS (
                   SELECT 1 FROM incidents n JOIN deliveries e ON e.incident_id = n.id
                   WHERE n.source = i.source AND n.key = i.key AND n.id > p.id AND n.id < i.id
                     AND n.status = 'resolved' AND e.destination = o.destination)",
        )?
        .query_map(params![id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<(i64, String)>, _>>()?;
    for (last, destination) in pairs {
        back.entry(last).or_default().push(destination);
    }
    for (last, destinations) in back {
        let destinations = to_json(&destinations)?;
        t.prepare_cached("UPDATE incidents SET revision = revision + 1 WHERE id = ?1")?
            .execute(params![last])?;
        t.prepare_cached(
            "UPDATE deliveries SET back_as = (SELECT severity FROM incidents WHERE id = ?2)
             WHERE incident_id = ?1 AND destination IN (SELECT value FROM json_each(?3))",
        )?
        .execute(params![last, id, destinations])?;
        // The others know all there is to know.
        t.prepare_cached(
            "UPDATE deliveries SET revision = revision + 1
             WHERE incident_id = ?1 AND status IS NOT NULL
               AND revision = (SELECT revision - 1 FROM incidents WHERE id = ?1)
               AND destination NOT IN (SELECT value FROM json_each(?2))",
        )?
        .execute(params![last, destinations])?;
    }
    Ok(())
}

/// The incidents of `found`, which has a row for each thing they share with the one
/// that is the first of `params`. The same problem at another time is not one. `found` is
/// always one of a few, as each one is a query that is kept.
fn relatives(
    t: &Transaction<'_>,
    found: &'static str,
    params: impl rusqlite::Params,
) -> Result<Relatives> {
    let mut rows = t.prepare_cached(&format!(
        "WITH found AS ({found})
         SELECT i.id, i.source, i.status, i.severity, i.title, i.first_seen,
                json_group_array(json_object('kind', f.kind, 'value', f.value)) AS shared,
                count(*) OVER () AS total
         FROM found f JOIN incidents i ON i.id = f.incident_id
         WHERE NOT EXISTS (SELECT 1 FROM incidents mine
                           WHERE mine.id = ?1 AND mine.source = i.source AND mine.key = i.key)
         GROUP BY i.id
         ORDER BY i.status = 'open' DESC, i.first_seen DESC, i.id DESC
         LIMIT {MAX_RELATIVES}"
    ))?;
    let mut relatives = Relatives::default();
    let mut rows = rows.query(params)?;
    while let Some(row) = rows.next()? {
        relatives.total = row.get("total")?;
        // What says the most goes first: only some are shown.
        let mut shared: Vec<Subject> = json(row, "shared")?;
        shared.sort();
        relatives.some.push(Relative {
            id: row.get("id")?,
            source: row.get("source")?,
            status: required(row, "status", status)?,
            severity: required(row, "severity", parse)?,
            title: row.get("title")?,
            first_seen: time(row.get("first_seen")?)?,
            shared,
        });
    }
    Ok(relatives)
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
        let joined = t
            .prepare_cached(
                "UPDATE changes SET count = count + 1, last_at = ?2
             WHERE id = (SELECT max(id) FROM changes WHERE incident_id = ?1)
               AND kind = ?3 AND at > ?2 - ?4",
            )?
            .execute(params![id, now, kind.as_str(), REPEATS])?;
        if joined > 0 {
            return Ok(());
        }
    }
    t.prepare_cached(
        "INSERT INTO changes (incident_id, kind, at, last_at, severity, author)
         SELECT id, ?2, ?3, ?3, severity, ?4 FROM incidents WHERE id = ?1",
    )?
    .execute(params![id, kind.as_str(), now, author])?;
    Ok(())
}

/// What fails in a server that a destination knows is down waits until the server is back.
/// If it ended by then, there is nothing to tell. It is only for what was not told yet.
/// What fails in any other server waits a moment, in case it is the server. That a server
/// is down is told before what fails in it, however late it is. Says whether something
/// waits for a server that is about to be told.
fn hold(t: &Transaction<'_>, destination: &str, grouping: &Grouping, now: i64) -> Result<bool> {
    let natures = grouping.iter().filter(|(nature, rules)| {
        rules.wait_for_server && matches!(nature, Nature::Outage | Nature::Degradation)
    });
    let natures: Vec<_> = natures.map(|(nature, _)| nature.as_str()).collect();
    let holds = "SELECT EXISTS (SELECT 1 FROM deliveries
                                WHERE destination = ?1 AND held_until IS NOT NULL)";
    if natures.is_empty()
        && !t
            .prepare_cached(holds)?
            .query_row(params![destination], |row| row.get(0))?
    {
        return Ok(false);
    }
    let waiting = t
        .prepare_cached(
            "WITH waits AS MATERIALIZED (
                 -- What ended is seen as it was then, however late this is.
                 SELECT d.incident_id, d.held_until, d.next_attempt_at, d.shared_id,
                        i.status = 'open' AS is_open, i.first_seen,
                        iif(i.status = 'open', ?3, i.resolved_at) AS at,
                        -- Whether it may be because of a server.
                        i.nature IN (SELECT value FROM json_each(?2))
                            AND ifnull(i.labels ->> 'down', '') <> 'server'
                            OR i.status <> 'open' AND d.held_until IS NOT NULL AS fails
                 FROM deliveries d JOIN incidents i ON i.id = d.incident_id
                     LEFT JOIN shared_messages s ON s.id = d.shared_id
                 WHERE d.destination = ?1 AND d.status IS NULL AND d.refs = '[]'
                   AND i.status <> 'notice' AND NOT ifnull(s.sent, 0)),
             tells AS MATERIALIZED (
                 -- What they know, or are about to, of servers that are down. Nothing waits
                 -- for one that is silenced, or that could not be sent.
                 SELECT told.incident_id, told.earlier, told.status IS NOT NULL AS known,
                        ifnull(r.labels ->> 'down', '') = 'server' AND (told.status IS NOT NULL
                            OR r.silenced_by IS NULL AND told.next_attempt_at <= ?3
                                -- As in `next_pending`.
                                AND NOT EXISTS (
                                    SELECT 1 FROM known_deliveries o
                                        JOIN known_incidents k ON k.id = o.incident_id
                                    WHERE o.shared_id = told.shared_id
                                      AND (o.revision < k.revision
                                           OR o.late_at <= ?3 AND k.silenced_by IS NULL)
                                      AND o.next_attempt_at > ?3
                                      AND (o.status IS NOT NULL OR k.silenced_by IS NULL)))
                            AS counts
                 FROM known_incidents r JOIN deliveries told ON told.incident_id = r.id
                 WHERE told.destination = ?1 AND r.nature = 'outage'
                   AND (r.status = 'open' OR r.status = 'resolved'
                        AND r.resolved_at > (
                            SELECT min(first_seen) FROM waits
                            WHERE fails AND first_seen > at - ?5) - ?4)
                   -- Or it was the server before, and now it does not say so.
                   AND (told.earlier IS NOT NULL OR r.labels ->> 'down' = 'server')),
             times AS (
                 SELECT incident_id, known FROM tells WHERE counts
                 UNION ALL
                 -- The message tells of the last time, but they heard of the others.
                 SELECT e.value ->> 0, tells.known OR e.value ->> 1
                 FROM tells, json_each(tells.earlier) e WHERE counts OR e.value ->> 1),
             down AS MATERIALIZED (
                 -- Each time that a server was down, and until when to wait for it. The
                 -- few that there are go first: `CROSS JOIN` keeps the order.
                 SELECT o.value AS server, r.first_seen AS since,
                        iif(r.status = 'open', ?3 + ?5, r.resolved_at + ?4) AS until,
                        times.known
                 FROM times CROSS JOIN incidents r ON r.id = times.incident_id
                     CROSS JOIN subjects o ON o.incident_id = r.id AND o.kind = 'server'
                 WHERE r.nature = 'outage' AND r.severity = 'critical'),
             spans AS (
                 -- All of them, and only those that they know of.
                 SELECT server, since, until, 0 AS known FROM down
                 UNION ALL
                 SELECT server, since, until, 1 FROM down WHERE known),
             steps AS (
                 SELECT *, ifnull(since > max(until) OVER (
                     PARTITION BY known, server ORDER BY since, until
                     ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS apart
                 FROM spans),
             parts AS (
                 SELECT *, sum(apart) OVER (
                     PARTITION BY known, server ORDER BY since, until) AS part
                 FROM steps),
             stretches AS MATERIALIZED (
                 -- Times in a row, if each one began before the wait for the last was over.
                 SELECT known, server, min(since) AS since, max(until) AS until
                 FROM parts GROUP BY known, server, part),
             its_servers AS (
                 -- What ended has to be explained since it would have been told.
                 SELECT w.incident_id, max(s.until) AS until, ifnull(max(s.known), 0) AS known
                 FROM waits w CROSS JOIN subjects m
                         ON m.incident_id = w.incident_id AND m.kind = 'server'
                     LEFT JOIN stretches s ON s.server = m.value AND s.until > w.at
                         AND s.since <= iif(w.is_open, w.at, min(w.first_seen + ?6, w.at))
                 WHERE w.fails
                 GROUP BY w.incident_id, m.value),
             together AS (
                 -- If it is about several servers, by all of them.
                 SELECT incident_id, min(known) AS known,
                        iif(count(*) = count(until), min(until), NULL) AS until
                 FROM its_servers GROUP BY incident_id)
             SELECT w.incident_id, w.held_until, w.next_attempt_at, w.is_open, w.shared_id,
                    iif(w.first_seen > w.at - ?5, min(a.until, w.first_seen + ?5), NULL) AS until,
                    ifnull(a.known, 0) AS known,
                    w.first_seen + ?6 AS sure_at,
                    a.incident_id IS NOT NULL AS may_be_server
             FROM waits w LEFT JOIN together a ON a.incident_id = w.incident_id",
        )?
        .query_map(
            params![
                destination,
                to_json(&natures)?,
                now,
                STARTS_AGAIN.as_millis() as i64,
                LONGEST_HOLD.as_millis() as i64,
                SAID_LAST.as_millis() as i64,
            ],
            |row| {
                Ok(Waiting {
                    incident: row.get("incident_id")?,
                    held: row.get("held_until")?,
                    next: row.get("next_attempt_at")?,
                    is_open: row.get("is_open")?,
                    shared: row.get("shared_id")?,
                    until: row.get("until")?,
                    known: row.get("known")?,
                    sure_at: row.get("sure_at")?,
                    may_be_server: row.get("may_be_server")?,
                })
            },
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let expects = |one: &Waiting| one.until.is_some() && !one.known;
    let expects = waiting.iter().any(expects);
    for one in waiting {
        let id = params![one.incident, destination];
        let unsure = one.may_be_server && one.is_open && one.sure_at > now;
        let unsure = unsure.then_some(one.sure_at);
        let until = match one.until {
            // Until they know of the server, which goes first.
            Some(until) if !one.is_open => Some(until.max(now + SAID_LAST.as_millis() as i64)),
            until => until.or(unsure),
        };
        // It ended while its server was down, and they know. If not, it has to be told.
        let explained = !one.is_open && one.known && until.is_some();
        if !explained && one.held.is_some() && one.held == until && Some(one.next) == until {
            continue;
        }
        if let (Some(message), Some(_)) = (one.shared, until) {
            leave(t, destination, one.incident)?;
            t.prepare_cached(
                "DELETE FROM shared_messages WHERE id = ?1 AND NOT EXISTS (
                     SELECT 1 FROM deliveries WHERE shared_id = ?1)",
            )?
            .execute(params![message])?;
        }
        match (one.held, until) {
            _ if explained => {
                t.prepare_cached(
                    "DELETE FROM deliveries WHERE incident_id = ?1 AND destination = ?2",
                )?
                .execute(id)?;
            }
            (_, Some(until)) => {
                t.prepare_cached(
                    "UPDATE deliveries SET held_until = ?3, next_attempt_at = ?3
                     WHERE incident_id = ?1 AND destination = ?2",
                )?
                .execute(params![one.incident, destination, until])?;
            }
            (Some(_), None) => {
                t.prepare_cached(
                    "UPDATE deliveries SET held_until = NULL, next_attempt_at = 0
                     WHERE incident_id = ?1 AND destination = ?2",
                )?
                .execute(id)?;
            }
            _ => {}
        }
    }
    Ok(expects)
}

/// What a destination was not told of yet, and until when it has to wait now.
struct Waiting {
    incident: i64,
    held: Option<i64>,
    next: i64,
    is_open: bool,
    shared: Option<i64>,
    /// If its server is down, or was when this ended and explains it.
    until: Option<i64>,
    /// They were told of all that explains it.
    known: bool,
    /// By then somebody would have said that its server is down.
    sure_at: i64,
    /// It is something that fails on a server.
    may_be_server: bool,
}

/// Finds a message to share for what a destination has not been told about. The
/// rest is left alone.
#[hotpath::measure]
fn share(
    t: &Transaction<'_>,
    destination: &str,
    grouping: &Grouping,
    now: Timestamp,
) -> Result<()> {
    if grouping.is_empty() {
        return Ok(());
    }
    let left = rekey(t, destination, grouping, now.as_millisecond())?;
    let new = t
        .prepare_cached(
            "SELECT i.* FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.destination = ?1 AND d.shared_id IS NULL AND d.status IS NULL
               AND d.refs = '[]' AND i.silenced_by IS NULL AND d.held_until IS NULL
             ORDER BY i.id",
        )?
        .query_map(params![destination], incident)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let now = now.as_millisecond();
    for incident in new {
        let Some(rules) = grouping.get(&incident.nature) else {
            continue;
        };
        // What tells of many attacks is not one of them.
        if rules.alone_from.includes(incident.severity) || incident.source == watch::SOURCE {
            continue;
        }
        let left = left.get(&incident.id);
        let mut key = key_of(t, rules, &incident)?;
        // As in the message that it left with the others, even if it got worse since.
        if let Some(with) = left.and_then(|left| left.with.as_ref()) {
            key = rules.as_severe_as(with, &key);
        }
        let before = previous(t, destination, &incident)?;
        let silenced = match &before {
            Some(before) => silenced_since(t, before.incident, incident.id)?,
            None => false,
        };
        if let Some(before) = &before
            && !silenced
            // What was heard of it in another server says nothing of this one.
            && before
                .key
                .as_ref()
                .is_some_and(|old| rules.alike(old, &key))
        {
            t.prepare_cached(
                "UPDATE deliveries SET heard = ?3 WHERE incident_id = ?1 AND destination = ?2",
            )?
            .execute(params![
                incident.id,
                destination,
                before.heard.map(Severity::as_str)
            ])?;
        }
        if let Some(before) = &before
            // Who silenced it is told when the silence ends.
            && !silenced
            && before.quiet(&incident, rules, &key)
        {
            // However old it is: it is about the same.
            t.prepare_cached(
                "UPDATE deliveries SET shared_id = ?3, knows = 1, tell_at = ?4
                 WHERE incident_id = ?1 AND destination = ?2",
            )?
            .execute(params![
                incident.id,
                destination,
                before.shared,
                // Since it opened, however late this is.
                incident.first_seen.as_millisecond() + CALM.as_millis() as i64,
            ])?;
            before.replace(t, destination, incident.id)?;
            continue;
        }
        let place = Joins {
            destination,
            nature: incident.nature,
            rules,
            now,
        };
        let there_is = place.message(
            t,
            &key,
            before.as_ref().map(|before| before.incident),
            before.as_ref().and_then(|before| before.shared),
            None,
        )?;
        let until = left.and_then(|left| left.wait_until);
        let id = match there_is {
            Some(id) => {
                t.prepare_cached(
                    "UPDATE shared_messages SET joined_at = ?2,
                            not_before = iif(sent, not_before,
                                             min(not_before, ifnull(?3, not_before))),
                            wait_until = min(wait_until, ifnull(?3, wait_until))
                     WHERE id = ?1",
                )?
                .execute(params![id, now, until])?;
                id
            }
            None => {
                let wait = now + i64::from(rules.wait_seconds) * 1_000;
                let wait = until.map_or(wait, |until| until.min(wait));
                t.prepare_cached(
                    "INSERT INTO shared_messages
                         (destination, nature, key, created_at, joined_at, not_before,
                          wait_until, tried_early)
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?5, ?6)",
                )?
                .execute(params![
                    destination,
                    incident.nature.as_str(),
                    key,
                    now,
                    wait,
                    left.is_some_and(|left| left.tried_early),
                ])?;
                t.last_insert_rowid()
            }
        };
        t.prepare_cached(
            "UPDATE deliveries SET shared_id = ?3
             WHERE incident_id = ?1 AND destination = ?2",
        )?
        .execute(params![incident.id, destination, id])?;
        if let Some(before) = before
            && before.shared == Some(id)
        {
            before.replace(t, destination, incident.id)?;
        }
    }
    hurry(t, destination, grouping, now)
}

/// There is an urgent alert in a message that may be waiting after a failure. It does
/// not wait, but only once until something is delivered: the destination may
/// still be down, and many at once would not let it rest.
fn try_early(t: &Transaction<'_>, shared: i64, now: i64) -> Result<()> {
    // Not a silenced one, which holds nothing back, nor one that never failed and
    // arrived after the worker looked at the time.
    let waiting = t
        .prepare_cached(
            "SELECT d.incident_id FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.shared_id = ?1 AND d.attempts > 0 AND d.next_attempt_at > ?2
               AND (d.status IS NOT NULL OR i.silenced_by IS NULL)",
        )?
        .query_map(params![shared, now], |row| row.get(0))?
        .collect::<std::result::Result<Vec<i64>, _>>()?;
    if waiting.is_empty() {
        return Ok(());
    }
    let first = t
        .prepare_cached(
            "UPDATE shared_messages SET tried_early = 1 WHERE id = ?1 AND NOT tried_early",
        )?
        .execute(params![shared])?;
    if first > 0 {
        for incident in waiting {
            t.prepare_cached(
                "UPDATE deliveries SET next_attempt_at = ?3
                 WHERE incident_id = ?1 AND shared_id = ?2",
            )?
            .execute(params![incident, shared, now])?;
        }
    }
    Ok(())
}

/// What an alert has in common with the others of its message. If it is not known all
/// that it is about, it is only like itself, for when it comes back.
fn key_of(t: &Transaction<'_>, rules: &Rules, incident: &Incident) -> Result<String> {
    Ok(match rules.key(incident) {
        Key::Shared(key) => key,
        Key::Alone(values) => {
            let (source, key): (String, String) = t
                .prepare_cached("SELECT source, key FROM incidents WHERE id = ?1")?
                .query_row(params![incident.id], |row| {
                    Ok((row.get("source")?, row.get("key")?))
                })?;
            // Written as the rules write it, because it is compared as text.
            let by: serde_json::Value = serde_json::from_str(&values).map_err(corrupt)?;
            serde_json::json!({ "by": by, "source": source, "key": key }).to_string()
        }
    })
}

/// How the message that an alert left was, so that it does not wait again.
struct Left {
    /// Not if the message was sent, which waits for nobody.
    wait_until: Option<i64>,
    /// By this alert or with it: not if it never failed.
    tried_early: bool,
    /// The key of the message, if it is still about the same.
    with: Option<String>,
}

/// Where an alert may go.
struct Joins<'a> {
    destination: &'a str,
    nature: Nature,
    rules: &'a Rules,
    now: i64,
}

impl Joins<'_> {
    /// The message that takes it, if there is one. One that has not been sent, as when
    /// the network is down, takes whatever comes.
    fn message(
        &self,
        t: &Transaction<'_>,
        key: &str,
        // The last time of the same alert, and its message.
        before: Option<i64>,
        shared: Option<i64>,
        except: Option<i64>,
    ) -> Result<Option<i64>> {
        Ok(t.prepare_cached(
            "SELECT id FROM shared_messages s
             WHERE destination = ?1 AND nature = ?2 AND key = ?3 AND id IS NOT ?9
               -- One that everybody left does not wait for anything.
               AND (NOT sent AND EXISTS (SELECT 1 FROM deliveries WHERE shared_id = s.id)
                    OR sent AND joined_at >= ?4 AND created_at >= ?5)
               -- One that comes back takes the place that it had.
               AND (SELECT count(*) FROM deliveries
                    WHERE shared_id = s.id AND incident_id IS NOT ?7) < ?6
             ORDER BY id IS ?8 DESC, id DESC LIMIT 1",
        )?
        .query_row(
            params![
                self.destination,
                self.nature.as_str(),
                key,
                self.now - i64::from(self.rules.window_seconds) * 1_000,
                self.now - i64::from(self.rules.max_minutes) * 60_000,
                self.rules.max_alerts,
                before,
                shared,
                except,
            ],
            |row| row.get(0),
        )
        .optional()?)
    }
}

/// Looks again at the messages of what has another name, or is about something else.
/// The alerts that leave theirs, by their number, have none until they share again.
fn rekey(
    t: &Transaction<'_>,
    destination: &str,
    grouping: &Grouping,
    now: i64,
) -> Result<BTreeMap<i64, Left>> {
    let mut left = BTreeMap::new();
    let stale = t
        .prepare_cached(
            // First the sent ones, which the others may join.
            "SELECT id, nature, key, ifnull(new_key, key) AS new_key, sent, renamed & 1 AS named
             FROM shared_messages WHERE destination = ?1 AND renamed <> 0
             ORDER BY sent DESC, id",
        )?
        .query_map(params![destination], |row| {
            Ok((
                row.get::<_, i64>("id")?,
                required(row, "nature", parse)?,
                row.get::<_, String>("key")?,
                row.get::<_, String>("new_key")?,
                row.get::<_, bool>("sent")?,
                row.get::<_, bool>("named")?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (id, nature, key, called, sent, named) in stale {
        // Without groups for now, it waits until there are again.
        let Some(rules) = grouping.get(&nature) else {
            continue;
        };
        let members = t
            .prepare_cached(
                "SELECT i.*, d.status IS NOT NULL AS told, d.moved AND d.status IS NULL AS moved FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
                 WHERE d.shared_id = ?1",
            )?
            .query_map(params![id], |row| {
                let (told, moved) = (row.get::<_, bool>("told")?, row.get::<_, bool>("moved")?);
                Ok((incident(row)?, told, moved))
            })?
            .map(|member| {
                let (member, told, moved) = member?;
                Ok(Member {
                    key: key_of(t, rules, &member)?,
                    incident: member,
                    told,
                    moved,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        t.prepare_cached("UPDATE shared_messages SET renamed = 0, new_key = NULL WHERE id = ?1")?
            .execute(params![id])?;
        t.prepare_cached("UPDATE deliveries SET moved = 0 WHERE shared_id = ?1 AND moved")?
            .execute(params![id])?;
        if !rules.by.iter().any(|by| matches!(by, By::Subject(_))) {
            continue;
        }
        // The ones that at most got a name: if the message was sent, that it told.
        let any_told = sent && members.iter().any(|member| member.told);
        let others = || {
            let others = members.iter();
            others.filter(move |one| !one.moved && (one.told || !any_told))
        };
        // The only key of some of them, if it is only one.
        fn only<'a>(rules: &Rules, mut all: impl Iterator<Item = &'a Member>) -> Option<&'a str> {
            let first = &all.next()?.key;
            all.all(|one| rules.alike(first, &one.key)).then_some(first)
        }
        let like = |member: &Member| rules.alike(&called, &member.key);
        // It is the message of what it was, with its name of now, whoever came first.
        // Unless all of them are now of something else.
        let name = if named && !others().any(like) {
            only(rules, others()).unwrap_or(&called)
        } else {
            &called
        };
        let next = if sent || named && others().next().is_some() || members.iter().any(like) {
            name
        } else {
            only(rules, members.iter()).unwrap_or(name)
        };
        let new_key = rules.as_severe_as(&key, next);
        let joins = Joins {
            destination,
            nature,
            rules,
            now,
        };
        // The message goes with them, and still waits for as long as it had to. If another
        // one takes them, they go to that one, as many as it may have. What a message
        // told stays in it, even if now it is of more than one.
        let another = !sent
            && !rules.alike(&key, next)
            && joins.message(t, &new_key, None, None, Some(id))?.is_some();
        if !another {
            t.prepare_cached("UPDATE shared_messages SET key = ?2 WHERE id = ?1")?
                .execute(params![id, new_key])?;
        }
        for member in &members {
            if sent && member.told {
                continue;
            }
            let leaves = another || !rules.alike(next, &member.key);
            // Where it is now nothing was heard of it, unless it only got the same name as
            // the others, or the message of the last time is now of the same. One that
            // leaves a sent message begins again: nobody would tell it later.
            let known = if sent || rules.alike(&called, &member.key) {
                rules.alike(name, &member.key)
            } else {
                previous(t, destination, &member.incident)?
                    .and_then(|before| before.key)
                    .is_some_and(|old| rules.alike(&old, &member.key))
            };
            if sent && leaves || !known {
                t.prepare_cached(
                    "UPDATE deliveries SET heard = NULL, knows = 0
                     WHERE incident_id = ?1 AND destination = ?2",
                )?
                .execute(params![member.incident.id, destination])?;
            }
            if leaves {
                let mut was = leave(t, destination, member.incident.id)?;
                // They all go to another message of the same.
                was.with = rules.alike(next, &member.key).then(|| new_key.clone());
                left.insert(member.incident.id, was);
            }
        }
    }
    Ok(left)
}

struct Member {
    incident: Incident,
    /// Of the message that it should be in.
    key: String,
    told: bool,
    moved: bool,
}

/// Takes an alert that was not told out of its message. When to try again does not
/// change: the destination may still be down.
fn leave(t: &Transaction<'_>, destination: &str, incident: i64) -> Result<Left> {
    let left = t
        .prepare_cached(
            "SELECT iif(s.sent, NULL, s.wait_until) AS wait_until,
                d.attempts > 0 AND s.tried_early AS tried_early
         FROM deliveries d JOIN shared_messages s ON s.id = d.shared_id
         WHERE d.incident_id = ?1 AND d.destination = ?2",
        )?
        .query_row(params![incident, destination], |row| {
            Ok(Left {
                wait_until: row.get("wait_until")?,
                tried_early: row.get("tried_early")?,
                with: None,
            })
        })?;
    // The message told the last time, and may still have to say that it ended.
    t.prepare_cached(
        "INSERT INTO deliveries (incident_id, destination, revision, status, severity, heard,
                                 knows, back_as,
                                 attempts, last_error, failed_as, next_attempt_at, shared_id)
         SELECT p.id, d.destination, p.revision - 1, d.instead_of ->> 'status',
                d.instead_of ->> 'severity', d.instead_of ->> 'heard',
                d.instead_of ->> 'knows', p.returned_as, d.attempts, d.last_error, d.failed_as, d.next_attempt_at, d.shared_id
         FROM deliveries d JOIN incidents p ON p.id = d.instead_of ->> 'incident'
         WHERE d.incident_id = ?1 AND d.destination = ?2
         ON CONFLICT DO NOTHING",
    )?
    .execute(params![incident, destination])?;
    t.prepare_cached(
        "UPDATE deliveries SET shared_id = NULL, instead_of = NULL, tell_at = NULL
         WHERE incident_id = ?1 AND destination = ?2",
    )?
    .execute(params![incident, destination])?;
    Ok(left)
}

/// The last time that a destination was to be told of a problem that came back.
struct Previous {
    incident: i64,
    shared: Option<i64>,
    /// Of its message, if there is one and it was sent.
    nature: Option<Nature>,
    /// The same, even if it was not sent.
    key: Option<String>,
    heard: Option<Severity>,
    knows: bool,
}

fn previous(
    t: &Transaction<'_>,
    destination: &str,
    incident: &Incident,
) -> Result<Option<Previous>> {
    if incident.episode < 2 {
        return Ok(None);
    }
    Ok(t.prepare_cached(
        "SELECT p.id, d.shared_id, d.heard, d.knows,
                CASE WHEN s.sent THEN s.nature END AS nature, nullif(s.key, '') AS group_key
         FROM incidents i JOIN incidents p ON p.source = i.source AND p.key = i.key AND p.id < i.id
             JOIN deliveries d ON d.incident_id = p.id AND d.destination = ?2
             LEFT JOIN shared_messages s ON s.id = d.shared_id
         WHERE i.id = ?1 AND p.status = 'resolved' AND p.first_seen >= i.recurring_since
         ORDER BY p.id DESC LIMIT 1",
    )?
    .query_row(params![incident.id, destination], |row| {
        Ok(Previous {
            incident: row.get("id")?,
            shared: row.get("shared_id")?,
            knows: row.get("knows")?,
            heard: optional(row, "heard", parse)?,
            nature: optional(row, "nature", parse)?,
            key: row.get("group_key")?,
        })
    })
    .optional()?)
}

/// The worst that was heard of it the other times that it came back, wherever it was.
/// What was heard before a silence does not count.
fn heard_before(
    t: &Transaction<'_>,
    destination: &str,
    incident: &Incident,
) -> Result<Option<Severity>> {
    if incident.episode < 2 {
        return Ok(None);
    }
    let mut before = t.prepare_cached(
        "SELECT p.id, d.heard
         FROM incidents i JOIN incidents p ON p.source = i.source AND p.key = i.key AND p.id < i.id
             JOIN deliveries d ON d.incident_id = p.id AND d.destination = ?2
         WHERE i.id = ?1 AND p.first_seen >= i.recurring_since AND d.heard IS NOT NULL
         ORDER BY p.id DESC",
    )?;
    let mut before = before.query(params![incident.id, destination])?;
    let mut worst = None;
    while let Some(row) = before.next()? {
        if silenced_since(t, row.get("id")?, incident.id)? {
            break;
        }
        worst = worst.max(optional(row, "heard", parse)?);
    }
    Ok(worst)
}

/// Whether somebody silenced it since the last time that the destination knows of, even
/// if that is over. It may have come and gone in the silence, which nobody was told.
fn silenced_since(t: &Transaction<'_>, before: i64, id: i64) -> Result<bool> {
    Ok(t.prepare_cached(
        "SELECT EXISTS (
             SELECT 1 FROM incidents i
                 JOIN incidents n ON n.source = i.source AND n.key = i.key
                     AND n.id > ?1 AND n.id <= i.id
                 JOIN changes c ON c.incident_id = n.id
             WHERE i.id = ?2 AND c.kind IN ('silenced', 'unsilenced', 'silence_ended'))",
    )?
    .query_row(params![before, id], |row| row.get(0))?)
}

impl Previous {
    /// Whether now it does not have to make a sound: the destination knows that it
    /// keeps coming back, and heard of worse.
    fn quiet(&self, incident: &Incident, rules: &Rules, key: &str) -> bool {
        self.knows
            && rules.unstable(incident.episode)
            && self.nature == Some(incident.nature)
            && self.key.as_ref().is_some_and(|old| rules.alike(old, key))
            && self.heard >= Some(incident.severity)
    }

    /// The message tells of the last time, and not of each.
    fn replace(&self, t: &Transaction<'_>, destination: &str, by: i64) -> Result<()> {
        // If it could not be sent, that is still so: the wait does not start again.
        t.prepare_cached(
            "UPDATE deliveries AS d SET attempts = p.attempts, last_error = p.last_error, failed_as = p.failed_as,
                    next_attempt_at = max(d.next_attempt_at, p.next_attempt_at),
                    instead_of = iif(p.status IS NULL, p.instead_of, json_object(
                        'incident', p.incident_id, 'status', p.status,
                        'severity', p.severity, 'heard', p.heard, 'knows', p.knows))
             FROM deliveries p
             WHERE d.incident_id = ?3 AND d.destination = ?2
               AND p.incident_id = ?1 AND p.destination = ?2",
        )?
        .execute(params![self.incident, destination, by])?;
        // What fails on a server may be because of one of the other times. Nothing waits
        // for what was longer ago.
        t.prepare_cached(
            "UPDATE deliveries AS d SET earlier = (
                 SELECT nullif(json_group_array(json_array(e.incident, e.known)), '[]')
                 FROM (SELECT p.incident_id AS incident, p.status IS NOT NULL AS known
                       UNION
                       -- If they heard of that one, they heard of these.
                       SELECT value ->> 0, value ->> 1
                           OR p.status IS NOT NULL AND o.labels ->> 'down' = 'server'
                       FROM json_each(coalesce(d.earlier, p.earlier))) e
                     JOIN incidents i ON i.id = e.incident
                 WHERE i.resolved_at > n.first_seen - ?4 AND i.labels ->> 'down' = 'server')
             FROM deliveries p JOIN incidents o ON o.id = p.incident_id, incidents n
             WHERE d.incident_id = ?3 AND d.destination = ?2 AND n.id = d.incident_id
               AND p.incident_id = ?1 AND p.destination = ?2",
        )?
        .execute(params![
            self.incident,
            destination,
            by,
            LONGEST_HOLD.as_millis() as i64
        ])?;
        t.prepare_cached("DELETE FROM deliveries WHERE incident_id = ?1 AND destination = ?2")?
            .execute(params![self.incident, destination])?;
        Ok(())
    }
}

/// How long a critical alert waits after the last message of its group, if they told of
/// another, so that many of them are not a message each.
const BETWEEN_CRITICAL: SignedDuration = SignedDuration::from_secs(60);

/// A message does not wait when one that it tells is urgent: neither for others to join
/// it, nor after a failure if that is news.
fn hurry(t: &Transaction<'_>, destination: &str, grouping: &Grouping, now: i64) -> Result<()> {
    let mut waiting = t.prepare_cached(
        "SELECT s.id, s.nature, NOT s.sent AND s.not_before > ?2 AS holds,
                s.sent AND s.not_before > ?2 AS paced, i.severity,
                d.severity AS told, iif(d.knows, d.heard, NULL) AS heard,
                d.attempts > 0 AS failed, d.failed_as
         FROM shared_messages s JOIN deliveries d ON d.shared_id = s.id
             JOIN known_incidents i ON i.id = d.incident_id
         WHERE s.destination = ?1 AND i.silenced_by IS NULL AND i.status <> 'resolved'
           AND (s.not_before > ?2
               OR NOT s.tried_early AND s.id IN (
                   SELECT shared_id FROM deliveries
                   WHERE destination = ?1 AND attempts > 0 AND next_attempt_at > ?2))",
    )?;
    let mut waiting = waiting.query(params![destination, now])?;
    let (mut held, mut news) = (BTreeSet::new(), BTreeSet::new());
    // Messages that have a critical one to tell.
    let mut urgent = BTreeSet::new();
    while let Some(row) = waiting.next()? {
        let Some(rules) = grouping.get(&required(row, "nature", parse)?) else {
            continue;
        };
        let severity: Severity = required(row, "severity", parse)?;
        if !rules.tell_from.includes(severity) {
            continue;
        }
        let id: i64 = row.get("id")?;
        if row.get("holds")? {
            held.insert(id);
        }
        // What was already as severe when it was told, or when it failed, is not news. If
        // it is not known how severe it was then, it may have been.
        let known = |before: Severity| before >= severity;
        // The end of a silence forgets the failures, but not `failed_as`.
        let failed = match optional(row, "failed_as", parse)? {
            Some(before) => known(before),
            None => row.get("failed")?,
        };
        let told = optional(row, "told", parse)?.is_some_and(known)
            || optional(row, "heard", parse)?.is_some_and(known);
        if !failed && !told {
            news.insert(id);
            if row.get("paced")? && severity == Severity::Critical {
                urgent.insert(id);
            }
        }
    }
    // It may have ended, or got better, while it waited for its minute.
    let ids: Vec<i64> = urgent.iter().copied().collect();
    t.prepare_cached(
        "UPDATE shared_messages SET not_before = put_off_until, put_off_until = NULL
         WHERE destination = ?1 AND put_off_until IS NOT NULL AND not_before > ?2
           AND id NOT IN (SELECT value FROM json_each(?3))",
    )?
    .execute(params![destination, now, to_json(&ids)?])?;
    for id in urgent {
        t.prepare_cached(
            "UPDATE shared_messages SET not_before = max(critical_from, ?2),
                    put_off_until = ifnull(put_off_until, not_before)
             WHERE id = ?1 AND not_before > max(critical_from, ?2)",
        )?
        .execute(params![id, now])?;
    }
    for id in held {
        t.prepare_cached("UPDATE shared_messages SET not_before = ?2 WHERE id = ?1")?
            .execute(params![id, now])?;
    }
    for id in news {
        try_early(t, id, now)?;
    }
    Ok(())
}

/// A row of `known_incidents` with what its delivery says.
fn pending(row: &Row<'_>) -> rusqlite::Result<Pending> {
    let status = optional(row, "told_status", status)?;
    let severity = optional(row, "told_severity", parse)?;
    let mut incident = incident(row)?;
    // If not, for this destination it only ended.
    let continued: bool = row.get("continued")?;
    incident.returned_as = optional(row, "back_as", parse)?.filter(|_| continued);
    Ok(Pending {
        since: incident.first_seen,
        worst: incident.severity,
        heard_before: None,
        incident,
        revision: row.get("revision")?,
        told_revision: row.get("told_revision")?,
        attempts: row.get("attempts")?,
        told: status.zip(severity),
        refs: json(row, "refs")?,
        heard: optional(row, "heard", parse)?,
        knows: row.get("knows")?,
        silences: row.get("silences")?,
        again: row.get("told_again")?,
        tell_at: row
            .get::<_, Option<i64>>("tell_at")?
            .map(time)
            .transpose()?,
        due: row.get("due")?,
    })
}

/// The most severe that it was, even if nobody was told.
fn worst(t: &Transaction<'_>, incident: &Incident) -> Result<Severity> {
    let mut changes =
        t.prepare_cached("SELECT DISTINCT severity FROM changes WHERE incident_id = ?1")?;
    let mut changes = changes.query(params![incident.id])?;
    let mut worst = incident.severity;
    while let Some(change) = changes.next()? {
        worst = worst.max(required(change, "severity", parse)?);
    }
    Ok(worst)
}

/// Since when it is as severe as now, or more, and nobody was on it and left it.
fn since(t: &Transaction<'_>, incident: &Incident) -> Result<Timestamp> {
    let mut since = incident.first_seen;
    let mut changes = t.prepare_cached(
        // It is as severe as before when it repeats, and that may be most of them.
        "SELECT at, kind, severity FROM changes
         WHERE incident_id = ?1 AND kind <> 'repeated' ORDER BY id DESC",
    )?;
    let mut changes = changes.query(params![incident.id])?;
    while let Some(change) = changes.next()? {
        if required(change, "severity", parse::<Severity>)? < incident.severity {
            break;
        }
        since = time(change.get("at")?)?;
        if required(change, "kind", ChangeKind::read)? == ChangeKind::Released {
            break;
        }
    }
    Ok(since)
}

fn group(t: &Transaction<'_>, id: i64, now: Timestamp) -> Result<PendingGroup> {
    let members = t
        .prepare_cached(
            "SELECT i.*, d.attempts, d.revision AS told_revision, d.status AS told_status, d.severity AS told_severity, d.again AS told_again, d.refs,
                    d.heard, d.knows, d.tell_at, ifnull(d.late_at <= ?2 AND i.silenced_by IS NULL, 0) AS due, d.continued, d.back_as,
                    (SELECT count(*) FROM changes WHERE incident_id = i.id AND kind = 'silenced') AS silences
             FROM known_deliveries d JOIN known_incidents i ON i.id = d.incident_id
             WHERE d.shared_id = ?1 AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
             ORDER BY i.status = 'open' DESC, i.status = 'notice' DESC,
                      i.severity = 'critical' DESC, i.severity = 'warning' DESC, i.id",
        )?
        .query_map(params![id, now.as_millisecond()], pending)?
        .collect::<std::result::Result<_, _>>()?;
    Ok(
        t.prepare_cached("SELECT * FROM shared_messages WHERE id = ?1")?
            .query_row(params![id], |row| {
                Ok(PendingGroup {
                    id,
                    nature: required(row, "nature", parse)?,
                    refs: json(row, "refs")?,
                    again: row.get("again")?,
                    sounded: None,
                    grown: row.get("grown")?,
                    members,
                })
            })?,
    )
}

/// Writes down what a destination knows now. The delivery may be gone, if its incident
/// was silenced and ended while the message was on its way: it is needed again, to
/// tell the end.
#[hotpath::measure]
fn told(
    t: &Transaction<'_>,
    destination: &str,
    pending: &Pending,
    refs: &[String],
    shared: Option<i64>,
) -> Result<()> {
    let incident = &pending.incident;
    // If somebody silenced it since, what it had heard before no longer counts, nor that
    // it was worse than when they did.
    // This is for each message, and to prepare it again takes longer than to do it.
    let mut last = t.prepare_cached(
        // With `max`, the severity is the one of that row.
        "SELECT count(*) AS silences, max(id), severity FROM changes
         WHERE incident_id = ?1 AND kind = 'silenced'",
    )?;
    let (silences, silenced) = last.query_row(params![incident.id], |row| {
        let severity: Option<Severity> = optional(row, "severity", parse)?;
        Ok((row.get::<_, i64>("silences")?, severity))
    })?;
    let same = silences == pending.silences;
    let heard = pending.heard.filter(|_| same);
    let silenced = silenced.filter(|_| !same);
    let severity = silenced.map_or(incident.severity, |at| incident.severity.min(at));
    let mut write = t.prepare_cached(
        "INSERT INTO deliveries (incident_id, destination, revision, status, severity, refs,
                                 next_attempt_at, shared_id, heard, knows, tell_at)
         SELECT id, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10 FROM incidents
         WHERE id = ?1 AND NOT EXISTS (
             SELECT 1 FROM withdrawn WHERE incident_id = ?1 AND destination = ?2)
         ON CONFLICT DO UPDATE SET
             revision = excluded.revision, refs = excluded.refs,
             -- If it had to be told again since, this message does not count.
             status = iif(again > ?11, NULL, excluded.status),
             severity = iif(again > ?11, NULL, excluded.severity),
             again = max(again - ?11, 0),
             heard = excluded.heard, knows = excluded.knows,
             tell_at = excluded.tell_at, next_attempt_at = 0,
             attempts = 0, last_error = NULL, failed_as = NULL,
             -- It may have changed while the message was on its way, which has it now.
             moved = 0",
    )?;
    let written = write.execute(params![
        incident.id,
        destination,
        pending.revision,
        incident.status.as_str(),
        severity.as_str(),
        to_json(&refs)?,
        shared,
        heard.map(Severity::as_str),
        pending.knows && same,
        pending.tell_at.map(Timestamp::as_millisecond),
        pending.again,
    ])?;
    if written == 0 {
        // Another one took its place while a new message was on its way.
        t.prepare_cached(
            "UPDATE deliveries
             SET refs = ?3, status = iif(again > ?6, NULL, ?4),
                 severity = iif(again > ?6, NULL, ?5), again = max(again - ?6, 0)
             WHERE destination = ?2 AND status IS NULL
               AND incident_id = (SELECT taken_by FROM withdrawn
                                  WHERE incident_id = ?1 AND destination = ?2)",
        )?
        .execute(params![
            incident.id,
            destination,
            to_json(&refs)?,
            incident.status.as_str(),
            severity.as_str(),
            pending.again,
        ])?;
    }
    Ok(())
}

fn delete_ended(t: &Transaction<'_>, before: Timestamp, waiting: bool) -> Result<usize> {
    let before = before.as_millisecond();
    let deleted = t
        .prepare_cached(
            "DELETE FROM incidents WHERE status <> 'open' AND last_seen < ?1
                 AND (resolved_at IS NULL OR resolved_at < ?1)
                 AND (?2 OR NOT EXISTS (
                     SELECT 1 FROM known_deliveries d WHERE d.incident_id = incidents.id
                         AND (d.revision < incidents.revision OR d.late_at IS NOT NULL)))",
        )?
        .execute(params![before, waiting])?;
    t.prepare_cached(
        "DELETE FROM shared_messages WHERE joined_at < ?1 AND NOT EXISTS (
             SELECT 1 FROM deliveries WHERE shared_id = shared_messages.id)",
    )?
    .execute(params![before])?;
    Ok(deleted)
}

fn tally(row: &Row<'_>) -> rusqlite::Result<Tally> {
    Ok(Tally {
        status: required(row, "status", status)?,
        nature: required(row, "nature", parse)?,
        severity: required(row, "severity", parse)?,
        source: row.get("source")?,
        acknowledged: row.get("acknowledged")?,
        silenced: row.get("silenced")?,
        count: row.get::<_, u32>("count")? as usize,
    })
}

fn matching<T>(
    t: &Transaction<'_>,
    open: bool,
    filter: &Filter,
    page: Page,
    columns: &'static str,
    read: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let sort = page.sort.map(|sort| sort.sql("") + ", ");
    let sort = sort.unwrap_or_default();
    let mut statement = t.prepare_cached(&format!(
        "SELECT {columns} FROM alert_filters
         WHERE (status = 'open') = ?1
           AND (?2 IS NULL OR nature = ?2)
           AND (?3 IS NULL OR severity = ?3)
           AND (?4 IS NULL OR source = ?4)
           AND (?5 IS NULL OR status = ?5)
           AND (?8 IS NULL OR (acknowledged_by IS NOT NULL) = ?8)
           AND (?9 IS NULL OR (silenced_by IS NOT NULL) = ?9)
           AND source NOT IN (SELECT value FROM json_each(?7))
           AND (?10 IS NULL OR ?10 IN (SELECT value FROM json_each(servers)))
           AND (?11 IS NULL OR ?11 IN (SELECT value FROM json_each(software)))
           AND (?12 IS NULL OR ?12 IN (SELECT value FROM json_each(apps)))
         ORDER BY {sort}CASE WHEN ?1 THEN
                      CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END
                  END, last_seen DESC, id DESC
         LIMIT ?6 OFFSET ?13"
    ))?;
    let rows = statement.query_map(
        params![
            open,
            filter.nature.map(Nature::as_str),
            filter.severity.map(Severity::as_str),
            filter.source,
            filter.status.map(Status::as_str),
            page.limit,
            to_json(&filter.except)?,
            filter.acknowledged,
            filter.silenced,
            filter.server,
            filter.software,
            filter.app,
            page.skip
        ],
        read,
    )?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

// Keep the computed filter arrays out of the result, even when sorting before LIMIT.
const INCIDENT_COLUMNS: &str = "id, source, status, nature, severity, title, summary, service,
    labels, links, about, count, episode, recurring_since, first_seen, last_seen, resolved_at,
    returned_as, acknowledged_by, silenced_by, silenced_until";

fn incident(row: &Row<'_>) -> rusqlite::Result<Incident> {
    let mut about: Vec<Subject> = json(row, "about")?;
    about.sort();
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
        about,
        count: row.get("count")?,
        episode: row.get("episode")?,
        reminder: None,
        recurring_since: match row.get("recurring_since")? {
            Some(since) => time(since)?,
            None => time(row.get("first_seen")?)?,
        },
        first_seen: time(row.get("first_seen")?)?,
        last_seen: time(row.get("last_seen")?)?,
        resolved_at: row
            .get::<_, Option<i64>>("resolved_at")?
            .map(time)
            .transpose()?,
        returned_as: optional(row, "returned_as", parse)?,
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

/// From when each check is kept, in milliseconds: a whole hour.
fn whole_from(now: Timestamp) -> i64 {
    let from = now.checked_sub(KEPT).unwrap_or(Timestamp::MIN);
    checks::hour(from.as_millisecond())
}

fn keep_site(t: &Transaction<'_>, source: &str, reading: &Reading, now: Timestamp) -> Result<()> {
    let site = &reading.site;
    let is_known: bool = t
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM check_hours WHERE site = ?1 AND source = ?2)",
        )?
        .query_row(params![site, source], |row| row.get(0))?;
    let from = whole_from(now);
    let oldest = now.checked_sub(OLDEST).unwrap_or(Timestamp::MIN);
    let oldest = oldest.as_millisecond();
    let to = now.as_millisecond() + AHEAD.as_millis() as i64;
    let mut hours = BTreeSet::new();
    let mut new = BTreeSet::new();
    // Those with too few checks to know how often they do them.
    let mut few = BTreeSet::new();
    let copies: BTreeSet<_> = reading.checks.iter().map(|check| &check.copy).collect();
    for copy in copies {
        if last_moments(t, source, site, copy, i64::MAX / 1_000)?.len() < ENOUGH {
            few.insert(copy);
        }
    }
    let mut insert = t.prepare_cached(
        // A copy that comes back with another address says again all that it said. That may be
        // the address of one from before, and another one may have its own now. Two that check
        // it in the same microsecond, with the same result, are not expected.
        "INSERT INTO checks (site, at, source, copy, ok, took, why)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
         WHERE NOT EXISTS (SELECT 1 FROM checks
                           WHERE site = ?1 AND at = ?2 AND source = ?3
                             AND ok = ?5 AND took = ?6 AND why = ?7)
         ON CONFLICT DO NOTHING",
    )?;
    for check in &reading.checks {
        let at = check.at.as_millisecond();
        if at > to || at < oldest || is_known && at < from {
            continue;
        }
        let Check {
            copy,
            ok,
            took,
            why,
            ..
        } = check;
        let at_exactly = check.at.as_microsecond();
        if insert.execute(params![
            site,
            at_exactly,
            source,
            copy,
            ok,
            took.max(&0),
            why
        ])? > 0
        {
            hours.insert(checks::hour(at));
            new.insert(copy);
        }
    }
    let copies = copies_of(t, site)?;
    for copy in copies.iter().filter(|copy| copy.source == source) {
        // With more of them it may be known how often it checks, and so for how long the first
        // ones were true.
        if new.contains(&copy.name) && few.contains(&copy.name) {
            hours.insert(checks::hour(copy.first));
        }
    }
    for (copy, since) in &reading.missing {
        match since {
            Some(since) => t
                .prepare_cached("INSERT OR REPLACE INTO missing_checks VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![site, source, copy, since.as_microsecond()])?,
            None => t
                .prepare_cached(
                    "DELETE FROM missing_checks WHERE site = ?1 AND source = ?2 AND copy = ?3",
                )?
                .execute(params![site, source, copy])?,
        };
    }
    // Also this one and those that were not over the last time, and those without any check in between:
    // what was known goes on.
    let read_at: Option<i64> = t
        .prepare_cached("SELECT read_at FROM sites WHERE site = ?1 AND source = ?2")?
        .query_row(params![site, source], |row| row.get(0))
        .optional()?;
    let this = checks::hour(now.as_millisecond());
    let before = read_at.map(checks::hour).filter(|before| *before <= this);
    // The older ones have their own way below: there may be a year with nothing in it.
    let first = before.into_iter().chain(hours.first().copied()).min();
    let first = first.map(|first| first.max(from));
    if let Some(first) = first {
        let last = hours.last().map_or(this, |last| this.max(*last));
        hours.extend((first..=last).step_by(HOUR as usize));
    }
    for hour in &hours {
        let mut hour = *hour;
        let mut is_known = count_hour(t, source, site, &copies, hour, hour >= from, now)?;
        while is_known && hour + HOUR < from && !hours.contains(&(hour + HOUR)) {
            hour += HOUR;
            is_known = count_hour(t, source, site, &copies, hour, false, now)?;
        }
    }
    keep_seen(t, source, reading, &copies, now)
}

/// Writes again what an hour was like, from its checks, and says whether its end is known.
fn count_hour(
    t: &Transaction<'_>,
    source: &str,
    site: &str,
    copies: &[CopyOf],
    hour: i64,
    is_whole: bool,
    now: Timestamp,
) -> Result<bool> {
    t.prepare_cached(
        "INSERT INTO check_hours (site, hour, source, checks, ok, took, slowest)
         SELECT ?1, ?2, ?3, count(*), sum(ok), coalesce(sum(took) FILTER (WHERE ok), 0),
                coalesce(max(took) FILTER (WHERE ok), 0)
         FROM checks WHERE site = ?1 AND at >= ?4 AND at < ?5 AND source = ?3
         HAVING count(*) > 0
         ON CONFLICT DO UPDATE SET checks = excluded.checks, ok = excluded.ok,
             took = excluded.took, slowest = excluded.slowest",
    )?
    .execute(params![
        site,
        hour,
        source,
        hour * 1_000,
        (hour + HOUR) * 1_000
    ])?;
    let lines = moments(t, site, copies, hour)?;
    let mut which = checks::minutes(&lines, hour, now.as_millisecond());
    // Only what these checks say: what others said is written already.
    let goes_on = which.known >> 59 & 1 == 1;
    if !is_whole {
        // The checks of other sources in an old hour may be gone, but not what they said.
        let before = t
            .prepare_cached("SELECT known_in, up_in FROM site_hours WHERE site = ?1 AND hour = ?2")?
            .query_row(params![site, hour], |row| {
                Ok(Which {
                    known: row.get(0)?,
                    up: row.get(1)?,
                })
            })
            .optional()?;
        which = which.and(before.unwrap_or_default());
    }
    let Minutes { known, up } = which.count();
    t.prepare_cached(
        "INSERT OR REPLACE INTO site_hours (site, hour, known, up, known_in, up_in)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![site, hour, known, up, which.known, which.up])?;
    Ok(goes_on)
}

/// A copy of a source, with its first and last checks of a website that are kept.
struct CopyOf {
    source: String,
    name: String,
    first: i64,
    last: i64,
}

/// From one to the next one, as each of them may have thousands of checks.
fn copies_of(t: &Transaction<'_>, site: &str) -> Result<Vec<CopyOf>> {
    let mut next = t.prepare_cached(
        "SELECT source, copy, at / 1000 FROM checks
         WHERE site = ?1 AND (source, copy) > (?2, ?3)
         ORDER BY source, copy, at LIMIT 1",
    )?;
    let mut last = t.prepare_cached(
        "SELECT max(at) / 1000 FROM checks WHERE site = ?1 AND source = ?2 AND copy = ?3",
    )?;
    let mut copies: Vec<CopyOf> = Vec::new();
    loop {
        let (source, name) = copies
            .last()
            .map_or(("", ""), |copy| (&copy.source, &copy.name));
        let found = next
            .query_row(params![site, source, name], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        let Some((source, name, first)) = found else {
            return Ok(copies);
        };
        let last = last.query_row(params![site, source, name], |row| row.get(0))?;
        copies.push(CopyOf {
            source,
            name,
            first,
            last,
        });
    }
}

/// What each copy of each source saw in an hour, and for some time before.
fn moments(
    t: &Transaction<'_>,
    site: &str,
    copies: &[CopyOf],
    hour: i64,
) -> Result<Vec<Vec<Moment>>> {
    let end = hour + HOUR;
    let mut lines: BTreeMap<(String, String), Vec<Moment>> = BTreeMap::new();
    let mut statement = t.prepare_cached(
        "SELECT source, copy, at, ok FROM checks WHERE site = ?1 AND at >= ?2 AND at < ?3
         ORDER BY at",
    )?;
    let from = (hour - checks::BEFORE) * 1_000;
    let mut rows = statement.query(params![site, from, end * 1_000])?;
    while let Some(row) = rows.next()? {
        let moment = Moment {
            at: row.get::<_, i64>(2)?.div_euclid(1_000),
            ok: row.get(3)?,
        };
        lines
            .entry((row.get(0)?, row.get(1)?))
            .or_default()
            .push(moment);
    }
    // One may check it every few hours, whatever the others do.
    let kept = hour - KEPT.as_millis() as i64;
    for copy in copies {
        let which = (copy.source.clone(), copy.name.clone());
        let is_enough = lines.get(&which).is_some_and(|line| line.len() > 1);
        if !is_enough && copy.first < end && copy.last >= kept {
            // All of them, or there may be too few to know how often it checks.
            let mut line = last_moments(t, &copy.source, site, &copy.name, end)?;
            if line.len() < ENOUGH {
                line.extend(next_moments(t, copy, site, end, ENOUGH - line.len())?);
            }
            if !line.is_empty() {
                lines.insert(which, line);
            }
        }
    }
    Ok(lines.into_values().collect())
}

/// How many checks tell how often a copy does them.
const ENOUGH: usize = 5;

/// The first checks of a copy from `start` on.
fn next_moments(
    t: &Transaction<'_>,
    copy: &CopyOf,
    site: &str,
    start: i64,
    count: usize,
) -> Result<Vec<Moment>> {
    let mut statement = t.prepare_cached(
        "SELECT at / 1000, ok FROM checks INDEXED BY checks_by_copy
         WHERE site = ?1 AND source = ?2 AND copy = ?3 AND at >= ?4
         ORDER BY at LIMIT ?5",
    )?;
    let which = params![site, copy.source, copy.name, start * 1_000, count as i64];
    let moments = statement.query_map(which, |row| {
        Ok(Moment {
            at: row.get(0)?,
            ok: row.get(1)?,
        })
    })?;
    Ok(moments.collect::<std::result::Result<_, _>>()?)
}

/// The last checks of a copy before `end`. Some of them, to know how often it checks also
/// if it has just come back.
fn last_moments(
    t: &Transaction<'_>,
    source: &str,
    site: &str,
    copy: &str,
    end: i64,
) -> Result<Vec<Moment>> {
    let mut statement = t.prepare_cached(
        "SELECT at / 1000, ok FROM checks INDEXED BY checks_by_copy
         WHERE site = ?1 AND source = ?2 AND copy = ?3 AND at < ?4
         ORDER BY at DESC LIMIT ?5",
    )?;
    let which = params![site, source, copy, end * 1_000, ENOUGH as i64];
    let moments = statement.query_map(which, |row| {
        Ok(Moment {
            at: row.get(0)?,
            ok: row.get(1)?,
        })
    })?;
    let mut moments: Vec<_> = moments.collect::<std::result::Result<_, _>>()?;
    moments.reverse();
    Ok(moments)
}

/// How the website is now, from the last checks of each copy: one that reaches it is enough.
fn keep_seen(
    t: &Transaction<'_>,
    source: &str,
    reading: &Reading,
    copies: &[CopyOf],
    now: Timestamp,
) -> Result<()> {
    let site = &reading.site;
    let mut gaps = BTreeMap::new();
    let mut newest: Vec<(String, (Moment, i64, String))> = Vec::new();
    for copy in copies.iter().filter(|copy| copy.source == source) {
        let moments = last_moments(t, source, site, &copy.name, copy.last + 1)?;
        let Some(last) = moments.last() else { continue };
        let (took, why) = t
            .prepare_cached(
                "SELECT took, why FROM checks INDEXED BY checks_by_copy
                 WHERE site = ?1 AND source = ?2 AND copy = ?3 AND at >= ?4
                 ORDER BY at DESC LIMIT 1",
            )?
            .query_row(params![site, source, copy.name, last.at * 1_000], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        newest.push((copy.name.clone(), (*last, took, why)));
        gaps.insert(copy.name.clone(), checks::gap(&moments));
    }
    let last_at = newest.iter().map(|(_, (moment, ..))| moment.at).max();
    // A copy that stopped says nothing of now, each one by how often it checks. If all of them
    // did, how it was then.
    let is_true = |(copy, (moment, ..)): &(String, (Moment, i64, String)), at: i64| {
        checks::is_true(moment.at, gaps[copy], at)
    };
    let now_at = now.as_millisecond();
    let at = if newest.iter().any(|one| is_true(one, now_at)) {
        Some(now_at)
    } else {
        last_at
    };
    newest.retain(|one| at.is_some_and(|at| is_true(one, at)));
    let ok = newest.iter().any(|(_, (moment, ..))| moment.ok);
    newest.retain(|(_, (moment, ..))| moment.ok == ok);
    newest.sort_by_key(|(_, (moment, ..))| moment.at);
    let copies: Vec<_> = newest.iter().map(|(copy, _)| copy.clone()).collect();
    let gap = copies.iter().map(|copy| gaps[copy]).max().unwrap_or(0);
    // Not from the last check of all: it may be of one that says something else.
    let until = newest
        .iter()
        .map(|(copy, (moment, ..))| moment.at + checks::lasts(gaps[copy]));
    let until = until.max();
    let said = newest.into_iter().map(|(_, last)| last);
    let said = said.max_by_key(|(moment, ..)| moment.at);
    let before = t
        .prepare_cached("SELECT * FROM sites WHERE site = ?1 AND source = ?2")?
        .query_row(params![site, source], seen)
        .optional()?;
    let last = before.as_ref().and_then(|before| before.last.as_ref());
    let same = last.filter(|last| last.ok == ok);
    // Those of the last copy that says the same as the website, and is not from long ago.
    let met = reading.conditions.iter().filter(|(copy, met)| {
        copies.contains(copy) && !met.is_empty() && met.iter().all(|one| one.ok) == ok
    });
    let met = met.max_by_key(|(copy, _)| copies.iter().position(|one| one == copy));
    let conditions: &[_] = match (met, &before) {
        (Some((_, met)), _) => met,
        (None, Some(before)) if same.is_some() => &before.conditions,
        // Better none than those that say the opposite.
        _ => &[],
    };
    // It may have been up between two times that it was read.
    let reached: Option<i64> = t
        .prepare_cached("SELECT max(at) / 1000 FROM checks WHERE site = ?1 AND source = ?2 AND ok")?
        .query_row(params![site, source], |row| row.get(0))?;
    let same = same.filter(|last| ok || reached <= Some(last.since.as_millisecond()));
    let since = match same {
        Some(last) => Some(last.since.as_millisecond()),
        None if ok => up_since(t, source, site, &copies)?.or(last_at),
        None => down_since(t, source, site, &gaps)?.or(last_at),
    };
    let from = same.map(|last| last.at.as_millisecond());
    // Nobody knows how it was while nobody checked it.
    let since = since.max(heard_since(t, source, site, from, gap)?);
    // Those checks may be gone.
    let reached = reached.or(last
        .and_then(|last| last.reached)
        .map(Timestamp::as_millisecond));
    let (took, why) = said.map_or((None, String::new()), |(_, took, why)| (Some(took), why));
    t.prepare_cached(
        "INSERT OR REPLACE INTO sites (site, source, name, team, read_at, checked_at,
                                       true_until, gap, ok, since, reached, took, why, conditions,
                                       certificate_until)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )?
    .execute(params![
        site,
        source,
        reading.name,
        reading.team,
        now.as_millisecond(),
        last_at,
        until,
        gap,
        ok,
        since,
        reached,
        took.filter(|_| ok),
        why,
        to_json(&conditions)?,
        reading.certificate_until.map(Timestamp::as_millisecond),
    ])?;
    Ok(())
}

/// Since when it is up: since the first of these copies reached it.
fn up_since(
    t: &Transaction<'_>,
    source: &str,
    site: &str,
    copies: &[String],
) -> Result<Option<i64>> {
    let mut statement = t.prepare_cached(
        "SELECT min(at) / 1000 FROM checks
         WHERE site = ?1 AND source = ?2 AND copy = ?3 AND ok
             AND at > coalesce((SELECT max(at) FROM checks
                                WHERE site = ?1 AND source = ?2 AND copy = ?3 AND NOT ok), 0)",
    )?;
    let mut found = Vec::new();
    for copy in copies {
        let since: Option<i64> =
            statement.query_row(params![site, source, copy], |row| row.get(0))?;
        found.extend(since);
    }
    Ok(found.into_iter().min())
}

/// Since when it is down: since what the last copy that reached it said was no longer true.
/// One that never did may have started while it was down already.
fn down_since(
    t: &Transaction<'_>,
    source: &str,
    site: &str,
    gaps: &BTreeMap<String, i64>,
) -> Result<Option<i64>> {
    let mut statement = t.prepare_cached(
        "SELECT reached / 1000,
                (SELECT min(at) FROM checks
                 WHERE site = ?1 AND source = ?2 AND copy = one.copy
                     AND at > coalesce(reached, 0)) / 1000,
                copy
         FROM (SELECT copy, max(at) FILTER (WHERE ok) AS reached FROM checks
               WHERE site = ?1 AND source = ?2 GROUP BY copy) one",
    )?;
    let copies = statement.query_map(params![site, source], |row| {
        Ok((
            row.get::<_, Option<i64>>(0)?,
            row.get::<_, Option<i64>>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let (mut last, mut first) = (None, None);
    for copy in copies {
        match copy? {
            (Some(reached), failed, copy) => {
                let gap = gaps.get(&copy).copied().unwrap_or_default();
                let until = reached + checks::lasts(gap);
                last = last.max(Some(failed.map_or(until, |failed| failed.min(until))));
            }
            (None, failed, _) => first = [first, failed].into_iter().flatten().min(),
        }
    }
    Ok(last.or(first))
}

/// The first check after the last time that nobody checked it for long, if there was one
/// since the check of `from`, which may no longer be kept.
fn heard_since(
    t: &Transaction<'_>,
    source: &str,
    site: &str,
    from: Option<i64>,
    gap: i64,
) -> Result<Option<i64>> {
    let least = checks::lasts(gap).max(checks::SILENCE);
    let since = t
        .prepare_cached(
            "SELECT max(at) / 1000 FROM (
                 SELECT at, lag(at) OVER (ORDER BY at) AS before FROM checks
                 WHERE site = ?1 AND source = ?2 AND at >= coalesce(?3, 0))
             WHERE at - coalesce(before, ?3) > ?4",
        )?
        .query_row(
            params![site, source, from.map(|from| from * 1_000), least * 1_000],
            |row| row.get(0),
        )?;
    Ok(since)
}

fn seen(row: &Row<'_>) -> rusqlite::Result<Seen> {
    let at = |name| row.get::<_, Option<i64>>(name)?.map(time).transpose();
    let last = match at("checked_at")? {
        Some(checked) => Some(Last {
            at: checked,
            ok: row.get("ok")?,
            since: at("since")?.unwrap_or(checked),
            reached: at("reached")?,
            took: row.get("took")?,
            why: row.get("why")?,
            gap: row.get("gap")?,
            until: at("true_until")?.unwrap_or(checked),
        }),
        None => None,
    };
    Ok(Seen {
        site: row.get("site")?,
        source: row.get("source")?,
        name: row.get("name")?,
        team: row.get("team")?,
        read_at: time(row.get("read_at")?)?,
        last,
        conditions: json(row, "conditions")?,
        certificate_until: at("certificate_until")?,
    })
}

/// Of those that are kept in microseconds.
fn exact(at: i64) -> rusqlite::Result<Timestamp> {
    Timestamp::from_microsecond(at).map_err(corrupt)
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
    use crate::store::suite::{at, details, send, share};

    async fn new() -> Sqlite {
        Sqlite::in_memory().unwrap()
    }

    crate::store_suite!(new);

    #[test]
    fn the_last_ones_of_a_source_are_found_without_those_of_others() {
        let store = Sqlite::in_memory().unwrap();
        let connection = store.connection.lock().unwrap();
        let plan = format!("EXPLAIN QUERY PLAN {LAST_OF_SOURCE}");
        let plan: String = connection
            .query_row(&plan, params![9, "a", 9], |row| row.get("detail"))
            .unwrap();
        assert!(
            plan.contains("incidents_source (source=? AND id<?)"),
            "{plan}"
        );
    }

    #[test]
    fn a_database_of_another_version_is_left_alone() {
        let name = format!("alertfold-{}-version.db", std::process::id());
        let path = std::env::temp_dir().join(name);
        drop(Sqlite::open(&path).unwrap());
        let version = |set: Option<i64>| -> i64 {
            let connection = Connection::open(&path).unwrap();
            if let Some(version) = set {
                let set = connection.pragma_update(None, "user_version", version);
                set.unwrap();
            }
            let read = connection.query_row("PRAGMA user_version", [], |row| row.get(0));
            read.unwrap()
        };
        let current = version(None);
        drop(Sqlite::open(&path).unwrap());
        for (other, why) in [(4, "before the first release"), (current + 1, "newer")] {
            version(Some(other));
            let error = Sqlite::open(&path).err().unwrap().to_string();
            assert!(error.contains(why), "{error}");
            assert_eq!(version(None), other);
        }
        for end in ["db", "db-wal", "db-shm"] {
            let _ = std::fs::remove_file(path.with_extension(end));
        }
    }

    #[tokio::test]
    async fn several_urgent_ones_update_their_group_once() {
        let store = Sqlite::in_memory().unwrap();
        let wait = "wait_seconds = 300";
        let keys = ["a", "b", "c"];
        for key in keys {
            send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
        }
        share(&store, wait, 0).await;
        let count = "CREATE TEMP TABLE updates (id INTEGER);
            CREATE TEMP TRIGGER counts AFTER UPDATE OF not_before ON shared_messages
            BEGIN INSERT INTO updates VALUES (new.id); END;";
        store.run(|t| Ok(t.execute_batch(count)?)).await.unwrap();
        for key in keys {
            send(&store, Event::Firing(details(key, Severity::Critical)), 5).await;
        }
        share(&store, wait, 5).await;
        let updates: i64 = store
            .run(|t| Ok(t.query_row("SELECT count(*) FROM updates", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(updates, 1);
    }

    #[tokio::test]
    async fn several_critical_ones_update_a_message_that_was_sent_once() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let group = crate::store::suite::next_group(&store, 0).await.unwrap();
        let told = store.group_delivered("ops", group, vec!["m1".into()], at(300));
        told.await.unwrap();
        let count = "CREATE TEMP TABLE updates (id INTEGER);
            CREATE TEMP TRIGGER counts AFTER UPDATE OF not_before ON shared_messages
            BEGIN INSERT INTO updates VALUES (new.id); END;";
        store.run(|t| Ok(t.execute_batch(count)?)).await.unwrap();
        for key in ["b", "c", "d"] {
            send(&store, Event::Firing(details(key, Severity::Critical)), 5).await;
        }
        share(&store, "", 5).await;
        let updates: i64 = store
            .run(|t| Ok(t.query_row("SELECT count(*) FROM updates", [], |r| r.get(0))?))
            .await
            .unwrap();
        // Once for each that joins, and once for all.
        assert_eq!(updates, 4);
    }

    #[tokio::test]
    async fn what_failed_before_an_update_waits_for_its_retry() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        // Nobody wrote down how severe it was.
        let failed = "UPDATE deliveries SET attempts = 1, next_attempt_at = ?1";
        let retry = at(900).as_millisecond();
        let failed = store.run(move |t| Ok(t.execute(failed, params![retry])?));
        failed.await.unwrap();
        send(&store, Event::Firing(details("a", Severity::Critical)), 5).await;
        share(&store, "", 5).await;
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    }

    #[tokio::test]
    async fn a_group_is_deleted_after_its_incidents() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let count = async || {
            store
                .run(|t| Ok(t.query_row("SELECT count(*) FROM shared_messages", [], |r| r.get(0))?))
                .await
                .unwrap()
        };
        store.give_up(at(10)).await.unwrap();
        let left: i64 = count().await;
        assert_eq!(left, 1);
        send(&store, Event::resolved("a"), 1).await;
        store.give_up(at(10)).await.unwrap();
        let left: i64 = count().await;
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn a_group_whose_incidents_were_pruned_is_not_recreated() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let group = crate::store::suite::next_group(&store, 0).await.unwrap();
        send(&store, Event::resolved("db-1"), 1).await;
        assert_eq!(store.give_up(at(10)).await.unwrap(), 1);
        store
            .group_delivered("ops", group, vec!["m1".into()], at(10))
            .await
            .unwrap();
        let left: i64 = store
            .run(|t| Ok(t.query_row("SELECT count(*) FROM shared_messages", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn a_group_keeps_its_receipt_when_a_new_member_replaces_a_pruned_one() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let group = crate::store::suite::next_group(&store, 0).await.unwrap();
        send(&store, Event::resolved("db-1"), 1).await;
        send(
            &store,
            Event::Firing(details("app-1", Severity::Warning)),
            2,
        )
        .await;
        share(&store, "", 2).await;
        assert_eq!(store.give_up(at(10)).await.unwrap(), 1);
        store
            .group_delivered("ops", group, vec!["m1".into()], at(10))
            .await
            .unwrap();
        let next = crate::store::suite::next_group(&store, 10).await.unwrap();
        assert_eq!(next.refs, ["m1"]);
        assert_eq!(next.members.len(), 1);
        assert_eq!(next.members[0].incident.title, "app-1 is down");
    }

    #[tokio::test]
    async fn a_resurrected_group_gets_no_key_when_its_server_gets_a_name() {
        let store = Sqlite::in_memory().unwrap();
        let rules = "by = [\"server\"]";
        let down = details("db-1", Severity::Warning).about(SubjectKind::Server, "10.20.0.31");
        send(&store, Event::Firing(down), 0).await;
        share(&store, rules, 0).await;
        let group = crate::store::suite::next_group(&store, 0).await.unwrap();
        let id = group.members[0].incident.id;
        assert!(crate::store::suite::act(&store, id, Action::Silence(None), 1).await);
        send(&store, Event::resolved("db-1"), 2).await;
        assert_eq!(store.prune(at(1)).await.unwrap(), 0);
        let told = store.group_delivered("ops", group, vec!["m1".into()], at(3));
        told.await.unwrap();

        let server = crate::settings::Server {
            name: "db-1".into(),
            aliases: vec!["10.20.0.31".into()],
            sites: Vec::new(),
        };
        let known = Known::new(&[server]).unwrap();
        store.rename(known).await.unwrap();
        share(&store, rules, 4).await;
        let key: String = store
            .run(|t| Ok(t.query_row("SELECT key FROM shared_messages", [], |row| row.get(0))?))
            .await
            .unwrap();
        assert_eq!(key, "");
    }

    #[tokio::test]
    async fn what_was_heard_is_forgotten_if_it_is_not_known_where() {
        for (key, expected) in [("[{\"server\":[\"db-1\"]}]", Some("critical")), ("", None)] {
            let store = Sqlite::in_memory().unwrap();
            let rules = "by = [\"server\"]";
            let down = || {
                let details = details("a", Severity::Warning);
                Event::Firing(details.about(SubjectKind::Server, "db-1"))
            };
            send(&store, down(), 0).await;
            share(&store, rules, 0).await;
            let group = crate::store::suite::next_group(&store, 0).await.unwrap();
            let told = store.group_delivered("ops", group, vec!["m1".into()], at(0));
            told.await.unwrap();
            store
                .run(move |t| {
                    t.execute("UPDATE deliveries SET heard = 'critical'", [])?;
                    t.execute("UPDATE shared_messages SET key = ?1", params![key])?;
                    Ok(())
                })
                .await
                .unwrap();
            send(&store, Event::resolved("a"), 1).await;
            send(&store, down(), 2).await;
            share(&store, rules, 2).await;
            let heard: Option<String> = store
                .run(|t| {
                    let last = "SELECT heard FROM deliveries ORDER BY incident_id DESC LIMIT 1";
                    Ok(t.query_row(last, [], |row| row.get(0))?)
                })
                .await
                .unwrap();
            assert_eq!(heard.as_deref(), expected, "{key}");
        }
    }

    #[tokio::test]
    async fn a_resurrected_group_rejects_joins_near_the_epoch() {
        let store = Sqlite::in_memory().unwrap();
        send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
        share(&store, "", 0).await;
        let group = crate::store::suite::next_group(&store, 0).await.unwrap();
        let (group_id, id) = (group.id, group.members[0].incident.id);
        assert!(crate::store::suite::act(&store, id, Action::Silence(None), 1).await);
        send(&store, Event::resolved("db-1"), 2).await;
        // Deletes the group (joined_at = 0) while keeping db-1 (resolved_at = 2).
        assert_eq!(store.prune(at(1)).await.unwrap(), 0);
        store
            .group_delivered("ops", group, vec!["m1".into()], at(3))
            .await
            .unwrap();
        // Assert the stored times directly, and match `rules.key` (`"[]"`) so
        // `share()` below exercises timestamp expiration rather than the empty key.
        let times: (i64, i64) = store
            .run(move |t| {
                let times = t.query_row(
                    "SELECT created_at, joined_at FROM shared_messages WHERE id = ?1",
                    params![group_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                t.execute(
                    "UPDATE shared_messages SET key = '[]' WHERE id = ?1",
                    params![group_id],
                )?;
                Ok(times)
            })
            .await
            .unwrap();
        let min = Timestamp::MIN.as_millisecond();
        assert_eq!(times, (min, min));
        send(
            &store,
            Event::Firing(details("app-1", Severity::Warning)),
            3,
        )
        .await;
        share(&store, "", 3).await;
        let end = crate::store::suite::next_group(&store, 3).await.unwrap();
        assert_eq!(end.refs, ["m1"]);
        assert_eq!(end.members.len(), 1);
        assert_eq!(end.members[0].incident.status, Status::Resolved);
    }
}
