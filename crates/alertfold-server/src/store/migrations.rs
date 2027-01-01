//! Brings a database to the schema of this version, when Alertfold starts.
//!
//! `schema.sql` is the first schema that was released and never changes. What came
//! after is in [`MIGRATIONS`], and a new database goes through all of them too: it
//! cannot end up different from one that was updated.

use std::{
    ffi::OsString,
    fs::{self, File},
    path::{Path, PathBuf},
};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use tracing::info;

use super::{Result, StoreError};

const FIRST: &str = include_str!("schema.sql");
const FIRST_VERSION: i64 = 5;

/// Each one goes from a schema to the next, the first of them from 5 to 6. One that
/// was released never changes: a mistake is fixed in another.
///
/// Foreign keys are off while they run, so that a table can be made again without
/// deleting what refers to it. They are checked at the end.
const MIGRATIONS: &[&str] = &[
    // 6: what comes back again and again.
    "-- Which time in a row it opened, and when the first of them was.
     ALTER TABLE incidents ADD COLUMN episode INTEGER NOT NULL DEFAULT 1;
     ALTER TABLE incidents ADD COLUMN recurring_since INTEGER;
     -- How severe it was when it came back, if it did.
     ALTER TABLE incidents ADD COLUMN returned_as TEXT;
     CREATE INDEX incidents_key ON incidents (source, key, id);
     -- The most severe that was told with a sound, of all the times in a row.
     ALTER TABLE deliveries ADD COLUMN heard TEXT;
     -- Whether it was told, with a sound, that it keeps coming back.
     ALTER TABLE deliveries ADD COLUMN knows INTEGER NOT NULL DEFAULT 0;
     -- How severe it was when the destination heard that it came back, if it did. Not
     -- all of them hear of each time.
     ALTER TABLE deliveries ADD COLUMN back_as TEXT;
     -- When to tell what was left for later.
     ALTER TABLE deliveries ADD COLUMN tell_at INTEGER;
     -- A delivery and when to tell what was left for later, if it still has to be:
     -- not of one that is silenced, or that came back since,
     -- if the destination hears of that. What decides what to
     -- send, and when, reads them from here.
     CREATE VIEW known_deliveries AS
     SELECT d.*, CASE WHEN d.tell_at IS NOT NULL
         AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
         AND NOT EXISTS (
             SELECT 1 FROM incidents n JOIN deliveries o ON o.incident_id = n.id
             WHERE n.source = i.source AND n.key = i.key AND n.id > i.id
               AND n.status <> 'notice' AND o.destination = d.destination)
         THEN d.tell_at END AS late_at,
         -- Whether another message of the destination tells how it came back.
         d.back_as IS NOT NULL AND EXISTS (
             SELECT 1 FROM known_incidents n JOIN deliveries o ON o.incident_id = n.id
             WHERE n.source = i.source AND n.key = i.key AND n.id > i.id
               AND n.status <> 'notice' AND o.destination = d.destination
               AND (o.status IS NOT NULL OR n.silenced_by IS NULL)) AS continued
     FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id;",
    // 7: urgent alerts that join a group that failed.
    "-- Whether one of them already skipped the wait, since something was last delivered.
     ALTER TABLE shared_messages ADD COLUMN tried_early INTEGER NOT NULL DEFAULT 0;",
    // 8: groups that grow.
    "-- How many were open, at most, when it was last told with a sound.
     ALTER TABLE shared_messages ADD COLUMN grown INTEGER NOT NULL DEFAULT 0;
     -- Nobody is told now of what they already saw grow.
     UPDATE shared_messages SET grown = (
         SELECT count(*) FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id
         WHERE d.shared_id = shared_messages.id AND d.status = 'open'
           AND i.status = 'open' AND i.silenced_by IS NULL AND NOT d.knows);",
    // 9: what incidents are about.
    "CREATE TABLE subjects (
         incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
         kind TEXT NOT NULL,
         value TEXT NOT NULL,
         -- What was said that is this server, as a list, if it was not only its name.
         hosts TEXT,
         PRIMARY KEY (incident_id, kind, value)
     ) STRICT, WITHOUT ROWID;
     CREATE INDEX subjects_value ON subjects (kind, value);
     DROP VIEW known_incidents;
     CREATE VIEW known_incidents AS
     SELECT i.*, s.author AS silenced_by, s.until AS silenced_until,
         (SELECT json_group_array(json_object('kind', kind, 'value', value))
          FROM subjects WHERE incident_id = i.id) AS about
     FROM incidents i LEFT JOIN silences s
         ON s.source = i.source AND s.key = i.key AND i.status = 'open'
         AND (s.severity = 'critical' OR i.severity = 'info' OR i.severity = s.severity);",
    // 10: messages of what is not about the same as before.
    "-- 1 if something got another name, 2 if some alert `moved`, and 3 if both.
     ALTER TABLE shared_messages ADD COLUMN renamed INTEGER NOT NULL DEFAULT 0;
     -- Its key with the names of now, if something got another one.
     ALTER TABLE shared_messages ADD COLUMN new_key TEXT;
     -- Until when it waits for others if nothing in it is urgent.
     ALTER TABLE shared_messages ADD COLUMN wait_until INTEGER NOT NULL DEFAULT 0;
     UPDATE shared_messages SET wait_until = not_before;
     -- Whether it is about something else since it got its message, which did not tell it.
     ALTER TABLE deliveries ADD COLUMN moved INTEGER NOT NULL DEFAULT 0;
     -- The last time of the same problem, if the message told it and this took its place,
     -- and what it told of it: {incident, status, severity, heard, knows}.
     ALTER TABLE deliveries ADD COLUMN instead_of TEXT;
     -- How severe it was when it last could not be sent.
     ALTER TABLE deliveries ADD COLUMN failed_as TEXT;
     -- Looked at each time that something may have to be sent.
     CREATE INDEX shared_messages_renamed ON shared_messages (destination) WHERE renamed <> 0;",
    // 11: critical alerts that do not wait for the next change.
    "-- When it can tell of another critical alert, since it told of one. 0 if it never did.
     ALTER TABLE shared_messages ADD COLUMN critical_from INTEGER NOT NULL DEFAULT 0;
     -- What `not_before` was, if a critical alert brought it forward.
     ALTER TABLE shared_messages ADD COLUMN put_off_until INTEGER;",
    // 12: what is told again while its message is on its way.
    "-- How many times it has to be told as if it was new, if it shares no message.
     ALTER TABLE deliveries ADD COLUMN again INTEGER NOT NULL DEFAULT 0;
     -- How many there were of what it counts when it was last told as if it was new, and
     -- when, if it counts something.
     ALTER TABLE deliveries ADD COLUMN told_many INTEGER;
     ALTER TABLE deliveries ADD COLUMN told_many_at INTEGER;
     -- Who may not hear of an incident any more, not even if a message was on its way.
     CREATE TABLE withdrawn (
         incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
         destination TEXT NOT NULL,
         -- The one that has its message now, if there is one.
         taken_by INTEGER REFERENCES incidents (id) ON DELETE SET NULL,
         PRIMARY KEY (incident_id, destination)
     ) STRICT;
     -- Looked at each time that an incident is deleted.
     CREATE INDEX withdrawn_taken_by ON withdrawn (taken_by) WHERE taken_by IS NOT NULL;",
    // 13: what waits for a server that is down.
    "-- Until when it waits at most, if it does.
     ALTER TABLE deliveries ADD COLUMN held_until INTEGER;
     CREATE INDEX deliveries_held ON deliveries (destination) WHERE held_until IS NOT NULL;
     DROP VIEW known_deliveries;
     CREATE VIEW known_deliveries AS
     SELECT d.*, CASE WHEN d.tell_at IS NOT NULL
         AND (d.status IS NOT NULL OR i.silenced_by IS NULL)
         AND NOT EXISTS (
             SELECT 1 FROM incidents n JOIN deliveries o ON o.incident_id = n.id
             WHERE n.source = i.source AND n.key = i.key AND n.id > i.id
               AND n.status <> 'notice' AND o.destination = d.destination)
         THEN d.tell_at END AS late_at,
         -- Whether another message of the destination tells how it came back. Not while
         -- that one waits.
         d.back_as IS NOT NULL AND EXISTS (
             SELECT 1 FROM known_incidents n JOIN deliveries o ON o.incident_id = n.id
             WHERE n.source = i.source AND n.key = i.key AND n.id > i.id
               AND n.status <> 'notice' AND o.destination = d.destination
               AND o.held_until IS NULL
               AND (o.status IS NOT NULL OR n.silenced_by IS NULL)) AS continued
     FROM deliveries d JOIN known_incidents i ON i.id = d.incident_id;",
    // 14: a server that goes down again and again.
    "-- The other times that the server was down, if this message told of them before, as
     -- [[incident, whether they knew of it], ...].
     ALTER TABLE deliveries ADD COLUMN earlier TEXT;",
    // 15: what the tools say of each website, also while nothing is wrong.
    "-- How each one was the last time that its source was read.
     CREATE TABLE sites (
         site TEXT NOT NULL,
         source TEXT NOT NULL,
         name TEXT NOT NULL,
         -- Empty if it is in none.
         team TEXT NOT NULL,
         -- When the source last said that it checks it.
         read_at INTEGER NOT NULL,
         checked_at INTEGER,
         -- Until when the checks that say how it is do.
         true_until INTEGER,
         -- Usual time between two checks.
         gap INTEGER NOT NULL,
         ok INTEGER NOT NULL,
         -- Since when it is so.
         since INTEGER,
         -- The last time that it was reached, if it ever was.
         reached INTEGER,
         took INTEGER,
         why TEXT NOT NULL,
         conditions TEXT NOT NULL,
         certificate_until INTEGER,
         PRIMARY KEY (site, source)
     ) STRICT, WITHOUT ROWID;
     -- Each check of the last days. In microseconds, so that the same one read twice is
     -- one. Two copies may check at the same time.
     CREATE TABLE checks (
         site TEXT NOT NULL,
         at INTEGER NOT NULL,
         source TEXT NOT NULL,
         -- Which of the programs that answer for the source did it.
         copy TEXT NOT NULL,
         ok INTEGER NOT NULL,
         took INTEGER NOT NULL,
         why TEXT NOT NULL,
         PRIMARY KEY (site, at, source, copy)
     ) STRICT, WITHOUT ROWID;
     -- For the last ones of each copy.
     CREATE INDEX checks_by_copy ON checks (site, source, copy, at);
     -- Whose history could not be read, and since when some checks may be missing.
     CREATE TABLE missing_checks (
         site TEXT NOT NULL,
         source TEXT NOT NULL,
         copy TEXT NOT NULL,
         since INTEGER NOT NULL,
         PRIMARY KEY (site, source, copy)
     ) STRICT, WITHOUT ROWID;
     -- The same by hour, for as long as alerts are kept.
     CREATE TABLE check_hours (
         site TEXT NOT NULL,
         hour INTEGER NOT NULL,
         source TEXT NOT NULL,
         checks INTEGER NOT NULL,
         ok INTEGER NOT NULL,
         -- Of those that went well: all their time, and that of the slowest.
         took INTEGER NOT NULL,
         slowest INTEGER NOT NULL,
         PRIMARY KEY (site, hour, source)
     ) STRICT, WITHOUT ROWID;
     -- In how many minutes something is known, and in how many some source reached it.
     CREATE TABLE site_hours (
         site TEXT NOT NULL,
         hour INTEGER NOT NULL,
         known INTEGER NOT NULL,
         up INTEGER NOT NULL,
         -- Which ones they are, a bit for each: what another source says later is added.
         known_in INTEGER NOT NULL,
         up_in INTEGER NOT NULL,
         PRIMARY KEY (site, hour)
     ) STRICT, WITHOUT ROWID;",
    // 16: what several copies of the same tool say.
    "-- Only of what is open.
     CREATE TABLE copies (
         incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
         -- Empty for whoever has no name, only if others have one.
         copy TEXT NOT NULL,
         -- 0 once it said that it is over.
         failing INTEGER NOT NULL,
         -- When it last reported it, or first said that it is over.
         at INTEGER NOT NULL,
         -- What it still reports.
         said TEXT,
         PRIMARY KEY (incident_id, copy)
     ) STRICT, WITHOUT ROWID;
     -- Looked at every few minutes.
     CREATE INDEX copies_over ON copies (at) WHERE NOT failing;",
    // 17: the last ones of a source.
    "CREATE INDEX incidents_source ON incidents (source, id);",
];

/// Creates what a new database needs, or updates the one there is. Before that, one
/// that is in a file is copied next to it.
pub fn migrate(connection: &mut Connection, path: Option<&Path>) -> Result<()> {
    migrate_with(connection, path, MIGRATIONS)
}

fn migrate_with(
    connection: &mut Connection,
    path: Option<&Path>,
    migrations: &[&str],
) -> Result<()> {
    if pending(version(connection)?, migrations)?.is_none() {
        return Ok(());
    }
    // It does nothing inside a transaction.
    connection.pragma_update(None, "foreign_keys", false)?;
    update(connection, path, migrations)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    Ok(())
}

/// Nobody else can write from before the copy until the end, so the copy has all that
/// the update finds.
fn update(connection: &mut Connection, path: Option<&Path>, migrations: &[&str]) -> Result<()> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Another process may have done it while this one waited for its turn.
    let from = version(&transaction)?;
    let Some(pending) = pending(from, migrations)? else {
        return Ok(());
    };
    let copy = match path {
        Some(path) if from != 0 => Some(copy(path, from)?),
        _ => None,
    };
    let to = FIRST_VERSION + migrations.len() as i64;
    apply(&transaction, from, pending).map_err(|error| StoreError::Migration(to, error))?;
    transaction.pragma_update(None, "user_version", to)?;
    transaction.commit()?;
    if let Some(copy) = copy {
        let copy = copy.display();
        info!(from, to, %copy, "updated the database, and kept a copy of the old one");
    }
    Ok(())
}

fn version(connection: &Connection) -> Result<i64> {
    Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// What a database of this version lacks. `None` if it is up to date.
fn pending<'a>(version: i64, migrations: &'a [&'a str]) -> Result<Option<&'a [&'a str]>> {
    if version == 0 {
        return Ok(Some(migrations));
    }
    let done = usize::try_from(version - FIRST_VERSION).map_err(|_| StoreError::Older(version))?;
    let pending = migrations.get(done..).ok_or(StoreError::Newer(version))?;
    Ok((!pending.is_empty()).then_some(pending))
}

fn apply(
    transaction: &Transaction<'_>,
    from: i64,
    pending: &[&str],
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if from == 0 {
        transaction.execute_batch(FIRST)?;
    }
    for migration in pending {
        transaction.execute_batch(migration)?;
    }
    if transaction
        .prepare("PRAGMA foreign_key_check")?
        .exists([])?
    {
        return Err("something refers to a row that is not there".into());
    }
    Ok(())
}

/// Writes `alertfold.db.schema-5`, for whoever needs to go back. It only gets its
/// name once it is whole and of that version.
///
/// It reads with a connection of its own, because the one that updates is in a
/// transaction, where SQLite cannot copy.
fn copy(path: &Path, from: i64) -> Result<PathBuf> {
    let copy = beside(path, &format!(".schema-{from}"));
    let partial = beside(&copy, ".partial");
    let write = || -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // As private as the database, before there is something in it.
        File::create(&partial)?.set_permissions(fs::metadata(path)?.permissions())?;
        let name = partial.to_str().ok_or("its name is not UTF-8")?;
        let read = |path| Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY);
        read(path)?.execute("VACUUM INTO ?1", [name])?;
        let copied = version(&read(&partial)?)?;
        if copied != from {
            return Err(format!("the copy has schema {copied} and not {from}").into());
        }
        File::open(&partial)?.sync_all()?;
        Ok(fs::rename(&partial, &copy)?)
    };
    match write() {
        Ok(()) => Ok(copy),
        Err(error) => {
            let _ = fs::remove_file(&partial);
            Err(StoreError::Copy { to: copy, error })
        }
    }
}

fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(end);
    name.into()
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const ADD: &str = "ALTER TABLE incidents ADD COLUMN episode INTEGER NOT NULL DEFAULT 1;";
    /// Deleting the old table would take the messages away from their deliveries.
    const REBUILD: &str = "
        CREATE TABLE other (id INTEGER PRIMARY KEY AUTOINCREMENT, destination TEXT NOT NULL) STRICT;
        INSERT INTO other SELECT id, destination FROM shared_messages;
        DROP TABLE shared_messages;
        ALTER TABLE other RENAME TO shared_messages;";
    const ROWS: &str = "
            INSERT INTO incidents (source, key, status, nature, severity, title, summary,
                                    service, labels, links, first_seen, last_seen)
        SELECT 's', 'k', 'open', 'task', 'warning', 'Backup', '', NULL, '{}', '[]', 1, 2;
        INSERT INTO shared_messages
                         (destination, nature, key, created_at, joined_at, not_before)
        SELECT 'ops', 'task', '[]', 1, 1, 1;
        INSERT INTO deliveries (incident_id, destination, refs, next_attempt_at, shared_id)
        VALUES (1, 'ops', '[\"m1\"]', 1, 1);
        INSERT INTO changes (incident_id, kind, at, last_at, severity)
        VALUES (1, 'opened', 1, 1, 'warning');";

    /// A folder that is deleted at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let name = format!("alertfold-{}-{name}", std::process::id());
            let folder = std::env::temp_dir().join(name);
            fs::create_dir_all(&folder).unwrap();
            Self(folder)
        }

        /// A database of the first version with something in it.
        fn database(&self) -> PathBuf {
            let path = self.0.join("a.db");
            let mut connection = open(&path);
            migrate_with(&mut connection, Some(&path), &[]).unwrap();
            connection.execute_batch(ROWS).unwrap();
            path
        }

        fn files(&self) -> Vec<String> {
            let name = |file: std::io::Result<fs::DirEntry>| file.unwrap().file_name();
            let files = fs::read_dir(&self.0).unwrap().map(name);
            let mut files: Vec<_> = files.map(|name| name.into_string().unwrap()).collect();
            files.sort();
            files
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open(path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
            .unwrap();
        connection
    }

    fn text(connection: &Connection, query: &str) -> String {
        connection.query_row(query, [], |row| row.get(0)).unwrap()
    }

    fn schema(connection: &Connection) -> String {
        text(
            connection,
            "SELECT group_concat(name || ifnull(sql, ''), ';' ORDER BY name) FROM sqlite_schema",
        )
    }

    const KEPT: &str = "SELECT i.title || d.refs || d.shared_id || s.destination || c.kind
        FROM known_incidents i JOIN deliveries d ON d.incident_id = i.id
            JOIN shared_messages s ON s.id = d.shared_id JOIN changes c ON c.incident_id = i.id";

    #[test]
    fn an_update_keeps_what_there_is_and_a_copy() {
        let folder = Folder::new("update");
        let path = folder.database();
        let mut connection = open(&path);
        migrate_with(&mut connection, Some(&path), &[ADD, REBUILD]).unwrap();
        assert_eq!(version(&connection).unwrap(), 7);
        let kept = "Backup[\"m1\"]1opsopened";
        assert_eq!(text(&connection, KEPT), kept);
        assert_eq!(
            text(&connection, "SELECT episode || '' FROM known_incidents"),
            "1"
        );
        let on: bool = connection
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert!(on);

        let copy = Connection::open(folder.0.join("a.db.schema-5")).unwrap();
        assert_eq!(version(&copy).unwrap(), 5);
        assert_eq!(text(&copy, KEPT), kept);
        drop((copy, connection));

        // The next time there is nothing to do, or to copy.
        fs::remove_file(folder.0.join("a.db.schema-5")).unwrap();
        let mut connection = open(&path);
        migrate_with(&mut connection, Some(&path), &[ADD, REBUILD]).unwrap();
        drop(connection);
        assert_eq!(folder.files(), ["a.db"]);
    }

    /// One that saw the old version, and got its turn when another had updated it.
    #[test]
    fn who_comes_late_leaves_the_copy_alone() {
        let folder = Folder::new("late");
        let path = folder.database();
        let mut late = open(&path);
        migrate_with(&mut open(&path), Some(&path), &[ADD]).unwrap();
        update(&mut late, Some(&path), &[ADD]).unwrap();
        let copy = open(&folder.0.join("a.db.schema-5"));
        assert_eq!(version(&copy).unwrap(), 5);
        assert_eq!(version(&late).unwrap(), 6);
    }

    #[test]
    fn several_that_start_at_once_leave_the_old_copy() {
        for round in 0..10 {
            let folder = Folder::new(&format!("race-{round}"));
            let path = folder.database();
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        let mut connection = open(&path);
                        start.wait();
                        migrate_with(&mut connection, Some(&path), &[ADD]).unwrap();
                        assert_eq!(version(&connection).unwrap(), 6);
                    });
                }
            });
            let copy = open(&folder.0.join("a.db.schema-5"));
            assert_eq!(version(&copy).unwrap(), 5);
            assert!(!schema(&copy).contains("episode"));
        }
    }

    #[test]
    fn a_group_that_was_told_does_not_grow_with_an_update() {
        let mut connection = Connection::open_in_memory().unwrap();
        migrate_with(&mut connection, None, &MIGRATIONS[..2]).unwrap();
        connection.execute_batch(ROWS).unwrap();
        // The status of each one, what was told of it, and if it is silenced.
        for (key, status, told, silenced) in [
            ("told", "open", Some("open"), false),
            ("knows", "open", Some("open"), false),
            ("silenced", "open", Some("open"), true),
            ("new", "open", None, false),
            ("ended", "resolved", Some("open"), false),
            ("another", "open", Some("open"), false),
        ] {
            connection
                .execute(
                    "INSERT INTO incidents (source, key, status, nature, severity, title, summary,
                                            labels, links, first_seen, last_seen)
                     VALUES ('s', ?1, ?2, 'task', 'warning', 't', '', '{}', '[]', 1, 1)",
                    [key, status],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO deliveries (incident_id, destination, status, next_attempt_at, shared_id)
                     VALUES (last_insert_rowid(), 'ops', ?1, 1, 1)",
                    [told],
                )
                .unwrap();
            if silenced {
                connection
                    .execute(
                        "INSERT INTO silences (source, key, severity, author)
                         VALUES ('s', ?1, 'warning', 'Mira')",
                        [key],
                    )
                    .unwrap();
            }
        }
        let knows = "UPDATE deliveries SET knows = 1
            WHERE incident_id = (SELECT id FROM incidents WHERE key = 'knows')";
        connection.execute(knows, []).unwrap();
        migrate_with(&mut connection, None, &MIGRATIONS[..3]).unwrap();
        let grown = "SELECT group_concat(grown) FROM shared_messages";
        assert_eq!(text(&connection, grown), "2");
    }

    #[test]
    fn a_new_database_is_like_an_updated_one() {
        let folder = Folder::new("new");
        let path = folder.database();
        let mut old = open(&path);
        migrate_with(&mut old, Some(&path), &[ADD, REBUILD]).unwrap();
        let mut new = Connection::open_in_memory().unwrap();
        migrate_with(&mut new, None, &[ADD, REBUILD]).unwrap();
        assert_eq!(schema(&new), schema(&old));
    }

    #[test]
    fn an_update_that_fails_changes_nothing() {
        let folder = Folder::new("fails");
        let path = folder.database();
        for (wrong, why) in [
            ("ALTER TABLE absent ADD COLUMN a;", "no such table"),
            ("DELETE FROM incidents;", "is not there"),
        ] {
            let mut connection = open(&path);
            let error = migrate_with(&mut connection, Some(&path), &[ADD, wrong]).unwrap_err();
            let error = error.to_string();
            assert!(error.contains("schema 7") && error.contains(why), "{error}");
            drop(connection);
            let connection = open(&path);
            assert_eq!(version(&connection).unwrap(), 5);
            assert!(!schema(&connection).contains("episode"));
            assert_eq!(text(&connection, KEPT), "Backup[\"m1\"]1opsopened");
        }
    }

    #[test]
    fn without_a_copy_there_is_no_update() {
        let folder = Folder::new("copy");
        let path = folder.database();
        fs::create_dir(folder.0.join("a.db.schema-5")).unwrap();
        let mut connection = open(&path);
        let error = migrate_with(&mut connection, Some(&path), &[ADD]).unwrap_err();
        assert!(error.to_string().contains("a.db.schema-5"), "{error}");
        assert_eq!(version(&connection).unwrap(), 5);
        drop(connection);
        assert_eq!(folder.files(), ["a.db", "a.db.schema-5"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_copy_is_as_private_as_the_database() {
        use std::os::unix::fs::PermissionsExt;

        let folder = Folder::new("private");
        let path = folder.database();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        migrate_with(&mut open(&path), Some(&path), &[ADD]).unwrap();
        let copy = fs::metadata(folder.0.join("a.db.schema-5")).unwrap();
        assert_eq!(copy.permissions().mode() & 0o777, 0o600);
    }

    /// Databases that have it would not notice a change: write a migration.
    #[test]
    fn the_first_schema_never_changes() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(FIRST).unwrap();
        let hash = Sha256::digest(schema(&connection));
        let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hash,
            "99dcbac77e9438730a2024ec36c01515279295bb08cfab3104ee95dca7da7c8f"
        );
    }
}
