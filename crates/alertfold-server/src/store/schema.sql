-- The first schema that was released, 5. It never changes: what comes after goes in
-- `migrations.rs`.

CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'resolved', 'notice')),
    nature TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    service TEXT,
    labels TEXT NOT NULL,
    links TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    -- Goes up with every change worth telling.
    revision INTEGER NOT NULL DEFAULT 1,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    -- After last_seen if its source stopped repeating it, and never said that it
    -- ended.
    resolved_at INTEGER,
    acknowledged_by TEXT
) STRICT;
-- One open incident and one notice per problem.
CREATE UNIQUE INDEX incidents_live ON incidents (source, key, status)
    WHERE status IN ('open', 'notice');
CREATE INDEX incidents_recent ON incidents (last_seen DESC);

-- A message that tells several incidents to a destination.
CREATE TABLE shared_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    nature TEXT NOT NULL,
    -- What its incidents have in common.
    key TEXT NOT NULL,
    refs TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    -- When the last incident joined.
    joined_at INTEGER NOT NULL,
    -- Nothing is told before.
    not_before INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    -- Silences that ended, so it has to be told as if it was new.
    again INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX shared_messages_open ON shared_messages (destination, nature, key, id);

-- What each destination has been told. It is up to date when `revision` is the
-- incident's.
CREATE TABLE deliveries (
    incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    status TEXT,
    severity TEXT,
    -- The messages about it, as the channel names them.
    refs TEXT NOT NULL DEFAULT '[]',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error TEXT,
    shared_id INTEGER REFERENCES shared_messages (id) ON DELETE SET NULL,
    PRIMARY KEY (incident_id, destination)
) STRICT;
CREATE INDEX deliveries_shared ON deliveries (shared_id) WHERE shared_id IS NOT NULL;

-- What a channel has to remember, such as the topics it created.
CREATE TABLE channel_state (
    destination TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (destination, key)
) STRICT;

CREATE TABLE source_activity (
    source TEXT NOT NULL,
    last_event_at INTEGER NOT NULL,
    PRIMARY KEY (source)
) STRICT;

-- Problems nobody wants to hear about for now, unless they get worse. By key and
-- not by incident: one that ends and comes back is still the same problem.
CREATE TABLE silences (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    -- How severe it was.
    severity TEXT NOT NULL,
    -- Without one, until it ends.
    until INTEGER,
    author TEXT NOT NULL,
    PRIMARY KEY (source, key)
) STRICT;

-- An incident and its silence, if it has one that covers it. What reads
-- incidents reads them from here.
CREATE VIEW known_incidents AS
SELECT i.*, s.author AS silenced_by, s.until AS silenced_until
FROM incidents i LEFT JOIN silences s
    ON s.source = i.source AND s.key = i.key AND i.status = 'open'
    AND (s.severity = 'critical' OR i.severity = 'info' OR i.severity = s.severity);

-- What happened to each incident, in order. Goes with its incident.
CREATE TABLE changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    -- Repeats of about the same hour are one row: when the last one was, and how
    -- many. If not, a source that repeats every minute would fill the disk.
    last_at INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    -- How severe it was from then on.
    severity TEXT NOT NULL,
    -- Who did it, if it was a person.
    author TEXT
) STRICT;
CREATE INDEX changes_incident ON changes (incident_id, id);
