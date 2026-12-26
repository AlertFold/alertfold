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
    PRIMARY KEY (incident_id, destination)
) STRICT;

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
