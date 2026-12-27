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
