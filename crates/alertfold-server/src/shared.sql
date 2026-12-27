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
ALTER TABLE deliveries ADD shared_id INTEGER REFERENCES shared_messages (id) ON DELETE SET NULL;
CREATE INDEX deliveries_shared ON deliveries (shared_id) WHERE shared_id IS NOT NULL;
CREATE INDEX shared_messages_open ON shared_messages (destination, nature, key, id);
