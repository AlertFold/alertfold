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
