// Made from the Rust types. To make it again:
// UPDATE_TYPES=1 cargo test -p alertfold-server types_of_the_pages

export type Nature = "outage" | "degradation" | "security" | "vulnerability" | "update" | "task";

export type Severity = "info" | "warning" | "critical";

export type Status = "open" | "resolved" | "notice";

export type Link = { title: string, 
/**
 * `http` or `https` only.
 */
url: string, };

export type Silence = { by: string, 
/**
 * Without one, until it ends.
 */
until: string | null, };

export type Incident = { id: number, source: string, status: Status, nature: Nature, severity: Severity, title: string, summary: string, service: string | null, labels: { [key in string]: string }, links: Array<Link>, 
/**
 * Times it was reported.
 */
count: number, first_seen: string, last_seen: string, resolved_at: string | null, 
/**
 * Who said that they are on it.
 */
acknowledged_by: string | null, silenced: Silence | null, };

export type ChangeKind = "opened" | "repeated" | "severity" | "acknowledged" | "released" | "silenced" | "unsilenced" | "silence_ended" | "resolved" | "quiet";

export type Change = { kind: ChangeKind, at: string, 
/**
 * The last of the repeats that this counts.
 */
last_at: string, count: number, 
/**
 * How severe it was from then on.
 */
severity: Severity, 
/**
 * Who did it, if it was a person.
 */
author: string | null, };

export type IncidentPage = { incident: Incident, 
/**
 * Without what happened before Alertfold kept it.
 */
changes: Array<Change>, };

export type Span = { id: number, source: string, service: string | null, title: string, status: Status, nature: Nature, severity: Severity, count: number, start: string, 
/**
 * Not for a notice, or while it is open.
 */
end: string | null, 
/**
 * Nobody said that it ended: its source stopped repeating it.
 */
quiet: boolean, };

export type History = { from: string, to: string, spans: Array<Span>, 
/**
 * There were too many, and the oldest are not here.
 */
truncated: boolean, };

export type Tally = { status: Status, nature: Nature, severity: Severity, source: string, count: number, };

export type Links = { you: string, group: string, };

export type SourceState = { name: string, last_event_at: string | null, 
/**
 * Whether it still is in the configuration.
 */
configured: boolean, };

export type DestinationState = { name: string, waiting: number, error: string | null, 
/**
 * Whoever opens one gets the alerts. Only if the web has a password.
 */
links: Links | null, };

export type Overview = { tallies: Array<Tally>, sources: Array<SourceState>, destinations: Array<DestinationState>, retention_days: number, };
