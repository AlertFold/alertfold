// Made from the Rust types. To make it again:
// UPDATE_TYPES=1 cargo test -p alertfold types_of_the_pages

export type Nature = "outage" | "degradation" | "security" | "vulnerability" | "update" | "task";

export type Severity = "info" | "warning" | "critical";

export type Status = "open" | "resolved" | "notice";

export type Link = { title: string, 
/**
 * `http` or `https` only.
 */
url: string, };

export type SubjectKind = "server" | "site" | "image" | "repository" | "address" | "advisory";

export type Subject = { kind: SubjectKind, value: string, };

export type Silence = { by: string, 
/**
 * Without one, until it ends.
 */
until: string | null, };

export type Incident = { id: number, source: string, status: Status, nature: Nature, severity: Severity, title: string, summary: string, service: string | null, labels: { [key in string]: string }, links: Array<Link>, 
/**
 * The things that it is about, as `subjects` writes them.
 */
about: Array<Subject>, 
/**
 * Times it was reported.
 */
count: number, 
/**
 * Which time in a row it is, if it keeps ending and coming back.
 */
episode: number, 
/**
 * When the first of those times began.
 */
recurring_since: string, first_seen: string, last_seen: string, resolved_at: string | null, 
/**
 * How severe it was when it came back, if it did soon after it ended.
 */
returned_as: Severity | null, 
/**
 * Who said that they are on it.
 */
acknowledged_by: string | null, silenced: Silence | null, };

export type AlertRow = { id: number, source: string, status: Status, nature: Nature, severity: Severity, title: string, 
/**
 * Only how it begins.
 */
summary: string, service: string | null, count: number, first_seen: string, last_seen: string, resolved_at: string | null, returned_as: Severity | null, acknowledged_by: string | null, silenced: Silence | null, };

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

export type Relative = { id: number, source: string, status: Status, severity: Severity, title: string, first_seen: string, 
/**
 * What both are about.
 */
shared: Array<Subject>, };

export type Relatives = { 
/**
 * How many there are.
 */
total: number, some: Array<Relative>, };

export type Related = { 
/**
 * About the same website, image, repository, vulnerability or attacker.
 */
same: Relatives, 
/**
 * In the same server at about the same time. One may have nothing to do with
 * the other.
 */
nearby: Relatives, };

export type AlertCopy = { 
/**
 * Empty for whoever reported it without one.
 */
name: string, 
/**
 * It has not said that it is over.
 */
failing: boolean, 
/**
 * When it last reported it, or said that it was over.
 */
at: string, };

export type IncidentPage = { incident: Incident, 
/**
 * Without what happened before Alertfold kept it.
 */
changes: Array<Change>, 
/**
 * What each copy of its source says, while it is open. None if they have no names.
 */
copies: Array<AlertCopy>, related: Related, };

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

export type Tally = { status: Status, nature: Nature, severity: Severity, source: string, acknowledged: boolean, silenced: boolean, count: number, };

export type AlertTally = { server: Array<string>, software: Array<string>, app: Array<string>, status: Status, nature: Nature, severity: Severity, source: string, acknowledged: boolean, silenced: boolean, count: number, };

export type Links = { you: string, group: string, };

export type SourceKind = "events" | "alertmanager" | "gatus" | "diun" | "watchtower" | "trivy" | "crowdsec" | "fail2ban" | "beszel" | "healthchecks" | "uptimekuma" | "jobs" | "github" | "tls" | "proxmox" | "pbs";

export type SourceState = { name: string, last_event_at: string | null, 
/**
 * None if it is no longer in the configuration.
 */
kind: SourceKind | null, };

export type DestinationState = { name: string, waiting: number, error: string | null, 
/**
 * Whoever opens one gets the alerts. Only if the web has a password.
 */
links: Links | null, };

export type Place = { 
/**
 * What people call it, such as "Lisbon".
 */
name: string, latitude: number, longitude: number, servers: Array<string>, };

export type Overview = { tallies: Array<Tally>, sources: Array<SourceState>, destinations: Array<DestinationState>, retention_days: number, 
/**
 * Whether some source says how the websites are.
 */
websites: boolean, 
/**
 * Where the servers are, as in the configuration.
 */
places: Array<Place>, 
/**
 * The pages say that nothing is real.
 */
demo: boolean, };

export type Act = { "action": "acknowledge" } | { "action": "release" } | { "action": "silence", 
/**
 * Without them, until it ends.
 */
seconds: number | null, } | { "action": "unsilence" };

export type Item = { id: number, source: string, title: string, severity: Severity, at: string, server: string | null, acknowledged_by: string | null, silenced: boolean, 
/**
 * Not if nobody has fixed it yet.
 */
fixable: boolean, };

export type Thing = { subject: Subject, 
/**
 * Where it runs, if somebody says so.
 */
servers: Array<string>, 
/**
 * The repository of an image, or the images of a repository.
 */
made: Array<string>, 
/**
 * What is open, the worst first.
 */
problems: Array<Item>, 
/**
 * The versions that wait for somebody, the latest first.
 */
updates: Array<Item>, 
/**
 * Whether there is something to do. If not, nobody has fixed it yet.
 */
to_do: boolean, 
/**
 * Whether nobody is on it yet.
 */
needs_somebody: boolean, };

export type Flaw = { name: string, things: Array<Subject>, 
/**
 * In some of them, at least.
 */
fixable: boolean, };

export type Software = { 
/**
 * How far back the updates go.
 */
days: number, 
/**
 * Those with something to do first, and then the worst.
 */
things: Array<Thing>, 
/**
 * The vulnerabilities that several of them have. Not all, if there are many.
 */
flaws: Array<Flaw>, flaws_total: number, 
/**
 * Whether an alert has so many that it does not name them all.
 */
flaws_cut: boolean, 
/**
 * The latest updates that were made.
 */
updated: Array<Item>, };

export type Tool = "crowdsec" | "fail2ban";

export type Outcome = "blocked" | "simulated" | "allowed";

export type Counts = { blocked: number, simulated: number, allowed: number, };

export type Finding = { "kind": "neighbors", range: string, network: string | null, addresses: number, attacks: number, } | { "kind": "returned", addresses: Array<string>, } | { "kind": "both", addresses: Array<string>, } | { "kind": "several_servers", addresses: Array<string>, } | { "kind": "only_simulated", rule: string, addresses: number, };

export type Hour = { at: string, counts: Counts, };

export type Share = { name: string, counts: Counts, };

export type Light = { 
/**
 * The latitude and the longitude. Without them, only the country is known.
 */
at: [number, number] | null, country: string | null, attacks: number, last: string, };

export type Lights = { 
/**
 * Of how many hours they are. The more attacks, the fewer.
 */
hours: number, 
/**
 * Those with the most attacks first.
 */
places: Array<Light>, };

export type Attacker = { address: string, country: string | null, network: string | null, counts: Counts, 
/**
 * Who saw it.
 */
tools: Array<Tool>, 
/**
 * The most used first.
 */
rules: Array<string>, targets: Array<string>, last: string, 
/**
 * Only if it has not ended.
 */
blocked_until: string | null, 
/**
 * There is no end then.
 */
blocked_for_good: boolean, 
/**
 * The only servers that block it, by name. None if all of them do.
 */
blocked_on: Array<string>, 
/**
 * Only one server blocks it, and it did not say which one it is.
 */
blocked_somewhere: boolean, 
/**
 * It was blocked, but nobody said for how long, and nothing else blocks it now.
 */
block_unknown: boolean, };

export type AttackRow = { id: number, at: string, 
/**
 * Instead of the address, if there is none.
 */
title: string, tool: Tool, address: string | null, country: string | null, network: string | null, rule: string, target: string | null, outcome: Outcome, events: number | null, };

export type AttacksPage = { from: string, to: string, 
/**
 * The first attack that is kept, whatever the days and the filter.
 */
known_since: string | null, counts: Counts, 
/**
 * Different addresses.
 */
addresses: number, 
/**
 * Addresses whose block has not ended, if nobody ended it before.
 */
blocked_now: number, findings: Array<Finding>, 
/**
 * Only those with something, in order.
 */
hours: Array<Hour>, tools: Array<Share>, rules: Array<Share>, targets: Array<Share>, countries: Array<Share>, networks: Array<Share>, lights: Lights, 
/**
 * Not all of them, if there are many.
 */
attackers: Array<Attacker>, 
/**
 * The latest ones.
 */
attacks: Array<AttackRow>, };

export type AttackHours = { to: string, counts: Counts, blocked_now: number, 
/**
 * Only those with something, in order.
 */
hours: Array<Hour>, };

export type AttackList = { 
/**
 * Of all of them.
 */
counts: Counts, 
/**
 * Who it is, if only those of an address or a range are asked for.
 */
from: AttackedFrom | null, rows: Array<AttackRow>, };

export type AttackedFrom = { 
/**
 * The one with the most attacks, if it is a range.
 */
attacker: Attacker, addresses: number, blocked_now: number, 
/**
 * The ones with the most attacks first.
 */
networks: Array<string>, last: string, };

export type AttackerList = { known_since: string | null, 
/**
 * All of them.
 */
addresses: number, blocked_now: number, rows: Array<Attacker>, };

export type Condition = { text: string, ok: boolean, };

export type WebsiteState = "down" | "partial" | "up" | "unknown";

export type ReadProblem = { 
/**
 * Its address, or none if there is no copy at all.
 */
copy: string | null, error: string, since: string, };

export type Watcher = { source: string, 
/**
 * Where it checks from.
 */
place: string, 
/**
 * Where people open it.
 */
open: string | null, read_at: string | null, 
/**
 * How many programs answer for it.
 */
copies: number, problems: Array<ReadProblem>, };

export type WebsiteView = { source: string, 
/**
 * None if it is not known now.
 */
up: boolean | null, checked_at: string | null, since: string | null, took: number | null, 
/**
 * What went wrong, as the tool says it.
 */
why: string, conditions: Array<Condition>, };

export type WebsitePart = { 
/**
 * Minutes in which something is known.
 */
known: number, 
/**
 * Those in which some place reached it.
 */
up: number, checks: number, ok: number, 
/**
 * In milliseconds, of the checks that went well.
 */
average: number | null, slowest: number | null, };

export type OpenAlert = { id: number, severity: Severity, title: string, };

export type Website = { id: string, name: string, 
/**
 * Empty if it is in none.
 */
group: string, state: WebsiteState, 
/**
 * Since when it is down, if it is.
 */
since: string | null, views: Array<WebsiteView>, 
/**
 * One for each part of the page.
 */
parts: Array<WebsitePart>, 
/**
 * All the parts together.
 */
total: WebsitePart, certificate_until: string | null, certificate_soon: boolean, 
/**
 * The worst that is open.
 */
alert: OpenAlert | null, 
/**
 * It has been down for a while, and no alert says so.
 */
untold: boolean, };

export type WebsitesPage = { 
/**
 * When each part begins, and when the last one ends.
 */
parts: Array<string>, watchers: Array<Watcher>, 
/**
 * What is wrong first, and then by group and name.
 */
websites: Array<Website>, };

export type WebsiteLine = { source: string, parts: Array<WebsitePart>, };

export type WebsiteAlert = { id: number, source: string, title: string, severity: Severity, status: Status, from: string, to: string | null, };

export type FailedCheck = { at: string, source: string, copy: string, why: string, };

export type WebsitePage = { parts: Array<string>, watchers: Array<Watcher>, website: Website, lines: Array<WebsiteLine>, 
/**
 * Its alerts, the latest first.
 */
alerts: Array<WebsiteAlert>, 
/**
 * The checks that went wrong, of those that are kept one by one.
 */
failures: Array<FailedCheck>, };

export type Logs = { 
/**
 * "syslog", "traefik" and so on.
 */
name: string, read: number, understood: number, };

export type Rule = { name: string, 
/**
 * Addresses that may end up breaking it.
 */
watching: number, 
/**
 * The alerts that CrowdSec keeps.
 */
alerts: number, 
/**
 * Those that Alertfold keeps.
 */
told: number, };

export type Blocks = { origin: string, count: number, };

export type Reading = { version: string | null, started_at: string | null, 
/**
 * Since it started, those with the most lines first.
 */
logs: Array<Logs>, 
/**
 * Lines from who is in a list of allowed ones, since it started.
 */
ignored: number, rules: Array<Rule>, 
/**
 * By where they come from, those with the most first.
 */
blocks: Array<Blocks>, };

export type Server = { name: string, known_since: string, 
/**
 * Unknown until it asks again.
 */
asked_at: string | null, silent: boolean, };

export type Point = { at: string, read: number, understood: number, };

export type Problem = { "kind": "unreachable", error: string, } | { "kind": "not_reading", since: string, } | { "kind": "no_servers" } | { "kind": "silent_server", name: string, since: string, } | { "kind": "not_understood", logs: string, } | { "kind": "untold", rule: string, alerts: number, };

export type EngineHealth = { source: string, checked_at: string | null, problems: Array<Problem>, 
/**
 * The last one that could be read.
 */
reading: Reading | null, servers: Array<Server>, history: Array<Point>, };

export type Variables = { icon: string, 
/**
 * How it is in words, such as "🔴 Critical" or "✅ Resolved after 5m".
 */
state: string, 
/**
 * Such as "#cf222e".
 */
color: string, 
/**
 * How long it lasted, once resolved.
 */
duration: string | null, 
/**
 * How long without news of it, if that is why it was closed.
 */
quiet: string | null, 
/**
 * Which time in a row it is, if it keeps coming back.
 */
recurrence: string | null, 
/**
 * How long it has been open, if the message is a reminder.
 */
still_open: string | null, 
/**
 * How it came back, if it did after it ended.
 */
continuation: string | null, id: number, source: string, status: Status, nature: Nature, severity: Severity, title: string, summary: string, service: string | null, labels: { [key in string]: string }, links: Array<Link>, 
/**
 * The things that it is about, as `subjects` writes them.
 */
about: Array<Subject>, 
/**
 * Times it was reported.
 */
count: number, 
/**
 * Which time in a row it is, if it keeps ending and coming back.
 */
episode: number, 
/**
 * When the first of those times began.
 */
recurring_since: string, first_seen: string, last_seen: string, resolved_at: string | null, 
/**
 * How severe it was when it came back, if it did soon after it ended.
 */
returned_as: Severity | null, 
/**
 * Who said that they are on it.
 */
acknowledged_by: string | null, silenced: Silence | null, };

export type Values = { title?: string, summary?: string, service?: string, source?: string, labels?: { [key in string]: string }, links?: Array<Link>, about?: Array<Subject>, count?: number, episode?: number, recurring_since?: string, first_seen?: string, last_seen?: string, resolved_at?: string, acknowledged_by?: string, silenced_by?: string, silenced_until?: string, };

export type Try = { destination: string, 
/**
 * A real alert, instead of an example of this nature and severity.
 */
incident: number | null, nature: Nature, severity: Severity, status: Status, 
/**
 * Without it, the one of the configuration.
 */
template: string | null, 
/**
 * The same, for a channel that has it apart.
 */
subject: string | null, values: Values, };

export type Format = "message" | "email" | "json";

export type Written = { template: string, 
/**
 * What to write in the configuration.
 */
config: string, 
/**
 * The first line, if the channel shows it apart. HTML, as `text`.
 */
title: string | null, 
/**
 * HTML, unless the format is JSON: only the tags that the channel takes.
 */
text: string | null, error: string | null, };

export type Preview = { message: Written, 
/**
 * If the channel has it apart.
 */
subject: Written | null, 
/**
 * The table of the channel in the configuration.
 */
table: string, format: Format, 
/**
 * Whether the first line is the title.
 */
titled: boolean, 
/**
 * The formats that its messages can have.
 */
tags: Array<string>, nature: Nature, 
/**
 * What each variable is worth.
 */
values: Variables, };
