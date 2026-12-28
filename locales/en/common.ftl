# Shared domain terms used across the web UI and (later) notifications.

## Statuses
status-open = Open
status-resolved = Resolved
status-notice = Notices

## Natures (plural / category labels)
nature-outage = Outages
nature-degradation = Degradation
nature-security = Security
nature-vulnerability = Vulnerabilities
nature-update = Updates
nature-task = Tasks

## Natures (counted nouns for summaries)
nature-outage-count = { $count ->
    [one] { $count } outage
   *[other] { $count } outages
}
nature-degradation-count = { $count ->
    [one] { $count } degradation
   *[other] { $count } degradations
}
nature-security-count = { $count ->
    [one] { $count } security alert
   *[other] { $count } security alerts
}
nature-vulnerability-count = { $count ->
    [one] { $count } vulnerability alert
   *[other] { $count } vulnerability alerts
}
nature-update-count = { $count ->
    [one] { $count } update
   *[other] { $count } updates
}
nature-task-count = { $count ->
    [one] { $count } task alert
   *[other] { $count } task alerts
}

## Natures (bare plural names for "No outages, ..." sentences)
nature-outage-plural = outages
nature-degradation-plural = degradations
nature-security-plural = security alerts
nature-vulnerability-plural = vulnerability alerts
nature-update-plural = updates
nature-task-plural = task alerts

## Severities
severity-critical = Critical
severity-warning = Warning
severity-info = Info

## What an alert is about
subject-server = Server
subject-site = Website
subject-image = Image
subject-repository = Repository
subject-address = Address
subject-advisory = Vulnerability

## Durations and relative time
duration-seconds = { $s }s
duration-minutes = { $m }m
duration-hours-minutes = { $h }h { $m }m
duration-days-hours = { $d }d { $h }h
time-ago = { $duration } ago
time-range-to = { $start } to { $end }
time-range-to-now = { $start } to now
time-since = Since { $at }
time-until = Until { $at }

## Incident state phrases
state-notice = Notice
state-open-for = Open for { $duration }
state-closed-quiet = Closed: no news of it for { $duration }
state-resolved-after = Resolved after { $duration }
state-acknowledged-by = { $who } is on it
state-silenced-until = Silenced by { $by } until { $at }
state-silenced-end = Silenced by { $by } until it ends
state-escalated-as = Escalated: it came back as { $severity }
state-continued-as = Continued: it came back as { $severity }

## Time windows
range-24h = 24 hours
range-7d = 7 days
range-30d = 30 days
range-90d = 90 days

## Generic labels
common-unknown = Unknown
common-somebody = Somebody
common-now = Now
common-more-count = and { $count } more
