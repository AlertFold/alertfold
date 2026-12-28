# React SPA strings.

## Navigation & Shell
nav-areas = Areas
nav-now = Now
nav-alerts = Alerts
nav-trends = Trends
nav-setup = Setup
nav-open-notice = { $count } open
nav-module-unhealthy = It does not work well
shell-theme-toggle = Switch between light and dark
shell-language = Language
shell-language-error = Could not switch language. Reload the page and try again.
shell-dismiss = Dismiss
shell-demo-banner = This is a demo: the alerts are invented, nothing is sent, and it starts over every 30 minutes.
shell-offline-banner = Alertfold does not answer, or your session is over.
shell-offline-snapshot = This is how things were on { $at }.
shell-reload = Reload
shell-failing-destinations = Alerts may not be reaching { $destinations }.
shell-see-why = See why

## Not found
not-found-title = There is no such page
not-found-link = See what is open now

## Common controls
range-label = Time range
filters-label = Filters
filters-clear = Clear filters
filters-clear-all = Clear all
table-show = Show as a table
table-when = When
table-all = All
chart-not-known-yet = Not known yet

## Actions on an incident
action-ack = I'm on it
action-release = Release
action-silence = Silence
action-unsilence = End the silence
action-silence-1h = For 1 hour
action-silence-1d = For 1 day
action-silence-end = Until it ends
action-error-ended = It had already ended.
action-error-failed = It could not be done. Try again.

## Dashboard
dashboard-open-now = Open now
dashboard-last-period = { $days ->
    [one] The last 24 hours
   *[other] The last { $days } days
}
dashboard-truncated = Too many to draw: the oldest are missing.
dashboard-see-more = See { $count } more
dashboard-see-rest = See the rest
dashboard-headline-quiet = All quiet
dashboard-headline-none-need = { $count ->
    [one] { $count } alert open, and none needs you
   *[other] { $count } alerts open, and none needs you
}
dashboard-headline-need = { $count ->
    [one] { $count } alert needs somebody
   *[other] { $count } alerts need somebody
}
dashboard-headline-need-over = { $count ->
    [one] At least { $count } alert needs somebody
   *[other] At least { $count } alerts need somebody
}
dashboard-headline-with-critical = { $headline }, { $critical } critical
dashboard-story-ended = The last alert ended { $ago }.
dashboard-story-quiet = { $days ->
    [one] Nothing went wrong in the last 24 hours.
   *[other] Nothing went wrong in the last { $days } days.
}
dashboard-story-summary = { $days ->
    [one] In the last 24 hours: { $parts }.
   *[other] In the last { $days } days: { $parts }.
}

## Timeline
timeline-no-alerts = No alerts.
timeline-what-went-wrong = What went wrong
timeline-nothing-went-wrong = Nothing went wrong.
timeline-show-fewer = Show fewer
timeline-show-more = Show { $count } more
timeline-not-shown = { $count ->
    [one] { $count } is not here
   *[other] { $count } are not here
}
timeline-notices = Notices
timeline-none-of = No { $items }.
timeline-still-open = It is still open
timeline-run-several = { $count } from { $start }
timeline-severity-for = { $severity } for { $duration }
timeline-quiet = Nobody said that it ended

## Alerts list
alerts-empty-open = Nothing is open.
alerts-empty-resolved = Nothing has been resolved yet.
alerts-empty-notice = There are no notices.
alerts-empty-open-filtered = Nothing is open with these filters.
alerts-empty-resolved-filtered = Nothing has been resolved yet with these filters.
alerts-empty-notice-filtered = There are no notices with these filters.
alerts-filter-nature = All categories
alerts-filter-severity = All severities
alerts-filter-source = All sources
alerts-filter-handled = Handled or not
alerts-filter-unhandled = Nobody is on it
alerts-filter-acknowledged = Someone is on it
alerts-filter-silenced = Silenced or not
alerts-filter-not-silenced = Not silenced
alerts-filter-muted = Silenced
alerts-filter-remove = Remove filter: { $label }
alerts-filter-remove-title = Remove this filter
alerts-latest-of = The latest { $shown } of { $total }
alerts-show-more = Show more
alerts-own-page-prefix = What { $source } sends is in
alerts-own-page-link = its own page

## Alert table & list
alert-col-alert = Alert
alert-col-category = Category
alert-col-source = Source
alert-col-reports = Reports
alert-col-when = When
alert-sort-severity = Sort by severity
alert-other-list = Other alerts
alert-shortcuts-and = and
alert-shortcuts-after = go to the next and the one before

## Alert detail
alert-missing-title = There is no such alert
alert-missing-body = Alerts that ended more than { $days } days ago are deleted.
alert-all-attacks = All its attacks
alert-what-happened = What happened
alert-details = Details
alert-field-category = Category
alert-field-source = Source
alert-field-service = Service
alert-field-first-seen = First seen
alert-field-last-seen = Last seen
alert-field-came-back = Came back
alert-field-came-back-value = { $count } times in a row since { $at }
alert-field-reports = Reports
alert-history-truncated = It began before Alertfold kept a history, so the start is missing.
alert-after-began = { $duration } after it began
alert-until = until { $at }
alert-after-began-and-until = { $duration } after it began, and until { $at }
change-opened = Reported as { $severity }
change-repeated = { $count ->
    [one] Reported again
   *[other] Reported { $count } more times
}
change-severity = Changed to { $severity }
change-acknowledged = { $who } is on it
change-released = { $who } is no longer on it
change-silenced = { $who } silenced it
change-unsilenced = { $who } ended the silence
change-silence-ended = The silence ended
change-resolved = Resolved
change-quiet = Closed: its source stopped reporting it

## Related alerts
related-nearby = On the same server, around the same time
related-nearby-note = They may have nothing to do with this one.
related-same = About the same thing
related-about-open = { $source }, open: { $shared }
related-about-resolved = { $source }, resolved: { $shared }
related-about-notice = { $source }, notice: { $shared }
related-more = And { $count } more
# At the end of a list of names.
related-shared-more = { $count } more

## Trends
trends-headline = { $count ->
    [one] { $count } alert in { $days } days
   *[other] { $count } alerts in { $days } days
}
trends-truncated = There are too many to count, and the oldest are missing.
trends-retention = Alerts that ended more than { $days } days ago are deleted, so they are missing here.
trends-without-module-before = Without { $source }, which has
trends-without-module-link = its own page
trends-per-day = New alerts per day
trends-no-new = No new alerts
trends-time-to-resolve = Time to resolve
trends-col-category = Category
trends-col-alerts = Alerts
trends-col-resolved = Resolved
trends-col-median = Median
trends-col-longest = Longest
trends-loudest = What alerts the most
trends-from-source = from { $source }
trends-reported-times = { $count ->
    [one] Reported { $count } time
   *[other] Reported { $count } times
}

## Setup / Config
config-tab-destinations = Destinations
config-tab-sources = Sources
config-tab-playground = Playground
config-destinations-empty = Add a destination to the configuration to be told of alerts.
config-up-to-date = Up to date
config-waiting = { $count } waiting to be sent
config-link-prefix = Link
config-link-private = a private chat
config-link-or = or
config-link-group = a group
config-sources-empty = Add a source to the configuration to receive alerts.
config-col-source = Source
config-col-kind = Kind
config-col-last-sent = Last sent something
config-col-open = Open
config-col-kept = Alerts kept
config-source-removed = No longer in the configuration
config-nothing-yet = Nothing yet
source-kind-events = Alertfold’s own format
source-kind-jobs = Jobs that report

## Playground
playground-empty = Add a destination to the configuration to try its messages.
playground-destination = Destination
playground-alert = Alert
playground-example = An example
playground-real = Real ones
playground-kind = Kind
playground-severity = Severity
playground-status = Status
playground-status-open = Open
playground-status-resolved = Resolved
playground-status-notice = Notice
playground-message = Message
playground-no-templates = Only Telegram has templates: the messages of this destination are always like this.
playground-send = Send a test
playground-sending = Sending…
playground-sent = Sent
playground-not-sent = Not sent: { $error }

## Playground: the template
playground-template = Template
playground-tab-visual = Visual
playground-tab-code = Code
playground-tab-configuration = Configuration
playground-only-code = This template can only be written as code.
playground-reset = Back to the one in use
playground-format = Format
playground-bold = Bold
playground-italic = Italic
playground-underline = Underline
playground-strikethrough = Strikethrough
playground-code = Fixed width
playground-code-short = Code
playground-quote = Quote
playground-spoiler = Spoiler, hidden until it is touched
playground-spoiler-short = Spoiler
playground-link = Link
playground-link-address = Address of the link
playground-link-placeholder = https://example.com or { $variable }
playground-link-add = Add link
playground-when = Only if…
playground-when-about = Show the selection, or its line, only if there is a value
playground-when-summary = there is a summary
playground-when-service = there is a service
playground-when-links = there are links
playground-when-resolved = it was resolved
playground-when-continuation = it ended and came back
playground-when-quiet = it was closed without news
playground-when-acknowledged = somebody is on it
playground-when-silenced = it is silenced
playground-when-recurrence = it keeps coming back
playground-when-reminder = it is a reminder
playground-when-repeated = it was reported more than once
playground-when-critical = it is critical
playground-keep-before = Nothing is saved here. To keep it, copy this to the
playground-keep-of = of
playground-keep-after = and restart Alertfold.
playground-keep-only = Only for this kind of alert
playground-keep-text = For the configuration
playground-copy = Copy
playground-copied = Copied
playground-selected = Selected

## Playground: the values
playground-values = Values
playground-values-about = Change them to try other alerts: the real one stays as it is. Choose a name to add it to the template.
playground-values-reset = Back to those of the alert
playground-values-add = Add it to the template
playground-values-more = Source, times and people
playground-values-made = Worked out from the rest
playground-values-empty = empty now
playground-labels = labels, one in each line: name = value
playground-links = links, one in each line: title and address
playground-about = about, one in each line: kind and value
playground-links-example = Graph https://example.com
playground-silenced-by = silenced by
playground-silenced-until = silenced until
playground-nobody = Nobody
playground-by-nobody = By nobody
playground-until-it-ends = Until it ends

## Software
software-title = Software
software-empty-config = Here is what your images and repositories need. Add a source of one of these kinds:
software-headline =
    { $count ->
        [0] No software needs anything
        [one] { $count } image or repository needs something
       *[other] { $count } images and repositories need something
    }
software-headline-none-need =
    { $count ->
        [one] { $count } image or repository has something to do, and it does not need you
       *[other] { $count } images and repositories have something to do, and none needs you
    }
software-note = What is open, and the updates of the last { $days } days that nobody has said were made.
software-to-do = To do
software-unfixed = Without a fix yet
software-updated = Latest updates made
software-runs-on = Runs on { $servers }
software-made-from = Repository:
software-makes = Images:
software-more = { $count } more
software-less = Show less
software-silenced = Silenced
software-flaws = Vulnerabilities in several places
software-flaws-note = Open in more than one image or repository.
software-flaws-cut = Some images have more vulnerabilities than an alert can name, so there may be others.
software-flaw-fix = There is a fix
software-flaw-no-fix = Without a fix yet

## CrowdSec
crowdsec-tab-overview = Overview
crowdsec-tab-attacks = Attacks
crowdsec-tab-addresses = Addresses
crowdsec-tab-health = Health
crowdsec-filter-outcome = Result
crowdsec-filter-rule = Rule
crowdsec-filter-target = Target
crowdsec-filter-country = Country
crowdsec-filter-network = Network
crowdsec-filter-address = Address
crowdsec-outcome-blocked = Blocked
crowdsec-outcome-blocked-about = CrowdSec told the servers to block it
crowdsec-outcome-simulated = Simulated
crowdsec-outcome-simulated-about = It would have been blocked, but its rule is in simulation
crowdsec-outcome-allowed = Not blocked
crowdsec-outcome-allowed-about = CrowdSec only saw it
crowdsec-remove-filter = Remove this filter
crowdsec-empty-config-before = Add a source with
crowdsec-empty-config-after = to the configuration to see its attacks here.
crowdsec-no-attacks-period = { $days ->
    [one] No attacks in the last 24 hours.
   *[other] No attacks in the last { $days } days.
}
crowdsec-no-attacks-filtered = { $days ->
    [one] No attacks in the last 24 hours with these filters.
   *[other] No attacks in the last { $days } days with these filters.
}
crowdsec-headline-none = No attacks
crowdsec-headline-summary = { $attacks } from { $addresses }
crowdsec-attack-count = { $count ->
    [one] { $count } attack
   *[other] { $count } attacks
}
crowdsec-address-count = { $count ->
    [one] { $count } address
   *[other] { $count } addresses
}
crowdsec-blocked-now = { $count ->
    [0] No address is blocked now
    [one] { $count } address is blocked now
   *[other] { $count } addresses are blocked now
}
crowdsec-simulated-note = { $count ->
    [one] { $count } attack broke a rule that is only a simulation.
   *[other] { $count } attacks broke a rule that is only a simulation.
}
crowdsec-over-time = Attacks over time
crowdsec-where-from = Where they come from
crowdsec-not-known = Not known.
crowdsec-how = How
crowdsec-targets = What they go for
crowdsec-networks = Networks
crowdsec-top-attackers = Who attacks the most
crowdsec-all-addresses = All addresses
crowdsec-latest-attacks = Latest attacks
crowdsec-all-attacks = All attacks
crowdsec-see-what-to-do = See what to do
crowdsec-unhealthy-more = { $title }, and { $count } more.
crowdsec-listed-latest = The latest { $shown } of { $total }. Filter to see others.
crowdsec-listed-active = The most active { $shown } of { $total }. Filter to see others.
crowdsec-listed-all = { $total } in all
crowdsec-which-ones = Which ones
crowdsec-blocked-tab = Blocked now ({ $count })
crowdsec-attacked-in = { $days ->
    [one] Attacked in 24 hours
   *[other] Attacked in { $days } days
}
crowdsec-none-blocked = No address is blocked now.
crowdsec-show-all = Show all { $count }
crowdsec-stop-filtering = Stop filtering by this
crowdsec-only-filter = Only { $name }
crowdsec-col-address = Address
crowdsec-col-from = From
crowdsec-col-rules = Rules
crowdsec-col-targets = Targets
crowdsec-col-attacks = Attacks
crowdsec-col-last = Last
crowdsec-col-blocked-for = Blocked for
crowdsec-col-rule = Rule
crowdsec-col-target = Target
crowdsec-col-result = Result
crowdsec-col-events = Events
crowdsec-its-attacks = Its attacks
crowdsec-not-now = Not now
crowdsec-more-sr = more
crowdsec-addresses-attacked = Addresses that attacked
crowdsec-now = Now
crowdsec-blocked-until = Blocked until { $at }
crowdsec-not-blocked = Not blocked
crowdsec-last-attack = Last attack
crowdsec-lookup = Look it up in CrowdSec
crowdsec-see-attacks = See the attacks
crowdsec-band-summary = { $days ->
    [one] { $attacks } in 24 hours
   *[other] { $attacks } in { $days } days
}
crowdsec-band-not-blocked = { $count } not blocked

## CrowdSec findings
findings-title = Worth a look
findings-neighbors-title = { $addresses } neighbors in { $range } attack together
findings-neighbors-what = { $attacks } from { $network }. A block of the range would stop the rest too.
findings-neighbors-what-plain = { $attacks }. A block of the range would stop the rest too.
findings-returned-title = { $count ->
    [one] { $count } address came back after the block ended
   *[other] { $count } addresses came back after the block ended
}
findings-returned-what = { $count ->
    [one] { $addresses }. A longer block would have kept them out.
   *[other] { $addresses }. A longer block would have kept them out.
}
findings-only-simulated-title = { $rule } is only a simulation
findings-only-simulated-what = { $count ->
    [one] It caught { $addresses } that nothing else blocked. If it is an attacker, it can start to block.
   *[other] It caught { $addresses } that nothing else blocked. If they are all attackers, it can start to block.
}
findings-copied = Copied
findings-copy-command = Copy the command to block it

## World map
map-attack-tooltip = { $count ->
    [one] { $count } attack
   *[other] { $count } attacks
}
map-your-servers = Your servers
map-server-silent = does not ask what to block
map-pin-servers-count = { $count ->
    [one] { $count } server
   *[other] { $count } servers
}

## CrowdSec health
health-setup = To know if CrowdSec reads the logs, and if the servers block what it decides, say where its metrics are in its source:
health-never-asked = Alertfold has not asked it yet. It does every minute.
health-working = CrowdSec is working
health-broken = { $count ->
    [one] { $count } thing does not work
   *[other] { $count } things do not work
}
health-version = Version { $version }
health-running-for = running for { $duration }
health-checked = Checked { $ago }.
health-stale = This is what it said the last time it answered.
health-path-label = From the logs to the blocks
health-path-logs = Log lines read
health-path-understood = { $percent } understood
health-path-possible = Possible attacks
health-path-watching = being watched now
health-path-alerts = Alerts
health-path-keeps = that CrowdSec keeps
health-path-blocks = Blocks
health-path-own-rules = { $count } from its own rules
health-path-servers = Servers that block
health-path-servers-of = { $blocking } of { $total }
health-path-nobody = nobody asks for the blocks
health-path-waiting = waiting for them to ask
health-path-asked-10m = asked in the last 10 minutes
health-lines-title = Log lines in 24 hours
health-lines-understood = Understood
health-lines-other = Not understood
health-lines-none = No lines
health-servers-title = Who blocks
health-servers-none = No server asks what to block.
health-servers-asked = Asked { $ago }
health-servers-silent = Does not ask
health-servers-waiting = Waiting for it to ask
health-rules-title = Rules
health-rules-none = No rule has seen anything yet.
health-rules-col-rule = Rule
health-rules-col-watching = Watching
health-rules-col-alerts = Alerts
health-rules-col-told = In Alertfold
health-logs-title = What it reads
health-logs-none = It has not read any log.
health-logs-understood = { $percent } of { $read } understood
health-logs-ignored = { $count ->
    [one] { $count } line was from addresses that are allowed.
   *[other] { $count } lines were from addresses that are allowed.
}
health-blocks-title = Why it blocks
health-blocks-none = Nothing is blocked now.

## CrowdSec health advice
advice-unreachable-title = CrowdSec does not answer
advice-unreachable-what = It may be stopped, or its metrics may be somewhere else: { $error }.
advice-not-reading-title = It has read no logs since { $since }
advice-not-reading-what = It cannot see any attack. Check that what it reads them from is there.
advice-no-servers-title = Nothing blocks what it decides
advice-no-servers-what = No server asks it for the addresses to block. Install a bouncer on each one that has to.
advice-silent-server-title = { $name } has not asked what to block since { $since }
advice-silent-server-what = New attackers can reach it. Check its bouncer.
advice-not-understood-title = It understands none of the { $logs } logs
advice-not-understood-what = It cannot see attacks there. The collection that reads them may not be installed.
advice-untold-title = { $count ->
    [one] { $count } alert is only in CrowdSec
   *[other] { $count } alerts are only in CrowdSec
}
advice-untold-what = It never told Alertfold about { $rules }. They may be from before it was connected, or from rules that do not block. To see those here, add the notification to a profile that takes them.

## CrowdSec block origins
origin-crowdsec = Its own rules
origin-capi = Community blocklist
origin-cscli = Added by hand
origin-lists = Other blocklists
origin-console = CrowdSec console
