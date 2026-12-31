# React SPA strings.

## Navigation & Shell
nav-areas = Areas
nav-now = Now
nav-alerts = Alerts
nav-trends = Trends
nav-setup = Setup
nav-open-notice = { $count } open. Highest severity: { $severity }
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
alerts-filter-server = Server
alerts-filter-software = Software
alerts-filter-app = Website/app
bulk-visible = Select all visible alerts
bulk-one = Select { $title }
bulk-all = Select all results
bulk-hidden = Outside this table · { $count }
bulk-too-many = Too many alerts. Narrow the filters and select again.
bulk-count = Selected · { $count }
bulk-clear = Clear selection
bulk-done = Alerts updated · { $count } of { $total }
alerts-show-more = Show more
alerts-own-page-prefix = Alerts from { $source } are on
alerts-own-page-link = their own page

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
alert-field-copies = Copies
alert-copy-failing = { $copy }: still reports it, the last time { $at }
alert-copy-nameless = Without a name
alert-copy-over = { $copy }: resolved since { $at }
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
trends-without-module-before = Without the alerts of { $source }, which are on
trends-without-module-link = their own page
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
playground-titled = The first line is the title.
playground-json = It makes JSON: each value is written with its quotes.
playground-subject = Subject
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

## Attacks
attacks-title = Attacks
attacks-filter-tool = Source
attacks-source = Source
attacks-for-good = For good
attacks-blocked-for-good = Blocked for good
attacks-only-on = only on { $servers }
attacks-only-on-about = fail2ban only blocks on its own server: { $servers }
attacks-only-somewhere = only on one server
attacks-only-somewhere-about = fail2ban only blocks on its own server, and it didn't say which one that is
attacks-block-unknown = Blocked, but it isn't known for how long
attacks-blocks-known-since = Only the blocks reported since { $at } are known: older alerts were deleted, or Alertfold wasn't there yet.
attacks-tab-overview = Overview
attacks-tab-attacks = Attacks
attacks-tab-addresses = Addresses
attacks-tab-health = Health
attacks-filter-outcome = Result
attacks-filter-rule = Rule
attacks-filter-target = Target
attacks-filter-country = Country
attacks-filter-network = Network
attacks-filter-address = Address
attacks-outcome-blocked = Blocked
attacks-outcome-blocked-about = CrowdSec or fail2ban blocked it
attacks-outcome-simulated = Simulated
attacks-outcome-simulated-about = It would have been blocked, but its rule is in simulation
attacks-outcome-allowed = Not blocked
attacks-outcome-allowed-about = It was only seen
attacks-remove-filter = Remove this filter
attacks-empty-config-before = Add a source of one of these kinds:
attacks-empty-config-after = to see its attacks here.
attacks-no-attacks-period = { $days ->
    [one] No attacks in the last 24 hours.
   *[other] No attacks in the last { $days } days.
}
attacks-no-attacks-filtered = { $days ->
    [one] No attacks in the last 24 hours with these filters.
   *[other] No attacks in the last { $days } days with these filters.
}
attacks-headline-none = No attacks
attacks-headline-summary = { $attacks } from { $addresses }
attacks-attack-count = { $count ->
    [one] { $count } attack
   *[other] { $count } attacks
}
attacks-address-count = { $count ->
    [one] { $count } address
   *[other] { $count } addresses
}
attacks-blocked-now = { $count ->
    [0] No address is blocked now
    [one] { $count } address is blocked now
   *[other] { $count } addresses are blocked now
}
attacks-simulated-note = { $count ->
    [one] { $count } attack broke a rule that is only a simulation.
   *[other] { $count } attacks broke a rule that is only a simulation.
}
attacks-over-time = Attacks over time
attacks-where-from = Where they come from
attacks-not-known = Not known.
attacks-how = How
attacks-targets = What they go for
attacks-networks = Networks
attacks-top-attackers = Who attacks the most
attacks-all-addresses = All addresses
attacks-latest-attacks = Latest attacks
attacks-all-attacks = All attacks
attacks-see-what-to-do = See what to do
attacks-unhealthy-more = { $title }, and { $count } more.
attacks-listed-latest = The latest { $shown } of { $total }. Filter to see others.
attacks-listed-active = The most active { $shown } of { $total }. Filter to see others.
attacks-listed-all = { $total } in all
attacks-which-ones = Which ones
attacks-blocked-tab = Blocked now ({ $count })
attacks-attacked-in = { $days ->
    [one] Attacked in 24 hours
   *[other] Attacked in { $days } days
}
attacks-none-blocked = No address is blocked now.
attacks-show-all = Show all { $count }
attacks-stop-filtering = Stop filtering by this
attacks-only-filter = Only { $name }
attacks-col-address = Address
attacks-col-from = From
attacks-col-rules = Rules
attacks-col-targets = Targets
attacks-col-attacks = Attacks
attacks-col-last = Last
attacks-col-blocked-for = Blocked for
attacks-col-rule = Rule
attacks-col-target = Target
attacks-col-result = Result
attacks-col-events = Events
attacks-its-attacks = Its attacks
attacks-not-now = Not now
attacks-more-sr = more
attacks-addresses-attacked = Addresses that attacked
attacks-now = Now
attacks-blocked-until = Blocked until { $at }
attacks-not-blocked = Not blocked
attacks-last-attack = Last attack
attacks-lookup = Look it up in CrowdSec
attacks-see-attacks = See the attacks
attacks-band-summary = { $days ->
    [one] { $attacks } in 24 hours
   *[other] { $attacks } in { $days } days
}
attacks-band-not-blocked = { $count } not blocked

## Attacks findings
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
    [one] It caught { $addresses } that no other CrowdSec rule blocked. If it is an attacker, it can start to block.
   *[other] It caught { $addresses } that no other CrowdSec rule blocked. If they are all attackers, it can start to block.
}
findings-both-title = { $count ->
    [one] { $count } address was caught by CrowdSec and fail2ban
   *[other] { $count } addresses were caught by CrowdSec and fail2ban
}
findings-both-what = { $addresses }. Each tool saw them on its own, so they are unlikely to be a mistake.
findings-several-servers-title = { $count ->
    [one] { $count } address was banned on one server after another
   *[other] { $count } addresses were banned on one server after another
}
findings-several-servers-what = { $addresses }. fail2ban only blocks on its own server, so the others stayed open to them.
findings-copied = Copied
findings-copy-command = Copy the command to block it

## World map
map-attack-tooltip = { $count ->
    [one] { $count } attack
   *[other] { $count } attacks
}
map-lights = { $hours ->
    [one] The lights are the attacks of the last hour: the larger and brighter, the more. The one with a ring is the latest.
   *[other] The lights are the attacks of the last { $hours } hours: the larger and brighter, the more. The one with a ring is the latest.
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

## Websites
websites-title = Websites
websites-all = All websites
websites-see-all = See websites
websites-empty-config = No source says how your websites are. Let Alertfold read your Gatus:
websites-empty-hidden = If it already does, the page is hidden with
websites-headline-none = No websites yet
websites-not-asked = The websites could not be asked for. It is tried again on its own.
websites-outdated = The websites could not be asked for again.
websites-headline-up = All websites are up
websites-headline-some = { $count ->
    [one] { $count } website is up, and nothing is known of the rest
   *[other] { $count } websites are up, and nothing is known of the rest
}
websites-headline-unknown = Nothing is known of the websites now
websites-headline-down = { $count ->
    [one] { $count } website is down
   *[other] { $count } websites are down
}
websites-headline-partial = { $count ->
    [one] { $count } website fails from some places
   *[other] { $count } websites fail from some places
}
websites-wrong = Not well
websites-no-group = Others
websites-none-so = There are none like that now.
websites-only-all = All
websites-only-down = Down
websites-only-partial = Only from some places
websites-only-certificate = Certificate ends soon
websites-not-read = { $place }: could not be read for { $duration }.
websites-uptime = Uptime
websites-uptime-of = Uptime { $uptime }
websites-response = Response time
websites-certificate = Certificate
websites-certificate-over = Ended
websites-certificates-soon = { $count ->
    [one] { $count } certificate ends soon
   *[other] { $count } certificates end soon
}
websites-days = { $count ->
    [one] { $count } day
   *[other] { $count } days
}
websites-state-up = Up
websites-state-down = Down
websites-state-down-for = Down for { $duration }
websites-state-partial = Fails from { $places }
websites-state-unknown = Not checked lately
websites-untold-short = no alert
websites-untold = No alert came for this. Check that its source sends them here.
websites-no-checks = No checks
websites-part-down = Down for { $duration }
websites-part-down-some = { $count ->
    [one] { $count } website was down
   *[other] { $count } websites were down
}
websites-part-failed = { $failed } of { $count } checks failed
websites-part-well = All checks went well
websites-part-took = { $time } on average
websites-bars = Something failed in { $failed } of { $count } parts of the time
websites-bars-last = The last time was { $when }: { $what }
websites-line = Response time from { $place }
websites-view-down = Does not reach it
websites-view-last = Last checked { $ago }
websites-reached = { $share } of { $count } checks went well
websites-open = Open
websites-alerts = Alerts
websites-no-alerts = None in this time.
websites-lasted = Lasted { $duration }
websites-still-open = Still open
websites-failures = Latest failed checks
websites-no-failures = None in the last two days.
websites-conditions = What is checked
websites-condition-met = Met
websites-condition-failed = Not met
websites-gone = No source checks this website now.
websites-band-uptime = { $days ->
    [one] { $uptime } uptime in 24 hours
   *[other] { $uptime } uptime in { $days } days
}
