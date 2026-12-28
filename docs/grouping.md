# Grouping alerts

When a server goes down, everything that runs on it starts to fail. Enable `grouping` on
a destination to combine alerts that arrive close together into one message:

```toml
[destinations.grouping]
```

> 🔴 **Outages: 2 open, 1 resolved**\
> 🔴 Database is down · db ✋ Ana\
> 🟠 Shop is slow · shop\
> ✅ Login is failing · login

The first alert is sent immediately. Later alerts are added to the same message, which is
updated as they are resolved. If a critical alert joins the group, Alertfold sends the
message again to trigger a notification and deletes the previous one.

Only alerts of the same nature are grouped. The web interface always lists every alert
separately.

It is also sent again when the group grows to 5, 15 and 40 open alerts, so you notice that a
problem is spreading. Use a [preset](#presets) to be notified more or less often.

## Presets

`preset` sets how much noise a destination makes. You don't need to change anything else:

```toml
[destinations.grouping]
preset = "quiet"
```

- `"loud"` notifies you of every warning that joins a group and of every time an alert comes
  back. It also reminds you of open warnings, and sooner.
- `"balanced"` is the default.
- `"quiet"` holds alerts that aren't critical for a minute, so that others can join them, and
  doesn't tell you about those that [end before that](#brief-alerts). It keeps groups open for
  longer. It notifies you less often when an alert keeps coming back,
  when a group grows and when a critical alert stays open.

With all of them, a critical alert that is still open is sent immediately, and you are
notified when an alert gets worse, keeps coming back or spreads. A critical alert that ended
before it could be sent waits like the others, but you are always told about it.

| Option | `"loud"` | `"balanced"` | `"quiet"` |
|---|---|---|---|
| `window_seconds` | `120` | `120` | `600` |
| `max_minutes` | `15` | `15` | `60` |
| `wait_seconds` | `0` | `0` | `60` |
| `skip_brief` | `false` | `false` | `true` |
| `update_seconds` | `10` or `60` | `10` or `60` | `30` or `300` |
| `tell_from` | `"warning"` | `"critical"` | `"critical"` |
| `quiet_after` | `0` | `3` | `2` |
| `grow_at` | `[5, 15, 40]` | `[5, 15, 40]` | `[10, 40]` |
| `remind_after` | `[30, 60, 240, 1440]` | `[60, 240, 1440]` | `[240, 1440]` |
| `remind_from` | `"warning"` | `"critical"` | `"critical"` |

The second number of `update_seconds` is for [messages that can't be edited](#options).
Options that you set yourself take precedence over the preset, and the options that aren't in
the table don't depend on it. If you set a preset for a nature, it also replaces what the
destination sets for the options of the table:

```toml
[destinations.grouping]
preset = "quiet"
by = ["server"]

[destinations.grouping.natures.outage]
preset = "loud"          # still grouped by server
```

## Options

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Enables grouping. Set it to `false` to turn grouping on only for certain natures |
| `preset` | `"balanced"` | How much noise to make: `"loud"`, `"balanced"` or `"quiet"`. It changes the defaults below. See [Presets](#presets) |
| `by` | `[]` | What alerts must have in common, besides their nature: `"server"`, `"site"`, `"image"`, `"repository"`, `"address"`, `"source"`, `"service"`, `"severity"` or `"labels.NAME"`. If there are several, all of them must match |
| `window_seconds` | `120` | Maximum time since the last alert for a new one to join the group |
| `max_minutes` | `15` | Maximum age of a group. Later alerts start a new one |
| `max_alerts` | `50` | Maximum number of alerts in a group |
| `wait_seconds` | `0` | How long to hold the first alert so that others can join it. Open alerts at or above `tell_from` are sent immediately |
| `skip_brief` | `false` | Don't send alerts that end before `wait_seconds` is over. It has no effect if `wait_seconds` is `0`. See [Brief alerts](#brief-alerts) |
| `update_seconds` | `10` | Minimum time between updates to a message. Defaults to `60` for email, for Gotify and for ntfy with `updates = false`. Button presses are applied immediately |
| `tell_from` | `"critical"` | Send the message again when an alert of this severity or higher joins: `"critical"`, `"warning"`, `"info"` or `"never"` |
| `alone_from` | `"never"` | Send alerts of this severity or higher in a message of their own |
| `list` | `15` | Maximum number of alerts listed in the message. The rest are shown as a count |
| `quiet_after` | `3` | Number of times in a row that an alert can come back before it stops making a sound, at least `2`. `0` to always notify. See [Alerts that keep coming back](#alerts-that-keep-coming-back) |
| `grow_at` | `[5, 15, 40]` | Send the message again when this many of its alerts are open. If you set it, no number can be higher than the `max_alerts` that applies there. `[]` to never do it |
| `remind_after` | `[60, 240, 1440]` | Minutes after which an alert that is still open, and that nobody has acknowledged, notifies you again, each from `30` to `43200`. The highest one repeats. `[]` to never do it. See [Reminders](#reminders) |
| `remind_from` | `"critical"` | Send reminders of alerts of this severity or higher: `"critical"`, `"warning"`, `"info"` or `"never"` |

You can override any option for a specific nature:

```toml
[destinations.grouping]
by = ["labels.cluster"]

[destinations.grouping.natures.security]
enabled = false

[destinations.grouping.natures.update]
wait_seconds = 300
max_minutes = 720
window_seconds = 43200
```

## Grouping by what alerts are about

Each tool names things its own way. With `"server"`, `"site"`, `"image"`, `"repository"` or
`"address"`, Alertfold compares [what alerts are about](sources.md#what-alerts-are-about)
instead of a label:

```toml
[destinations.grouping]
by = ["server"]
```

- `by = ["server"]` combines what fails on one server, separately from the others.
- `by = ["site"]` combines the alerts of Gatus and Uptime Kuma about the same website.

An alert gets a message of its own if Alertfold doesn't know what it is about, for
example an outage without a known server. This is different from `"service"` and
`"labels.NAME"`, where all the alerts without the field are grouped together. If the same
alert [keeps coming back](#alerts-that-keep-coming-back), it still uses its own message.

## Behavior

- The message is also sent again when an alert becomes more severe or its silence
  expires.
- If every alert in the group is resolved, the next one that joins is a new problem. The
  message is sent again, whatever its severity and `tell_from`.
- Each number of `grow_at` notifies you once, whatever `tell_from` says, even if alerts of
  the group are resolved and others open. If many open together, you are notified once.
  Silenced alerts don't count, nor do those that
  [keep coming back](#alerts-that-keep-coming-back) once they no longer notify you.
  Acknowledged alerts do count, because a problem that spreads matters even if somebody is
  working on it, but they don't make the notification more urgent.
- Buttons apply to every open alert in the group.
- Emails and Gotify messages can't be edited, so Alertfold sends another one when alerts
  are added or resolved. Emails stay in the same thread. Increase `update_seconds` to
  receive fewer.
- Alerts that couldn't be delivered, for example during a network outage, are grouped
  when delivery resumes. If an alert at or above `tell_from` joins them, or one of
  them becomes more severe and is now at or above it, Alertfold tries again at once. If
  that fails too, later alerts wait for the next retry.
- Webhook destinations don't support grouping and receive each alert separately.

## Brief alerts

Some alerts are over in seconds, such as a check that fails once. With `skip_brief`, an alert
that ends before `wait_seconds` is over isn't sent. You can still see it in the web interface.

```toml
[destinations.grouping]
wait_seconds = 60
skip_brief = true
```

You are always told about:

- critical alerts, and those at or above `tell_from`, even if they became less severe before
  they ended
- alerts that had to be sent and couldn't be, for example during a network outage
- an alert that opens again within 30 minutes, however brief it is each time. After you have
  been told, it is like any other that [keeps coming back](#alerts-that-keep-coming-back),
  even if it goes from one server to another and you group them by `"server"`
- many brief alerts in the same group: as many as the lowest number of `grow_at`, or
  `max_alerts` if it is lower, because something is happening. If `grow_at` is `[]`, there is
  no such limit

If another alert of the group is still open, or lasted longer, the message is sent and lists
the brief ones too. Alerts that `alone_from` sends in a message of their own aren't held, so
they are always sent.

## Alerts that keep coming back

An alert that opens again within 30 minutes of being resolved is the same problem coming
back. Its message says so, instead of listing it again:

> 🟠 **Shop is slow**\
> 🔁 3rd time in 20m

By default, you are notified the first three times. While other alerts of the same message are open,
the first two follow `tell_from`, like any other alert that joins. The last one always
notifies you, whatever `tell_from` says, so that you know that it keeps coming back.

From then on Alertfold only updates the message, until the alert has been calm for 30
minutes. You are still notified if:

- it stays open for 30 minutes and nobody has acknowledged it. If it is silenced by then,
  you are notified when you remove the silence
- it becomes more severe than you have been notified of
- you silenced it and it becomes more severe than what you silenced
- it opened while it was silenced, and the silence expires

If it comes back in a new message, the old one says that it escalated, if it is more severe
now, or that it continued, instead of that it is resolved.

Where messages can't be edited, such as in email, Alertfold sends nothing while the alert
keeps coming back, and tells you that it is resolved after 30 calm minutes.

Use `quiet_after` or a [preset](#presets) to change the number of times, or set it to `0` to be notified of all of
them. This doesn't apply to alerts that `alone_from` sends in a message of their own, or to
destinations without grouping. Their messages still say how many times it came back.

## Reminders

By default, if a critical alert is still open after 1 hour, 4 hours and 24 hours, and nobody
has acknowledged it, Alertfold sends its message again to notify you. After that it does so
every 24 hours. The message says so:

> 🔴 **Database is down**\
> ⏰ Still open after 4h 0m

- The time counts from when the alert became critical, or whatever severity it has now.
- A group sends one reminder for all its alerts, when the oldest one that still needs
  reminders is due. The message names first the alerts that it is about.
- Acknowledge the alert to stop its reminders. If you release it, the time counts again from
  that moment, or it joins the next reminder of its group if there is one.
- While it is silenced there are none, and it doesn't change those of other alerts. One that
  was due by then is sent as soon as you remove the silence.
- After any other notification of the same message, the next reminder comes at least 30
  minutes later, unless you remove a silence.

Use `remind_after` to change when they are sent, and `remind_from` to change for which
alerts. Alerts that `alone_from` sends in a message of their own have reminders too.
Destinations without grouping have none.

## Group templates

For Telegram, use `group_template` to customize grouped messages, or
`group_templates.NATURE` for a specific nature. The syntax is the same as in
[message templates](templates.md).

| Variable | Description |
|---|---|
| `icon`, `nature` | Icon and nature of the group |
| `title` | Name of the nature, such as `Outages` |
| `state` | Summary, such as `2 open, 1 resolved` |
| `total`, `open`, `resolved` | Number of alerts. `resolved` leaves out those that came back in another message |
| `alerts` | Listed alerts. Each one has the variables of a message template, plus `url` |
| `more` | Number of alerts that aren't listed |

```toml
[destinations.telegram]
group_template = '''
{{ icon }} <b>{{ title }}</b> ({{ total }})
{% for alert in alerts %}{{ alert.icon }} {{ alert.title }}
{% endfor %}{% if more %}+{{ more }}{% endif %}'''
```
