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

## Options

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Enables grouping. Set it to `false` to turn grouping on only for certain natures |
| `by` | `[]` | What alerts must have in common, besides their nature: `"server"`, `"site"`, `"image"`, `"repository"`, `"address"`, `"source"`, `"service"`, `"severity"` or `"labels.NAME"`. If there are several, all of them must match |
| `window_seconds` | `120` | Maximum time since the last alert for a new one to join the group |
| `max_minutes` | `15` | Maximum age of a group. Later alerts start a new one |
| `max_alerts` | `50` | Maximum number of alerts in a group |
| `wait_seconds` | `0` | How long to hold the first alert so that others can join it. Alerts at or above `tell_from` are sent immediately |
| `update_seconds` | `10` | Minimum time between updates to a message. Defaults to `60` for email, for Gotify and for ntfy with `updates = false`. Button presses are applied immediately |
| `tell_from` | `"critical"` | Send the message again when an alert of this severity or higher joins: `"critical"`, `"warning"`, `"info"` or `"never"` |
| `alone_from` | `"never"` | Send alerts of this severity or higher in a message of their own |
| `list` | `15` | Maximum number of alerts listed in the message. The rest are shown as a count |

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
`"labels.NAME"`, where all the alerts without the field are grouped together.

## Behavior

- The message is also sent again when an alert becomes more severe or its silence
  expires.
- If every alert in the group is resolved, the next one that joins is a new problem. The
  message is sent again, whatever its severity and `tell_from`.
- Buttons apply to every open alert in the group.
- Emails and Gotify messages can't be edited, so Alertfold sends another one when alerts
  are added or resolved. Emails stay in the same thread. Increase `update_seconds` to
  receive fewer.
- Alerts that couldn't be delivered, for example during a network outage, are grouped
  when delivery resumes.
- Webhook destinations don't support grouping and receive each alert separately.

## Group templates

For Telegram, use `group_template` to customize grouped messages, or
`group_templates.NATURE` for a specific nature. The syntax is the same as in
[message templates](templates.md).

| Variable | Description |
|---|---|
| `icon`, `nature` | Icon and nature of the group |
| `title` | Name of the nature, such as `Outages` |
| `state` | Summary, such as `2 open, 1 resolved` |
| `total`, `open`, `resolved` | Number of alerts |
| `alerts` | Listed alerts. Each one has the variables of a message template, plus `url` |
| `more` | Number of alerts that aren't listed |

```toml
[destinations.telegram]
group_template = '''
{{ icon }} <b>{{ title }}</b> ({{ total }})
{% for alert in alerts %}{{ alert.icon }} {{ alert.title }}
{% endfor %}{% if more %}+{{ more }}{% endif %}'''
```
