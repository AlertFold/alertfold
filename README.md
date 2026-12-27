# Alertfold

**Every alert, folded into the right place.**

Alertfold is a self-hosted alert hub. It receives alerts from your monitoring and
security tools, deduplicates them and routes them to Telegram, Slack, Discord, ntfy,
Gotify, email or a webhook. Alerts are sorted by what they are (outages, degradation, security,
vulnerabilities, updates and tasks) rather than by the tool that sent them.

- **Deduplication.** Repeated reports of the same problem update one message. When the
  problem is resolved, the message says so.
- **Grouping.** Alerts that fire together can [share a message](#grouping-alerts).
- **Reliable delivery.** Alerts are stored in SQLite before they are sent, and failed
  deliveries are retried with backoff. A failing destination doesn't block the others.
- **Web interface.** Open alerts, history, trends and the health of every source and
  destination.
- **Easy to run.** A single binary with one configuration file. No external database.

> [!WARNING]
> Alertfold is in alpha, and releases may contain breaking changes. Read the release
> notes and back up the database before upgrading.

| | Supported |
|---|---|
| **Sources** | Alertmanager, Gatus, Uptime Kuma, Beszel, Healthchecks, GitHub, Trivy, Diun, Watchtower, CrowdSec, fail2ban, [scheduled jobs](docs/sources.md#scheduled-jobs-kind--jobs) and any tool that can send JSON over HTTP |
| **Destinations** | Telegram, Slack, Discord, ntfy, Gotify, email and webhook |

## Quick start

### Try it

`alertfold demo` runs Alertfold with an invented company. It needs no configuration, sends
nothing, keeps everything in memory and starts over every 30 minutes:

```sh
docker run -p 127.0.0.1:8080:8080 ghcr.io/alertfold/alertfold:latest demo --listen 0.0.0.0:8080
```

### Docker

Images are available for `amd64` and `arm64`. Download the example configuration:

```sh
curl -o alertfold.toml https://raw.githubusercontent.com/AlertFold/alertfold/main/alertfold.example.toml
```

Edit it to match your setup. In a container, set `listen = "0.0.0.0:8080"` and
`database = "/data/alertfold.db"`. Put the secrets it references, such as
`ALERTFOLD_WEB_PASSWORD`, in a `.env` file, then start the container:

```sh
docker run -p 127.0.0.1:8080:8080 --env-file .env \
  -v ./alertfold.toml:/etc/alertfold/alertfold.toml:ro -v alertfold:/data \
  ghcr.io/alertfold/alertfold:0.0.2
```

Alertfold serves plain HTTP. Put it behind a reverse proxy with TLS before exposing it.

### From source

You need Rust and [Bun](https://bun.sh).

```sh
cp alertfold.example.toml alertfold.toml   # edit it before you continue
export ALERTFOLD_WEB_PASSWORD=...          # and any other secret it references
(cd web && bun install && bun run build)
cargo run --release -- check               # validate the configuration
cargo run --release
```

To build the Docker image instead, run `docker build -t alertfold .`. `scripts/image.sh`
builds it, tests it and scans it with [Trivy](https://trivy.dev).

## Destinations

### Telegram

1. Create a bot with [@BotFather](https://t.me/BotFather) and add its token to the
   configuration:

   ```toml
   [[destinations]]
   name = "ops"
   [destinations.telegram]
   token = { env = "ALERTFOLD_TELEGRAM_TOKEN" }
   ```

2. Start Alertfold. It logs two links, which also appear in the web interface if it has
   a password:
   - **Private chat:** topics are enabled automatically.
   - **Group:** use this one to share alerts with your team. To sort them into topics,
     enable **Topics** in the group settings and make the bot an administrator with
     permission to manage topics.
3. Open one of the links and press **Start**. You can then send a test alert from the
   chat.

Each link works once. To connect a different chat, run `alertfold unlink NAME` to get a
new link. Alerts received before a chat is connected are delivered once it is.

The chat is stored under the destination's name. If you rename the destination, you need
to connect it again.

#### Multiple chats

To send alerts to several chats, add one destination per chat with the same bot token.
Each destination gets its own link. Use routes to decide what goes where, for example
everything to the group and only critical alerts to you.

#### Buttons

Open alerts have buttons that anyone in the chat can use:

- **I'm on it** acknowledges the alert. Your name appears in every chat that received it
  and in the web interface.
- **1 hour**, **1 day** and **Until it ends** silence the alert. Existing messages keep
  updating, but no new ones are sent, even if the problem is resolved and comes back.
  You are notified again if the severity increases, or if the problem is still open when
  the silence expires.

#### Using an existing bot

Use a dedicated bot if you can. Telegram delivers each update to a single consumer, so
two programs can't read from the same bot. If another program already uses it, set
`chat_id` in the configuration. Buttons are then disabled. Set `buttons = true` only if
nothing else reads from the bot.

#### Polling and webhooks

By default, Alertfold polls Telegram for updates and doesn't need to be reachable from
the internet. If it has a public address, you can set `webhook_url` to receive updates
through a webhook instead. See
[Securing the Telegram webhook](#securing-the-telegram-webhook).

### Slack

1. [Create a Slack app](https://api.slack.com/apps) from scratch in your workspace.
2. Under **OAuth & Permissions**, add the `chat:write` bot token scope and install the
   app. Copy the bot token, which starts with `xoxb-`.
3. Invite the bot to the channel with `/invite @your-bot`.
4. Add the destination. The channel ID is at the bottom of the channel's **About** tab:

   ```toml
   [[destinations]]
   name = "slack"
   [destinations.slack]
   token = { env = "ALERTFOLD_SLACK_TOKEN" }
   channel = "C0123456789"
   channels.security = "C9876543210"     # optional, overrides the channel by nature
   ```

Invite the bot to every channel you configure. If it can't post to a nature's channel,
the alert goes to `channel` instead.

Slack messages don't have buttons yet. Set `url` in `[web]` to add a link to each message
that opens the alert, where you can acknowledge or silence it.

Alerts can't mention users or channels, whatever text they contain. Notification sounds
are controlled by each member's Slack settings.

### Discord

1. In the channel settings, go to **Integrations → Webhooks**, create a webhook and copy
   its URL. Anyone with this URL can post to the channel, so treat it as a secret.
2. Add the destination:

   ```toml
   [[destinations]]
   name = "discord"
   [destinations.discord]
   webhook_url = { env = "ALERTFOLD_DISCORD_WEBHOOK" }
   sound_from = "critical"                    # less severe alerts are silent
   threads.security = 1234567890123456789     # optional, a thread by nature
   ```

In a forum channel, Alertfold creates one post for each nature. Discord doesn't let
webhooks create threads in text channels, so to use threads there, create them yourself
and set their IDs in `threads`. To copy a thread ID, enable Developer Mode in Discord and
choose **Copy Thread ID** from the thread's menu.

Discord only allows bots to add buttons, so messages sent through a webhook don't have
any. Set `url` in `[web]` to add a link that opens the alert, where you can acknowledge
or silence it.

Alerts can't mention users or roles, whatever text they contain.

### ntfy

Send push notifications to your phone with [ntfy.sh](https://ntfy.sh) or a
[self-hosted server](https://docs.ntfy.sh/install/):

```toml
[[destinations]]
name = "phone"
[destinations.ntfy]
url = "https://ntfy.example.com"           # defaults to https://ntfy.sh
topic = "alerts"
token = { env = "ALERTFOLD_NTFY_TOKEN" }   # if the server requires authentication
topics.security = "alerts-security"        # optional, overrides the topic by nature
```

> [!IMPORTANT]
> Topics on ntfy.sh are public. Anyone who knows the name can read your alerts, so choose
> one that is hard to guess, or reserve it.

The free tier of ntfy.sh allows 250 messages a day, and every update to an alert counts
as a message.

**iPhone:** set `updates = false`. The iOS app can't update a notification and shows a new
one for every change. With updates disabled, you get a notification when an alert opens,
when its severity changes and when it is resolved. Updating notifications on Android and
the web requires ntfy server 2.16 or later.

Critical alerts are sent with the highest priority and warnings with the default one.
Everything else, including updates and resolutions, is silent.

If `url` is set in `[web]`, tapping a notification opens the alert, where you can
acknowledge or silence it. Up to three of the alert's links are shown as buttons.

### Gotify

Send push notifications through your [Gotify](https://gotify.net) server:

1. In Gotify, go to **Apps**, create an application and copy its token. The token of a
   client doesn't work.
2. Add the destination:

   ```toml
   [[destinations]]
   name = "gotify"
   [destinations.gotify]
   url = "https://gotify.example.com"
   token = { env = "ALERTFOLD_GOTIFY_TOKEN" }
   tokens.security = { env = "ALERTFOLD_GOTIFY_SECURITY_TOKEN" }   # optional, another application by nature
   ```

Gotify messages can't be edited. You get one when an alert opens, when its severity
changes and when it is resolved.

Critical alerts are sent with priority 8, warnings with 5 and everything else, including
resolutions, with 2, which the Android app shows without a sound.

If `url` is set in `[web]`, tapping a notification on Android opens the alert, where you
can acknowledge or silence it. The alert's links are also listed in the message.

### Email

Email works through any SMTP server or [Resend](https://resend.com). It makes a good
backup for a chat destination. This example only emails critical alerts:

```toml
[[destinations]]
name = "mail"
[destinations.email]
from = "Alertfold <alerts@example.com>"
to = ["ops@example.com"]
[destinations.email.smtp]
host = "smtp.example.com"
username = "alerts@example.com"
password = { env = "ALERTFOLD_SMTP_PASSWORD" }

[[routes]]
min_severity = "critical"
destinations = ["mail"]
```

To use Resend, verify your domain there and replace the `smtp` section with:

```toml
[destinations.email.resend]
api_key = { env = "ALERTFOLD_RESEND_KEY" }
```

Alertfold sends an email when an alert opens, when its severity changes and when it is
resolved. All of them belong to the same thread.

#### Encryption

SMTP uses STARTTLS on port 587 by default. For implicit TLS on port 465, set
`security = "tls"`. Alertfold refuses to send over an unencrypted connection unless you
set `security = "none"`.

#### Recipients

`to`, `cc`, `bcc` and `reply_to` take lists of addresses, with up to 50 recipients in
total. With SMTP you can leave out `to` and only use `bcc`. Resend requires at least one
address in `to`.

You can override the sender and recipients for each nature. Anything you leave out is
inherited, and an empty list clears the inherited value:

```toml
[destinations.email.natures.security]
from = "Security <security@example.com>"
to = ["security-team@example.com"]
bcc = []
```

#### Deliverability

Configure SPF, DKIM and DMARC for the domain in `from`, or your alerts may end up in the
spam folder. Your email provider's documentation explains which DNS records to add.

### Webhook

A webhook destination sends each alert as signed JSON. See
[Webhook destination](docs/sources.md#webhook-destination).

### Removing or renaming a destination

If Alertfold starts and a destination is no longer in the configuration, its pending
notifications, message references and saved settings, including the connected Telegram
chat, are permanently deleted. Renaming a destination has the same effect. The alert
history is kept.

> [!WARNING]
> This also happens if you leave out a destination by mistake. Review the configuration
> before you restart Alertfold.

When you change where a destination sends its alerts, for example to a different Telegram
`chat_id`, give it a new name. If you keep the name, Alertfold doesn't treat it as a new
destination and keeps the old data.

## Grouping alerts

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

### Options

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Enables grouping. Set it to `false` to turn grouping on only for certain natures |
| `by` | `[]` | Additional fields that must match: `"source"`, `"service"`, `"severity"` or `"labels.NAME"` |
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

### Behavior

- The message is also sent again when an alert becomes more severe or its silence
  expires.
- Buttons apply to every open alert in the group.
- Emails and Gotify messages can't be edited, so Alertfold sends another one when alerts
  are added or resolved. Emails stay in the same thread. Increase `update_seconds` to
  receive fewer.
- Alerts that couldn't be delivered, for example during a network outage, are grouped
  when delivery resumes.
- Webhook destinations don't support grouping and receive each alert separately.

### Group templates

For Telegram, use `group_template` to customize grouped messages, or
`group_templates.NATURE` for a specific nature. The syntax is the same as in
[message templates](#message-templates).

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

## Message templates

Telegram messages can be customized with `template`, or with `templates.NATURE` for a
specific nature:

```toml
[destinations.telegram]
token = { env = "ALERTFOLD_TELEGRAM_TOKEN" }
template = '''
{{ icon }} <b>{{ title }}</b>
{% if duration %}Fixed after {{ duration }}{% else %}{{ summary }}{% endif %}
{% if labels.team %}👥 {{ labels.team }}{% endif %}'''
templates.update = "{{ icon }} {{ title }}"
```

Templates use [Jinja syntax](https://docs.rs/minijinja/latest/minijinja/syntax/) and the
[HTML tags supported by Telegram](https://core.telegram.org/bots/api#html-style). Values
from the alert are escaped automatically.

| Variable | Description |
|---|---|
| `id` | Alert ID |
| `icon`, `title`, `summary` | Content of the alert |
| `service`, `source` | Affected service, and the source that sent the alert |
| `nature` | `outage`, `degradation`, `security`, `vulnerability`, `update` or `task` |
| `severity` | `critical`, `warning` or `info` |
| `status` | `open`, `resolved` or `notice` |
| `count` | Number of times the alert was reported |
| `labels.NAME` | Value of a label |
| `links` | List of links, each with a `title` and a `url` |
| `first_seen`, `last_seen`, `resolved_at` | Timestamps |
| `duration` | How long the alert was open. Only set once it is resolved |
| `quiet` | True if the alert was closed because its source stopped reporting it |

Acknowledgements and silences are added below the message and aren't part of the template.

`alertfold check` reports syntax errors and unknown variables. If a template fails to
render, or Telegram rejects the result, Alertfold sends the alert with the default
template and shows the error in the web interface.

## Web interface

The dashboard shows open alerts, a timeline of recent ones and the health of your sources
and destinations. You can acknowledge or silence an open alert there or on its own page. In
a list of alerts, press `J` and `K` to go to the next and the previous one.

The theme follows your system. To use the other one, press the button at the right of the top
bar: your browser remembers it.

The list at `/alerts` can be filtered by status, category, severity and source. Filters
are kept in the URL, so you can bookmark a view such as `/alerts?nature=security`.

### Linking messages to alerts

Set `url` in `[web]` to the public address of Alertfold, and every message will include a
link to its alert:

```toml
[web]
url = "https://alerts.example.com"
```

### Playground

Use `/playground` to preview a message template as you write it and to send a test
message to any destination.

- Edit the template in the **Visual** or **Code** tab. Some templates, such as those with
  conditional HTML tags, can only be edited as code.
- Under **Values**, pick a sample or a real alert and change its fields to see how the
  message handles long titles or missing values. This doesn't modify the alert.
- The playground doesn't save anything. When you are done, copy the result from the
  **Configuration** tab into `alertfold.toml`.

## Sources

See [docs/sources.md](docs/sources.md) for how to connect each supported tool.

Scripts and other tools can send alerts through the HTTP API, using a source of kind
`events`:

```sh
curl https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"status": "firing", "key": "backup/db-1", "nature": "task",
       "severity": "critical", "title": "Backup failed"}'
```

To resolve the alert, send the same key again:

```sh
curl https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"status": "resolved", "key": "backup/db-1"}'
```

For Rust programs, use the [`alertfold-sdk`](crates/alertfold-sdk) crate.

## AI agents

[llms.txt](llms.txt) is a short guide for AI assistants and coding agents that configure
Alertfold, send alerts to it or work on its code. Give them this address:

```
https://raw.githubusercontent.com/AlertFold/alertfold/main/llms.txt
```

## Security

### Securing the web interface

Anyone with access to the web interface can read every alert, silence it and send test
messages. Choose at least one of these methods to protect it:

| Method | Setup | Recommended for |
|---|---|---|
| **Single sign-on** | Forward authentication in your reverse proxy: Traefik [`ForwardAuth`](https://doc.traefik.io/traefik/middlewares/http/forwardauth/), Caddy [`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth) or nginx [`auth_request`](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html), with an identity provider such as [authentik](https://docs.goauthentik.io/add-secure-apps/providers/proxy/), [Authelia](https://www.authelia.com/integration/proxies/introduction/) or [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/) | Teams. Each person has their own account, with two-factor authentication if the provider supports it |
| **HTTP Basic authentication** | Set `password` in `[web]`. Use a long random password, and only over HTTPS | One person or a small team |
| **VPN** | Don't expose Alertfold to the internet. Reach it through WireGuard, Tailscale or similar | Private networks |
| **IP allowlist** | Restrict access by address in the reverse proxy, for example with Traefik's [`IPAllowList`](https://doc.traefik.io/traefik/middlewares/http/ipallowlist/) | An extra layer when you have a fixed address |

If you use forward authentication:

- Exclude `/api/v1/events`, `/healthz`, `/healthz/deliveries` and `/telegram/`, because
  tools can't sign in. The events API and the Telegram webhook have their own
  authentication.
- Protect every other path, including `/playground/`.
- Make sure Alertfold can only be reached through the proxy. Otherwise, other containers
  on the same network could bypass the login. If you can't guarantee this, set a
  `password` as well.
- To show who acknowledged an alert, set `user_header` in `[web]` to the header that
  contains the username, such as `Remote-User` for Authelia or `X-authentik-username` for
  authentik. The proxy must overwrite this header if a client sends it. If it isn't set,
  actions are attributed to `username`, or to "Somebody" if there is no password.

### Securing the Telegram webhook

If you use `webhook_url`:

- Expose only `/telegram/` to the internet. If your tools are on a private network, keep
  the web interface and `/api/` there too.
- Restrict `/telegram/` to Telegram's addresses, currently `149.154.160.0/20` and
  `91.108.4.0/22`. These can change, so check the
  [list published by Telegram](https://core.telegram.org/bots/webhooks#an-open-port).
  Behind a CDN, apply the filter there or use the client's real address, because your
  proxy only sees the CDN's.

The allowlist is an additional layer. Alertfold already rejects requests that don't carry
the secret it shares with Telegram.

## Monitoring Alertfold

Alertfold can't alert you when the server it runs on goes down. If possible, run it on a
different server from the ones it watches, and check it with an external monitor that
notifies you through another service.

| Endpoint | Description |
|---|---|
| `/healthz` | Returns 200 while Alertfold is running and can read its database. Suitable as a liveness probe |
| `/healthz/deliveries` | Returns 503 when alerts have failed to reach a destination for about ten minutes, for example because the bot was removed from the group |

Don't use `/healthz/deliveries` to restart Alertfold, because a restart won't fix a
delivery problem. The web interface shows which destination is failing and why.

## License

The server is licensed under [AGPL-3.0](LICENSE). You can use it for any purpose, but if
you offer a modified version over a network, you must make its source available to its
users. The SDK is
licensed under [Apache-2.0](crates/alertfold-sdk/LICENSE), so your integrations can use
any license.
