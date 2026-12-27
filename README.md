# Alertfold

**Every alert, folded into the right place.**

Alertfold collects the alerts of all your tools and sorts them by what they
*are*, not by where they come from: outages, degradation, security,
vulnerabilities, updates and tasks. In Telegram, each one is a topic.

- **One problem, one message.** Repeats are counted, not sent again, and the
  message changes to ✅ when the problem ends.
- **Many at once, one message too.** If you want, those that come together
  [share one](#many-alerts-at-once), and you choose which and when.
- **Retries.** SQLite keeps alerts before sending. If a destination fails, retries
  continue with backoff while the alert is retained. Other destinations carry on.
  `retention_days` must be at least 1 (default 90). History cleanup also removes
  pending deliveries for expired notices and resolved alerts.
- **Small.** One binary, one file of configuration, no database to run.
- **A dashboard** with what is open, what was going on at once, how it changes
  over time, and whether every source and destination is working. It is in the
  same binary.

> **Alpha.** It works, but anything can change from one version to the next. Read what
> changed before you update, and keep a copy of the database.

| | Now | Planned |
|---|---|---|
| **Sources** | Alertmanager, Gatus, Diun, Trivy, CrowdSec, fail2ban, Beszel, Healthchecks, GitHub, [jobs that have to report](docs/sources.md#jobs-that-have-to-report-kind--jobs), anything that can `POST` JSON | |
| **Destinations** | Telegram, Slack, Discord, ntfy, email, webhook | |
| **Web** | What is going on, the history of each alert, trends, an area for CrowdSec and its health, a playground for messages, acknowledge and silence | |

## Try it

With Docker, for Intel, AMD and ARM:

```sh
curl -o alertfold.toml https://raw.githubusercontent.com/AlertFold/alertfold/main/alertfold.example.toml
docker run -p 127.0.0.1:8080:8080 --env-file .env \
  -v ./alertfold.toml:/etc/alertfold/alertfold.toml:ro -v alertfold:/data \
  ghcr.io/alertfold/alertfold:0.0.1
```

Before the second one, edit `alertfold.toml`, which needs `listen = "0.0.0.0:8080"`
and `database = "/data/alertfold.db"`, and put the secrets that it names in `.env`,
such as `ALERTFOLD_WEB_PASSWORD=...`.

Or from the code, where `docker build -t alertfold .` makes the same image:

```sh
cp alertfold.example.toml alertfold.toml   # and edit it
export ALERTFOLD_WEB_PASSWORD=...         # and the others that it names
(cd web && bun install && bun run build)   # the pages, with https://bun.sh
cargo run --release -- check             # is everything there?
cargo run --release
```

Alertfold speaks plain HTTP: put a reverse proxy with TLS in front of it.

### Telegram

1. Create a bot with [@BotFather](https://t.me/BotFather) and put its token in
   the configuration.
2. Start Alertfold. It shows two links, and so does its page if it has a
   password:
   - **For you:** a private chat with the bot. It turns on the topics by itself.
   - **For a group:** so that several people see the alerts. Turn on **Topics**
     in the group to have it sorted too.
3. Open one and press **Start**. There is a button to send a test alert.

A link works once. To move to another chat, `alertfold unlink NAME` gives a new
one. Alerts that arrive before there is a chat wait for it.

The chat is kept under the name of the destination, so a destination that is
renamed has to be linked again.

To get the alerts yourself and in a group, or in several groups, add a
destination for each with the same token. Each one has its own link, and the
routes say which alerts go where: for example, all to the group and only the
critical ones to you.

An open alert has buttons, for anyone in the chat:

- **I'm on it:** every chat that has the alert, and the page, show who.
- **🔕 1 hour, 1 day or until it ends:** nobody gets new messages about that
  problem, even if it ends and comes back. The messages there are still change.
  If it gets worse than it was, it tells anyway. If it is still there when the
  time is over, it tells again.

Use a bot only for Alertfold: Telegram gives each message to one reader. For a
bot that something else already reads, write the `chat_id` in the configuration.
Then there are no buttons, unless you set `buttons = true` because nothing else
reads it.

Alertfold asks Telegram for what people write to the bot, so it can run where
nobody can reach it. If it has a public address, `webhook_url` has Telegram send
it there instead. See [Hardening](#hardening).

### Slack

1. In [your apps](https://api.slack.com/apps), create one from scratch in your
   workspace.
2. In OAuth & Permissions, add `chat:write` to the Bot Token Scopes and install it.
   Copy the token of the bot, which starts with `xoxb-`.
3. Invite it to the channel: `/invite @` and its name.

```toml
[[destinations]]
name = "slack"
[destinations.slack]
token = { env = "ALERTFOLD_SLACK_TOKEN" }
channel = "C0123456789"               # at the end of "About", in the channel
channels.security = "C9876543210"     # another channel for some natures
```

- Invite it to each channel. If it cannot write in the one of a nature, the alert goes
  to `channel`.
- There are no buttons yet. The link to the page of the alert, where you can say that
  you are on it or silence it, is in each message if `[web]` has its `url`.
- No alert can mention anybody, whatever it says. Which messages have a sound is up to
  each person, in the settings of the channel.

### Discord

In the settings of a channel, in Integrations → Webhooks, create one and copy its
address. Whoever has it can write in the channel, so it is a secret:

```toml
[[destinations]]
name = "discord"
[destinations.discord]
webhook_url = { env = "ALERTFOLD_DISCORD_WEBHOOK" }
sound_from = "critical"               # the rest arrives without a sound
threads.security = 1234567890123456789   # a thread for some natures
```

- **Sorted by category:** in a forum, each one has a post, and Alertfold creates them.
  In a text channel a webhook cannot create threads: create them, and write their
  numbers in `threads`. With the developer mode of Discord on, "Copy Thread ID" is in
  the menu of a thread.
- There are no buttons, because only a bot can have them. The link to the page of the
  alert, where it can be silenced, is in each message if `[web]` has its `url`.
- No alert can mention anybody, whatever it says.

### ntfy

Notifications on the phone, with [ntfy.sh](https://ntfy.sh) or
[a server of your own](https://docs.ntfy.sh/install/):

```toml
[[destinations]]
name = "phone"
[destinations.ntfy]
url = "https://ntfy.example.com"      # without it, https://ntfy.sh
topic = "alerts"
token = { env = "ALERTFOLD_NTFY_TOKEN" }   # if the server asks for one
topics.security = "alerts-security"   # another topic for some natures
```

- **On ntfy.sh, whoever knows the topic reads it**: use one that nobody can guess, or
  reserve it. There are 250 messages a day for free, and each change is one.
- **On an iPhone, set `updates = false`.** Its app cannot change a notification, and
  would show another one for each change. This way there is one when a problem starts,
  one if its severity changes and one when it ends. Android and the web can change
  them, with version 2.16 of the server or later.
- Critical alerts have the highest priority, warnings the usual one, and the rest, like
  what changes or ends, make no sound.
- Touching one opens the page of its alert, if `[web]` has its `url`. The links of the
  alert are buttons, up to three. In that page you can say that you are on it or
  silence it.

### Email

A second way, for when Telegram is down or somebody does not use it:

```toml
[[destinations]]
name = "mail"
[destinations.email]
from = "Alertfold <alerts@example.com>"
to = ["ops@example.com"]
[destinations.email.smtp]             # any mail server
host = "smtp.example.com"
username = "alerts@example.com"
password = { env = "ALERTFOLD_SMTP_PASSWORD" }

[[routes]]
min_severity = "critical"
destinations = ["mail"]
```

With [Resend](https://resend.com), use this instead of `smtp`, and a `from` of a
domain that is verified there:

```toml
[destinations.email.resend]
api_key = { env = "ALERTFOLD_RESEND_KEY" }
```

- An email cannot change after it is sent. There is one when a problem starts, one
  if its severity changes and one when it ends, in the same conversation. Choose
  with a route what is worth one.
- SMTP uses STARTTLS on port 587. For TLS from the start, on port 465, set
  `security = "tls"`. Without encryption nothing is sent, unless `security = "none"`.
- Everything about who is up to you: `from`, with or without a name, and lists of
  addresses in `to`, `cc`, `bcc` and `reply_to`. Those in `to` and `cc` see each
  other, and **nobody sees those in `bcc`**. There can be 50 in all.
- With SMTP, `to` can be left out to have everybody in `bcc`. Resend needs at least
  one address in `to`.
- Set them once for everything, and change only what is different for some
  natures. An empty list is nobody:

  ```toml
  [destinations.email.natures.security]
  from = "Security <security@example.com>"
  to = ["security-team@example.com"]
  bcc = []
  ```
- To keep them out of the spam folder, the domain of `from` needs SPF, DKIM and
  DMARC. Whoever sends your email says how.

`/playground` shows the text and sends a test.

### Your own messages

A Telegram destination can have a `template`, and another one for some natures:

```toml
[destinations.telegram]
token = { env = "ALERTFOLD_TELEGRAM_TOKEN" }
template = '''
{{ icon }} <b>{{ title }}</b>
{% if duration %}Fixed after {{ duration }}{% else %}{{ summary }}{% endif %}
{% if labels.team %}👥 {{ labels.team }}{% endif %}'''
templates.update = "{{ icon }} {{ title }}"
```

- **Variables:** `icon`, `title`, `summary`, `service`, `source`, `nature`,
  `severity` (`critical`, `warning`, `info`), `status` (`open`, `resolved`,
  `notice`), `duration` once resolved, `quiet` if it was closed without news of
  it, `count`, `labels.NAME`, `links` (each with
  `title` and `url`), `first_seen`, `last_seen`, `resolved_at` and `id`. Who is
  on it and the silence are added below.
- **Syntax:** the one of [Jinja](https://docs.rs/minijinja/latest/minijinja/syntax/),
  with [the HTML that Telegram takes](https://core.telegram.org/bots/api#html-style).
  What comes from the alert is escaped.
- **Mistakes:** `alertfold check` finds wrong syntax and variables that do not
  exist. If a message still cannot be made or Telegram refuses it, the alert goes
  out with the standard one, and the page says why.

The page filters by status, category, severity and source, all at once, and the
address keeps the filter: save `/?nature=security&status=open` as a bookmark.
Choose the title of an alert to see all about it.

While an alert is open, its page has the same buttons as Telegram: to say that you are
on it and to silence it. Every message that can change shows who did it.

**`/playground`** shows how a message looks while you write its template, and sends
a test to the destination you choose:

- **Visual** shows the format as it is and each variable as a piece to move or
  delete. **Code** is the same template as text. The few that Visual cannot show,
  such as those that open one tag or another depending on a condition, are only for
  Code.
- **Values** come from an example or a real alert. Change any of them to see what
  happens with a long title, without a service or after three days. The real alert
  stays as it is.

It saves nothing: the **Configuration** tab has what to copy.

Set `url` in `[web]` to the address where you open the page, and each message
will link to the page of its alert, `/alerts/2`, which is there until the alert is
deleted. Alertfold cannot find the address out: when it sends an alert, nobody is
visiting the page.

### Many alerts at once

When a server goes down, everything on it complains. With `grouping`, the alerts of
a destination that come together share a message:

```toml
[destinations.grouping]
```

> 🔴 **Outages: 2 open, 1 resolved**\
> 🔴 Database is down · db ✋ Ana\
> 🟠 Shop is slow · shop\
> ✅ Login is failing · login

The first one is sent at once, as always. The next ones are added to its message,
which changes as they end. If a critical one joins, the message is sent again, with
its sound, and the one before is deleted. Alerts of different natures never share
one, and the page still has each alert on its own.

Everything can be changed. These are the defaults:

| | Default | |
|---|---|---|
| `enabled` | `true` | `false` to turn it off, or to turn it on only for some natures |
| `by` | `[]` | What they need in common, besides the nature: `"source"`, `"service"`, `"severity"` or `"labels.NAME"` |
| `window_seconds` | `120` | An alert joins if the last one did less than this ago |
| `max_minutes` | `15` | After this, a new alert starts another message |
| `max_alerts` | `50` | The same, when it has this many |
| `wait_seconds` | `0` | How long the first one waits for others, to send them together. One from `tell_from` does not wait |
| `update_seconds` | `10`, or `60` for email and for ntfy without `updates` | The message changes at most this often. A button changes it at once |
| `tell_from` | `"critical"` | An alert this severe that joins has the message sent again. `"warning"`, `"info"` or `"never"` |
| `alone_from` | `"never"` | An alert this severe has a message of its own |
| `list` | `15` | How many it names, if they fit. The rest are counted |

Any of them can be different for a nature:

```toml
[destinations.grouping]
by = ["labels.cluster"]
[destinations.grouping.natures.security]
enabled = false                     # each one matters
[destinations.grouping.natures.update]
wait_seconds = 300                  # no hurry
max_minutes = 720
window_seconds = 43200
```

- An alert that gets worse, or whose silence is over, always has the message sent
  again.
- The buttons are for all the open alerts of the message.
- An email cannot change, so there is another one, in the same conversation, when
  something new comes or ends. Raise `update_seconds` to get fewer.
- What could not be sent for a while, as when the network is down, goes together
  when it is back.
- A webhook has no `grouping`: it gets each alert.

In Telegram, `group_template` says what these messages look like, and
`group_templates.NATURE` for some natures. They are written as
[the others](#your-own-messages), with `icon`, `title` (such as "Outages"),
`nature`, `state` ("2 open, 1 resolved"), `total`, `open`, `resolved`, `more` (how
many are not named) and `alerts`. Each of these has the variables of an alert, and
the `url` of its page:

```toml
[destinations.telegram]
group_template = '''
{{ icon }} <b>{{ title }}</b> ({{ total }})
{% for alert in alerts %}{{ alert.icon }} {{ alert.title }}
{% endfor %}{% if more %}+{{ more }}{% endif %}'''
```

## Removing a destination

Starting with a destination missing from the configuration permanently drops
its queued notifications, message references and saved channel settings,
including Telegram links. Incident history remains. This also applies to an
accidental omission or rename. Review the file before restarting.

Use a fresh destination name when changing recipients, including a different
Telegram chat ID. Replacing an account under an unchanged name in one restart
does not count as a removal.

## Connect your tools

[docs/sources.md](docs/sources.md) has the configuration for each one. For
anything else:

```sh
curl https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"status": "firing", "key": "backup/db-1", "nature": "task",
       "severity": "critical", "title": "Backup failed"}'

curl https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"status": "resolved", "key": "backup/db-1"}'
```

In Rust, there is [`alertfold-sdk`](crates/alertfold-sdk).

## Hardening

### Protect the page

Whoever opens the page can read every alert and send tests from the playground.
How to protect it is up to you. Some ways, which can be combined:

| | How | Good for |
|---|---|---|
| **Single sign-on (SSO)** with forward authentication | The reverse proxy asks an identity provider about each visit, and sends whoever has not signed in to its login page. With Traefik ([`ForwardAuth`](https://doc.traefik.io/traefik/middlewares/http/forwardauth/)), Caddy ([`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth)) or nginx ([`auth_request`](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html)), and [authentik](https://docs.goauthentik.io/add-secure-apps/providers/proxy/), [Authelia](https://www.authelia.com/integration/proxies/introduction/) or [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/) | Teams: each person has their own account, and two-factor authentication if the provider has it |
| **HTTP Basic authentication** | `password` in `[web]`, with nothing else to install | One person or a few. Use a long random password, and always HTTPS |
| **Private network (VPN)** | Do not publish the page: reach it through WireGuard, Tailscale or similar | When nobody outside needs it |
| **IP allowlist** | The proxy only lets some addresses in, as Traefik's [`IPAllowList`](https://doc.traefik.io/traefik/middlewares/http/ipallowlist/) | An extra layer in an office with a fixed address |

With a proxy that asks for a login:

- Leave out `/api/v1/events`, `/healthz`, `/healthz/deliveries` and `/telegram/`:
  tools cannot sign in. The first and the last have secrets of their own.
- Protect everything else, `/playground/` included, and not only `/`.
- Let nothing reach Alertfold without going through the proxy, or it can skip the
  login. That includes other containers on the same network. If you cannot, set a
  `password` as well.
- For the alerts to say who is on them, set `user_header` in `[web]` to the header
  where the proxy puts the name, such as `Remote-User` with Authelia or
  `X-authentik-username` with authentik. The proxy has to replace the one that a
  visitor may send. Without it, everybody is the `username`, or "Somebody" if there is
  no password.

### The Telegram webhook

If you use `webhook_url`:

- Make only `/telegram/` public, and keep the page and `/api/` on your own
  network if your tools are there too.
- Let only Telegram reach `/telegram/`. It sends from `149.154.160.0/20` and
  `91.108.4.0/22`; check
  [the ranges it publishes](https://core.telegram.org/bots/webhooks#an-open-port),
  as they can change. Behind a CDN, filter there or by the visitor's real
  address, because your proxy only sees the CDN's.

This is an extra layer: requests without the secret that only Telegram and
Alertfold know are refused anyway.

## Do not let it be your only alarm

Alertfold cannot tell you that the server it runs on is down. Run it away from
what it watches, and have something outside check these two, and tell you in
another way than Alertfold:

- `/healthz` answers 200 while Alertfold works. Use it to restart it, too.
- `/healthz/deliveries` answers 503 when an alert has not reached a destination
  after about ten minutes, as when a bot was removed from its group. The page
  says which one and why. Restarting does not fix it.

## License

The server is [AGPL-3.0](LICENSE): use it for anything, and if you offer a
modified version to others, share your changes. The SDK is
[Apache-2.0](crates/alertfold-sdk/LICENSE), so what you connect to Alertfold can
have any license.
