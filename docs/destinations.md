# Destinations

A destination is where Alertfold sends alerts. You can have several, and use routes to
decide what goes to each one.

- Routes decide which destinations receive an alert. If it changes and matches other routes,
  their destinations receive it too.
- A destination that already has an alert keeps receiving its changes and its end, even if its
  routes no longer match.
- `allowed_destinations` in a source is a strict limit: its alerts never go anywhere else.
  Use it for alerts that some destinations must not see.

[Telegram](#telegram) · [Slack](#slack) · [Discord](#discord) · [ntfy](#ntfy) · [Gotify](#gotify) · [Email](#email) · [Webhook](#webhook) · [Removing or renaming a destination](#removing-or-renaming-a-destination)

## Telegram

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
new link. What was waiting for the previous chat is forgotten. Alerts received after that,
and before a chat is connected, are delivered once it is.

The chat is stored under the destination's name. If you rename the destination, you need
to connect it again.

### Multiple chats

To send alerts to several chats, add one destination per chat with the same bot token.
Each destination gets its own link. Use routes to decide what goes where, for example
everything to the group and only critical alerts to you.

### Buttons

Open alerts have buttons that anyone in the chat can use:

- **I'm on it** acknowledges the alert. Your name appears in every chat that received it
  and in the web interface.
- **1 hour**, **1 day** and **Until it ends** silence the alert. Existing messages keep
  updating, but no new ones are sent, even if the problem is resolved and comes back.
  You are notified again if the severity increases, or if the problem is still open when
  the silence expires.

### Using an existing bot

Use a dedicated bot if you can. Telegram delivers each update to a single consumer, so
two programs can't read from the same bot. If another program already uses it, set
`chat_id` in the configuration. Buttons are then disabled. Set `buttons = true` only if
nothing else reads from the bot.

### Polling and webhooks

By default, Alertfold polls Telegram for updates and doesn't need to be reachable from
the internet. If it has a public address, you can set `webhook_url` to receive updates
through a webhook instead. See
[Securing the Telegram webhook](deployment.md#securing-the-telegram-webhook).

## Slack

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

## Discord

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

## ntfy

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

## Gotify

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

## Email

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

### Encryption

SMTP uses STARTTLS on port 587 by default. For implicit TLS on port 465, set
`security = "tls"`. Alertfold refuses to send over an unencrypted connection unless you
set `security = "none"`.

### Recipients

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

### Deliverability

Configure SPF, DKIM and DMARC for the domain in `from`, or your alerts may end up in the
spam folder. Your email provider's documentation explains which DNS records to add.

## Webhook

A webhook destination sends each alert as signed JSON. See
[Webhook destination](sources.md#webhook-destination).

## Removing or renaming a destination

If Alertfold starts and a destination is no longer in the configuration, its pending
notifications, message references and saved settings, including the connected Telegram
chat, are permanently deleted. Renaming a destination has the same effect. The alert
history is kept.

> [!WARNING]
> This also happens if you leave out a destination by mistake. Review the configuration
> before you restart Alertfold.

The same happens if you keep the name but change who receives the alerts, such as a
different Telegram `chat_id`, Slack channel or webhook address. The new recipient doesn't get
what was waiting for the previous one. It hears about an alert that is already open when its
source reports it again.

- **Several recipients:** the data is kept while at least one of them stays, so you can add
  someone to an email or remove them.
- **Credentials:** a new Telegram, Slack or ntfy token, or a new email server, changes
  nothing. Gotify tokens and Discord webhooks do count, because they say who receives the
  alert.
- **Same channel, written differently:** a Slack channel's ID instead of its name, or a new
  address for the same ntfy server, counts as a change.
- **One kind of alert:** if you only change the channel, topic, token or addresses of some
  kinds of alert, only what was waiting for those is forgotten.
- **Not detected:** a Slack channel with the same name in another workspace, or a change made
  in the same restart as the update to the first version that checks this. Give the
  destination a new name.
