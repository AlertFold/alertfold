# Alertfold

**Every alert, folded into the right place.**

Alertfold collects the alerts of all your tools and sorts them by what they
*are*, not by where they come from: outages, degradation, security,
vulnerabilities, updates and tasks. In Telegram, each one is a topic.

- **One problem, one message.** Repeats are counted, not sent again, and the
  message changes to ✅ when the problem ends.
- **Nothing is lost.** Alerts are kept in SQLite before they are sent, and tried
  again for about a day. A destination that fails does not hold up the others.
- **Small.** One binary, one file of configuration, no database to run.
- **A page** with what is open, what happened, and whether every source and
  destination is working.

> Early days: the first version, not yet released.

| | Now | Planned |
|---|---|---|
| **Sources** | Alertmanager, Gatus, Diun, anything that can `POST` JSON | Trivy |
| **Destinations** | Telegram, webhook | Slack, Discord, email |
| **Web** | Read only | Acknowledge, silence, OIDC |

## Try it

```sh
cp alertfold.example.toml alertfold.toml   # and edit it
export ALERTFOLD_WEB_PASSWORD=...         # and the others that it names
cargo run --release -- check             # is everything there?
cargo run --release
```

Or with Docker, where the configuration needs `listen = "0.0.0.0:8080"` and
`database = "/data/alertfold.db"`:

```sh
docker build -t alertfold .
docker run -p 127.0.0.1:8080:8080 --env-file .env \
  -v ./alertfold.toml:/etc/alertfold/alertfold.toml:ro -v alertfold:/data alertfold
```

Alertfold speaks plain HTTP: put a reverse proxy with TLS in front of it.

### Telegram

1. Create a bot with [@BotFather](https://t.me/BotFather) and add it to a group.
2. Turn on **Topics** in the group.
3. Make the bot an administrator that can **manage topics**.

It creates each topic the first time it needs it. Until it can, everything goes
to the general one. Turning topics on gives a basic group a new id; Alertfold
follows it, and says in the log which `chat_id` to write down.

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

## Do not let it be your only alarm

Alertfold cannot tell you that the server it runs on is down. Run it away from
what it watches, and have something outside check `/healthz`.

## License

The server is [AGPL-3.0](LICENSE): use it for anything, and if you offer a
modified version to others, share your changes. The SDK is
[Apache-2.0](crates/alertfold-sdk/LICENSE), so what you connect to Alertfold can
have any license.
