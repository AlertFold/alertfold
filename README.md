# Alertfold

[![CI](https://github.com/AlertFold/alertfold/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlertFold/alertfold/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AlertFold/alertfold/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/AlertFold/alertfold/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18915/badge)](https://www.bestpractices.dev/projects/18915)
[![Release](https://img.shields.io/github/v/release/AlertFold/alertfold?include_prereleases&label=release)](https://github.com/AlertFold/alertfold/releases)
[![crates.io](https://img.shields.io/crates/v/alertfold)](https://crates.io/crates/alertfold)
[![alertfold-sdk](https://img.shields.io/crates/v/alertfold-sdk?label=alertfold-sdk)](https://crates.io/crates/alertfold-sdk)
[![License](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Apache--2.0-17268c)](#license)
[![hotpath-cloud](https://img.shields.io/endpoint?url=https://hotpath.rs/badge-cloud.json)](https://hotpath.rs/app/repos/AlertFold/alertfold)

**Every alert, folded into the right place.**

> [!WARNING]
> Alertfold is in alpha, and releases may contain breaking changes. Read the release
> notes and [how to upgrade](docs/deployment.md#upgrading) first.

[Quick start](#quick-start) · [Documentation](#documentation) · [Sources](docs/sources.md) ·
[Destinations](docs/destinations.md) · [Deployment](docs/deployment.md) ·
[Contributing](CONTRIBUTING.md) · [Website](https://alertfold.com)

Alertfold is a self-hosted alert hub. It receives alerts from your monitoring and
security tools, deduplicates them and routes them to Telegram, Slack, Discord, ntfy,
Gotify, email or a webhook. Alerts are sorted by what they are (outages, degradation, security,
vulnerabilities, updates and tasks) rather than by the tool that sent them.

- **Deduplication.** Repeated reports of the same problem update one message. When the
  problem is resolved, the message says so.
- **Grouping.** Alerts that fire together can [share a message](docs/grouping.md).
- **Reliable delivery.** Alerts are stored in SQLite before they are sent, and failed
  deliveries are retried with backoff. A failing destination doesn't block the others.
- **Web interface.** Open alerts, history, trends and the health of every source and
  destination.
- **Easy to run.** A single binary with one configuration file. No external database.

| | Supported |
|---|---|
| **Sources** | [Alertmanager](docs/sources.md#alertmanager-kind--alertmanager), [Gatus](docs/sources.md#gatus-kind--gatus), [Uptime Kuma](docs/sources.md#uptime-kuma-kind--uptimekuma), [Beszel](docs/sources.md#beszel-kind--beszel), [Healthchecks](docs/sources.md#healthchecks-kind--healthchecks), [GitHub](docs/sources.md#github-kind--github), [Trivy](docs/sources.md#trivy-kind--trivy), [Diun](docs/sources.md#diun-kind--diun), [Watchtower](docs/sources.md#watchtower-kind--watchtower), [CrowdSec](docs/sources.md#crowdsec-kind--crowdsec), [fail2ban](docs/sources.md#fail2ban-kind--fail2ban), [scheduled jobs](docs/sources.md#scheduled-jobs-kind--jobs) and [any tool that can send JSON over HTTP](docs/sources.md#custom-events-kind--events) |
| **Destinations** | [Telegram](docs/destinations.md#telegram), [Slack](docs/destinations.md#slack), [Discord](docs/destinations.md#discord), [ntfy](docs/destinations.md#ntfy), [Gotify](docs/destinations.md#gotify), [email](docs/destinations.md#email) and [webhook](docs/destinations.md#webhook) |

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
  ghcr.io/alertfold/alertfold:0.0.4
```

Alertfold serves plain HTTP. Put it behind a reverse proxy with TLS before exposing it, and
[protect the web interface](docs/deployment.md#securing-the-web-interface).

### Cargo

You need Rust, `cmake`, `make` and a C and C++ compiler. The web interface is included:

```sh
cargo install alertfold
alertfold --config alertfold.toml
```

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

## Documentation

| | |
|---|---|
| [Sources](docs/sources.md) | Connect your tools, or send alerts from your own scripts |
| [Destinations](docs/destinations.md) | Set up Telegram, Slack, Discord, ntfy, Gotify, email and webhooks |
| [Grouping alerts](docs/grouping.md) | Combine alerts that arrive close together into one message |
| [Message templates](docs/templates.md) | Customize the messages of each channel |
| [Web interface](docs/web-interface.md) | Dashboard, filters, links to alerts and the playground |
| [Deployment](docs/deployment.md) | Protect the web interface, upgrade and monitor Alertfold itself |
| [Example configuration](alertfold.example.toml) | The main settings, with comments |

## AI agents

[llms.txt](llms.txt) is a short guide for AI assistants and coding agents that configure
Alertfold, send alerts to it or work on its code. Give them this address:

```
https://raw.githubusercontent.com/AlertFold/alertfold/main/llms.txt
```

## Contributing

Issues are welcome. Code isn't accepted yet: see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.

## License

Copyright 2026 Leon Alvarez.

- **Server:** [AGPL-3.0](LICENSE). You can use it for any purpose, but if you offer a
  modified version over a network, you must make its source available to its users.
- **SDK:** [Apache-2.0](crates/alertfold-sdk/LICENSE), so your integrations can use any
  license.
- **Not included:** the name Alertfold and the logo. You can use them to talk about
  Alertfold, but not as the brand of something else.
