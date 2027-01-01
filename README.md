# Alertfold

<a href="https://alertfold.com"><img src="docs/images/hero.svg" width="100%" alt="42 alerts overnight, six things to know. A sheet of raw alerts folds into six messages: an outage, a degradation, a security alert, a vulnerability, an update and a task."></a>

**Every alert, folded into the right place.** Alertfold is a self-hosted alert hub. It takes
the alerts of your monitoring and security tools, folds the repeats into one message, and
sends each one where somebody will read it.

[Quick start](#quick-start) · [Documentation](#documentation) · [Sources](docs/sources.md) ·
[Destinations](docs/destinations.md) · [Deployment](docs/deployment.md) ·
[Contributing](CONTRIBUTING.md) · [Website](https://alertfold.com)

[![CI](https://github.com/AlertFold/alertfold/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AlertFold/alertfold/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AlertFold/alertfold/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/AlertFold/alertfold/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18915/badge)](https://www.bestpractices.dev/projects/18915)
[![Release](https://img.shields.io/github/v/release/AlertFold/alertfold?include_prereleases&label=release)](https://github.com/AlertFold/alertfold/releases)
[![crates.io](https://img.shields.io/crates/v/alertfold)](https://crates.io/crates/alertfold)
[![alertfold-sdk](https://img.shields.io/crates/v/alertfold-sdk?label=alertfold-sdk)](https://crates.io/crates/alertfold-sdk)
[![License](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Apache--2.0-17268c)](#license)
[![hotpath-cloud](https://img.shields.io/endpoint?url=https://hotpath.rs/badge-cloud.json)](https://hotpath.rs/app/repos/AlertFold/alertfold)

> [!WARNING]
> Alertfold is in alpha, and releases may contain breaking changes. Read the
> [release notes](https://github.com/AlertFold/alertfold/releases) and
> [how to upgrade](docs/deployment.md#upgrading) before you install a new version.

## Try it in one command

An invented company, with everything already going wrong. It needs no configuration, sends
nothing, keeps everything in memory and starts over every 30 minutes:

```sh
docker run -p 127.0.0.1:8080:8080 ghcr.io/alertfold/alertfold:latest demo --listen 0.0.0.0:8080
```

Then open <http://127.0.0.1:8080>:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/now-dark.png">
  <img src="docs/images/now-light.png" alt="The page of what is open now: the API is down, seven more alerts below it, and buttons to take or silence each one." width="100%">
</picture>

## What it does

- **One problem, one message.** Repeated reports update the same message. When the problem
  is resolved, the message says so. Alerts that fire together can
  [share one](docs/grouping.md).
- **Sorted by what it is, not by who sent it.** Mute the updates without missing an outage.
- **Nothing gets lost.** Alerts are stored in SQLite before they are sent, and failed
  deliveries are retried with backoff. A failing destination doesn't block the others.
- **Easy to run.** A single binary with one configuration file. No external database.

Every alert has one of six natures, whichever tool it comes from:

| Nature | For example |
|---|---|
| **Outage** | The shop answers with a 503 |
| **Degradation** | Disk space is low on a server |
| **Security** | Many failed logins over SSH |
| **Vulnerability** | An image has a critical one, and a version that fixes it |
| **Update** | A new version of Grafana is out |
| **Task** | Last night's backup failed |

## More than a list of alerts

The [web interface](docs/web-interface.md) also has pages for what your tools know:

| Websites | Attacks |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/websites-dark.png"><img src="docs/images/websites-light.png" alt="Six websites with their uptime, response time and days left of certificate. One of them is down."></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/attacks-dark.png"><img src="docs/images/attacks-light.png" alt="A world map of where the attacks come from, with the countries, rules, targets and networks that have the most."></picture> |
| Uptime, response time and certificates, from Gatus | Who attacks, how, and what was blocked, from CrowdSec and fail2ban |

There are also pages for the software that needs an update or a fix, for the trends, and
[a playground](docs/web-interface.md#playground) for your message templates. The pictures are
from the demo, and follow your light or dark theme.

## Works with

| | |
|---|---|
| **Sources** | [Alertmanager](docs/sources.md#alertmanager-kind--alertmanager), [Gatus](docs/sources.md#gatus-kind--gatus), [Uptime Kuma](docs/sources.md#uptime-kuma-kind--uptimekuma), [Beszel](docs/sources.md#beszel-kind--beszel), [Healthchecks](docs/sources.md#healthchecks-kind--healthchecks), [GitHub](docs/sources.md#github-kind--github), [Trivy](docs/sources.md#trivy-kind--trivy), [Diun](docs/sources.md#diun-kind--diun), [Watchtower](docs/sources.md#watchtower-kind--watchtower), [CrowdSec](docs/sources.md#crowdsec-kind--crowdsec), [fail2ban](docs/sources.md#fail2ban-kind--fail2ban), [Proxmox VE](docs/sources.md#proxmox-ve-kind--proxmox), [Proxmox Backup Server](docs/sources.md#proxmox-backup-server-kind--pbs), [TLS certificates](docs/sources.md#tls-certificates-kind--tls), [scheduled jobs](docs/sources.md#scheduled-jobs-kind--jobs) and [any tool that can send JSON over HTTP](docs/sources.md#custom-events-kind--events) |
| **Destinations** | [Telegram](docs/destinations.md#telegram), [Slack](docs/destinations.md#slack), [Discord](docs/destinations.md#discord), [ntfy](docs/destinations.md#ntfy), [Gotify](docs/destinations.md#gotify), [email](docs/destinations.md#email) and [webhook](docs/destinations.md#webhook) |

## Quick start

One file is all the configuration. This one is complete: it takes alerts from Gatus and sends
them to Telegram, with a topic for each nature.

```toml
listen = "127.0.0.1:8080"
database = "alertfold.db"

[web]
password = { env = "ALERTFOLD_WEB_PASSWORD" }

[[sources]]
name = "gatus"
kind = "gatus"
token = { env = "ALERTFOLD_GATUS_TOKEN" }

[[destinations]]
name = "me"
[destinations.telegram]
token = { env = "ALERTFOLD_TELEGRAM_TOKEN" }
create_topics = true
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

<details>
<summary><b>Install with Cargo</b></summary>

You need Rust, `cmake`, `make` and a C and C++ compiler. The web interface is included:

```sh
cargo install alertfold
alertfold --config alertfold.toml
```

</details>

<details>
<summary><b>Build from source</b></summary>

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

</details>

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
