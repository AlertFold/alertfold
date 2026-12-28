# Contributing

Issues are welcome. **Code is not accepted yet**: there will be a contributor
license agreement first, so that the project can also be offered under other
licenses.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
node --test crates/alertfold-server/tests/js/*.test.mjs   # light and dark, without packages

cd web && bun install
bun run lint && bun run test && bun run build
```

The pages are in `web`, and `bun run build` leaves them in
`crates/alertfold-server/pages`, from where `cargo build --release` puts them in the
binary. A debug build reads them from there each time. To change them, run Alertfold
and, in `web`, `ALERTFOLD_URL=http://127.0.0.1:8080 bun run dev`.

Their types are made from the Rust ones. After changing what `api.rs` answers:
`UPDATE_TYPES=1 cargo test -p alertfold types_of_the_pages`.

To see how alerts look in a real channel, `try` has a configuration for some of them,
and a script that sends invented alerts to whichever Alertfold is running:

```sh
set -a; . ./.env; set +a                  # the secrets that the configuration names
cargo run -- --config try/discord.toml    # or slack.toml, or both.toml
try/send-alerts.py storm attack           # in another terminal
```

The scenarios that it is given happen at the same time, and `--list` says which there
are. Use a channel for tests. The secrets go in `.env`, which Git ignores, and
`ALERTFOLD_EVENTS_SECRET` can be any text of at least 32 characters, such as what
`openssl rand -hex 32` says. While the alerts are open, press the buttons in http://127.0.0.1:8080 too.

- `crates/alertfold-sdk` (Apache-2.0) is the event format and the client. It
  never depends on the server, or on anything copyleft.
- `crates/alertfold-server` (AGPL-3.0) is everything else. A new tool is a module
  in `sources`, and a new channel is a `Channel` in `channels`: nothing outside
  that folder should know how a channel works.
- A change to the database is a new migration at the end of `MIGRATIONS`, in
  `store/migrations.rs`. `schema.sql` and the migrations that were released never change.
- A source can have an area of its own in the pages: what it answers is a module
  in `modules`, and what it shows is in `web/src/routes` and in the list of
  `web/src/lib/modules.ts`. The general lists leave out what it sends.
- Examples, tests, demos and pictures use the invented network below, and never
  anything from a real one.

## Pull requests

The title is like that of a commit: `feat(web): the timeline is made of cells`. The
description has four headings, and none can be empty:

- `## What` changes for who uses it.
- `## Why` it is needed.
- `## Tested`: what you ran or looked at, and what you did not test.
- `## Risks`: what could go wrong, or what it does not do yet. "None" if there are none.

A check that is needed to merge looks at both, and `scripts/pull-request.py` says
what it wants.

## What it costs

Each pull request is compared with `main`, in a comment: how many instructions and how
much memory it takes to read, route, store and tell what is in the fixtures of the tests.
It fails nothing. For one from a fork, a maintainer adds the label `benchmark`, and takes
it away and adds it again to measure a later push. A change to the fixtures changes the
numbers too.

To see it here, with times instead of instructions:

```sh
cargo run --release -p alertfold --example hotpath_benchmark --features hotpath-alloc
```

What is judged is in `hotpath/policy.toml`.

## Releases

A tag such as `v0.0.3` publishes that version, and `scripts/release-notes.py` writes its
notes from the pull requests merged since the last one. The title says where each goes:
`feat` is new, `perf` and `build` are improvements, `fix` is a fix, and a `!` before the
colon is a breaking change. `ci`, `test`, `chore`, `style` and `refactor` are left out,
and so is `fix(ci)`.

To see them before the tag: `scripts/release-notes.py v0.0.3 --at origin/main`.

With `--ai`, a model reads the descriptions and writes clearer sentences. Set
`RELEASE_AI_URL`, `RELEASE_AI_MODEL` and `RELEASE_AI_KEY` in `.env`, and read what it
says before publishing it:

```sh
set -a; . ./.env; set +a
scripts/release-notes.py v0.0.3 --ai > target/notes.md
gh release edit v0.0.3 --notes-file target/notes.md
```

## The invented network

Acme sells online. It has `example.com`, the network `10.20.0.0/24` and these
servers:

| Server | Address | What it does |
|---|---|---|
| `edge-1` | 10.20.0.11, 192.0.2.10 outside | The only one open to the internet: the proxy (nginx), SSH, CrowdSec, fail2ban |
| `app-1`, `app-2` | 10.20.0.21, 10.20.0.22 | The shop and its API |
| `db-1` | 10.20.0.31 | PostgreSQL |
| `backup-1` | 10.20.0.41 | The backups of every night |
| `monitor-1` | 10.20.0.51 | Alertfold, Prometheus, Gatus, Uptime Kuma, Beszel, Healthchecks, Diun, Trivy |

- **Addresses:** `shop.example.com`, `alerts.example.com`,
  `prometheus.example.com` and so on.
- **Code and images:** `acme/shop` in GitHub, and
  `registry.example.com/acme/shop`, which goes from 2.4.1 to 2.5.0.
- **People:** Mira, `mira@example.com`, runs all of it, and Teo helps.
- **Attackers:** they come from `198.51.100.0/24`.

## What the tools send

`crates/alertfold-server/tests/fixtures` has a folder for each kind of source,
with messages in the order in which they are sent. The test sends them to a
server, and `expected.json` has the alerts that each one starts, changes or ends.
After adding or changing one, make it again and read what changed:
`UPDATE_FIXTURES=1 cargo test -p alertfold --test sources`.

A new source needs some, from the real program and with the names above. These
come from Alertmanager 0.35.1, Beszel 0.21.2, CrowdSec 1.8.3, Diun 4.34.0,
fail2ban 1.1.0, Gatus 5.38.0, Healthchecks 5.1, Uptime Kuma 2.5.13,
Watchtower (1.26.0 of nicholas-fedor, 2.5.2 of beatkind and the original 1.7.1) and
Trivy 0.77.0, whose reports are here without their `References`. Those of GitHub are
its published examples with other names and results, except the secret, which is written from its description of the
format.
