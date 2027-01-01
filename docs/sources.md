# Sources

A source is a tool that sends alerts to Alertfold. By default, sources post to
`/api/v1/events`. Each one authenticates with its own token in the `Authorization: Bearer`
header. The token identifies the source, and its `kind` determines how the request is
parsed. GitHub signs requests with the token instead of sending it, and TLS sources accept
either a Bearer token or an HMAC-SHA256 signature.

| Status | Meaning |
|---|---|
| 202 | The alert was stored and will be delivered |
| 401 | The token or signature doesn't match any source |
| 403 | The source isn't allowed to send alerts of this nature, or has to use its own path |
| 413 | The request is larger than 16 MB |
| 422 | The request couldn't be parsed. The response body explains why |

To limit what a source can send, set `allowed_natures` in it, such as
`allowed_natures = ["task", "update"]`. Up to version 0.0.5 it only works with
`kind = "events"`. Alertfold refuses a request with `403` if any of its alerts has another
nature, **and the rest of that request is lost too**, including the alerts that it resolves.
Tools that send several alerts together, such as Alertmanager, need every nature that they
can send. To only choose what each destination gets, use `[[routes]]` instead.

You can also post to `/api/v1/sources/{name}/events`, where `{name}` is the source's
`name` in the TOML configuration (never its token). That path only checks the token or
signature of that source, accepts the same `?copy=NAME` query parameter, and returns `401`
if `{name}` doesn't exist or doesn't match the credentials.

If a tool gets a `401`, look at the log of Alertfold:

- If the token or signature belongs to a source, but the address has the name of another or one
  that doesn't exist, a warning says which source sent it.
- If it belongs to no source, the request is only counted, because anyone can send one. A
  warning says how many there were, up to a minute later.

The log never has the token, nor a name in the address that isn't one of your sources.

`/api/v1/events` still accepts every source. To accept only per-source paths, set
`per_source_only = true` at the top of the configuration, before any table. Both the
setting and the paths need a version newer than 0.0.4.

Change the URL in every tool first, and keep its `?copy=NAME` if it has one. Rust programs
need `.source("name")` in the `alertfold-sdk` client. To see which sources still use
`/api/v1/events`, run Alertfold for a while with the environment variable
`RUST_LOG=info,alertfold=debug`: each request there writes `sent to /api/v1/events` with
the name of the source to the log. With the setting on, Alertfold refuses those requests
with `403` and the path to use, and writes a warning. **Those alerts are lost** unless the
tool sends them again, and GitHub, for example, doesn't.

## Custom events (`kind = "events"`)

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

For Rust programs, use the [`alertfold-sdk`](../crates/alertfold-sdk) crate. It sends to
`/api/v1/events`, or to the path of one source with `Client::new(…).source("name")`. Versions
newer than 0.0.5 try again up to 5 times if Alertfold can't be reached: for about half a
minute, or up to two minutes if nothing answers.

Any other program can also send the same event again if it isn't sure that it arrived.
Repeating it doesn't notify anyone twice, unless the problem was resolved in between: a
`firing` event sent after that opens the alert again.

### Event format

The request body is a JSON event or an array of events. If any event in an array is
invalid, the whole request is rejected.

| Field | Required | Description |
|---|---|---|
| `status` | Yes | `firing`, `resolved`, or `notice` for one-off events that are never resolved |
| `key` | Yes | Identifies the problem. Events with the same key belong to the same alert |
| `nature` | Yes | `outage`, `degradation`, `security`, `vulnerability`, `update` or `task` |
| `severity` | Yes | `info`, `warning` or `critical` |
| `title` | Yes | Short description of the problem |
| `summary` | No | Additional details |
| `service` | No | Affected service |
| `labels` | No | Object with string values |
| `links` | No | Array of objects with a `title` and a `url` |
| `about` | No | Array of objects with a `kind` and a `value`: [what the alert is about](#what-alerts-are-about) |

A `resolved` event only needs `status` and `key`.

A `notice` is delivered once per key. Use a different key for each occurrence, such as
`deploy/1.4.2`.

## Several copies of a tool

If you run two copies of a tool for high availability, both report the same problems, and the
first one that recovers would resolve the alert for both. To avoid it, give each copy a name in
the address that it sends to. It works with every kind of source except `jobs`:

```
https://alerts.example.com/api/v1/events?copy=app-1
```

- Both copies share one alert, and it is resolved when every copy that reported it says so. The
  page of the alert shows which ones still report it.
- If the copies don't say the same of a problem, the alert shows the most severe of what they
  still report, and goes to the destinations of that report. As with any alert that changes,
  a destination that already has it keeps receiving it until it ends.
- Use a name that stays the same when the copy restarts, such as that of its server, and at
  most 100 characters.
- A copy that is removed never says that its problems ended. An alert is closed 48 hours after
  it ended for another copy, if the ones that still reported it have said nothing in that time.
  Have your tool repeat its active alerts at least once a day, so that a copy that still sees
  the problem isn't taken for a removed one.
- Reports without `copy` count as one more copy. A `resolved` event without it resolves the
  alert for all of them.

Don't name the copies of tools that already agree on what to send, such as an Alertmanager
cluster: any of them may send the end of an alert that another one reported.

## What alerts are about

Alertfold reads from each alert the things that other tools may also report on. The page of
an alert uses them to list the related ones, and you can
[group messages](grouping.md#grouping-by-what-alerts-are-about) by them.

| Kind | Example | Read from |
|---|---|---|
| `server` | `db-1` | Alertmanager (`server`, `nodename`, `hostname`, `host`, `node` or `instance` label, in that order), Beszel, Watchtower, fail2ban, CrowdSec (`server` context), and `server` in a scheduled job |
| `site` | `shop.example.com` | Gatus, Uptime Kuma, CrowdSec, and Alertmanager if the label is a URL |
| `image` | `nginx` | Trivy, Diun, Watchtower and Alertmanager (`image` label) |
| `repository` | `acme/shop` | GitHub, and Trivy if the image has the `org.opencontainers.image.source` label |
| `address` | `198.51.100.23` | CrowdSec and fail2ban |
| `advisory` | `CVE-2022-48174` | Trivy and Dependabot |

Ports, image tags, uppercase letters and the like are ignored: `Edge-1:9100` is `edge-1`,
and `docker.io/library/nginx:1.30` is `nginx`. A website with an IP address, or with a name
without dots, is a server. A host that Gatus or Uptime Kuma checks without HTTP, such as
with a ping or a TCP port, is both a server and a website.

Custom events can say what they are about:

```json
{"status": "firing", "key": "replica/db-1", "nature": "degradation", "severity": "warning",
 "title": "The replica is behind", "about": [{"kind": "server", "value": "db-1"}]}
```

### Names of servers

Alertfold never guesses that two names are the same server. If your tools call one in
different ways, list them:

```toml
[[servers]]
name = "edge-1"
aliases = ["edge-1.example.com", "10.20.0.11"]
sites = ["shop.example.com"]
```

`sites` are the websites that only run on that server, so that an outage of one of them is
related to what happens there. Leave out those that run on several servers.

When Alertfold starts, it also applies new names to the alerts it already has, and moves
the alerts of a website that is now on another server. Removing a name only affects the
alerts that are reported from then on.

### Related alerts

- **About the same thing:** alerts that share a website, image, repository or vulnerability.
- **On the same server, around the same time:** alerts that were open within 30 minutes of
  each other. They may be unrelated.

An alert with an `address` is an attack, and is only related to others from the same
address. CrowdSec and fail2ban alerts about a range, a country or a list of addresses
aren't related to anything.

## Scheduled jobs (`kind = "jobs"`)

Use this source to monitor backups, cron jobs and other tasks that run on a schedule.
Each job reports when it finishes, and Alertfold opens an alert if a job fails or doesn't
report in time.

```toml
[[sources]]
name = "cron"
kind = "jobs"
token = { env = "ALERTFOLD_CRON_TOKEN" }

[[sources.jobs]]
name = "backup-db-1"
max_silence = "26h"
severity = "critical"   # defaults to "warning"
server = "db-1"         # optional, where the job runs
```

`max_silence` is the maximum time between two reports, in minutes (`"90m"`), hours
(`"26h"`) or days (`"8d"`). Leave some margin over the job's schedule. For a daily job,
26 hours allows for a slow run and for the extra hour when daylight saving time ends.

Report the result at the end of the job:

```sh
/usr/local/bin/backup
code=$?
curl -sS --fail --retry 5 --retry-connrefused --max-time 10 -o /dev/null \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "job=backup-db-1" --data-urlencode "status=$code" \
  https://alerts.example.com/api/v1/events
exit "$code"
```

Saving the exit status and ending with it lets cron, systemd or whatever runs the script see
the failure too. Otherwise, the script ends with the result of `curl`.

| Field | Required | Description |
|---|---|---|
| `job` | Yes | Name of the job in the configuration |
| `status` | Yes | `ok`, `failed` or the exit status of the job, where `0` means success |
| `summary` | No | Details shown when the job fails, such as the last lines of its log, and in its success notices |

A script that uses `set -e` exits at the first error, before it reaches the `curl`
command. Run the script from a wrapper that reports its exit status. Otherwise, you only
find out when `max_silence` expires.

Each job has at most one open alert, which is resolved the next time it reports success.
A job that has never reported is measured from the moment Alertfold first loaded it from
the configuration.

To also get an `info` notice for each successful run, set `success_notices = true` in the
source. It needs a version newer than 0.0.5.

Overdue jobs are checked every 30 seconds, starting five minutes after Alertfold starts.
If Alertfold is down when a job reports and the retries fail, the job is marked as overdue
until its next successful run.

This source can't detect that Alertfold itself is down. Monitor its `/healthz` endpoint
with an external tool.

## Alertmanager (`kind = "alertmanager"`)

Add a webhook receiver to the Alertmanager configuration:

```yaml
receivers:
  - name: alertfold
    webhook_configs:
      - url: https://alerts.example.com/api/v1/events
        send_resolved: true
        http_config:
          authorization:
            credentials_file: /run/secrets/alertfold_token
```

Alertfold deduplicates alerts itself, so you don't need to group them in Alertmanager.

### Nature and severity

Set the nature of an alert with a label in its rule:

```yaml
- alert: DiskSpaceLow
  labels:
    severity: warning
    nature: degradation
```

If a rule has no `nature` label, Alertfold uses the `nature` configured in the source. If
that isn't set either, critical alerts are treated as an `outage` and the rest as
`degradation`.

### One-off events

Some rules detect an event, such as a login, rather than an ongoing problem. Add the
label `once: "true"` to these rules. Each occurrence is then sent as a notice, which is
never resolved.

### Stale alerts

Alertmanager doesn't send a resolved notification if the alert ends while it is muted by
a silence or an inhibition rule. In Alertfold, that alert would stay open forever.

To avoid this, set `stale_after_hours` in the source. Alertmanager resends active alerts
every `repeat_interval`, so Alertfold can close the ones it hasn't received for a while.
Use a value greater than twice your `repeat_interval`:

```toml
[[sources]]
name = "prometheus"
kind = "alertmanager"
token = { env = "ALERTFOLD_ALERTMANAGER_TOKEN" }
stale_after_hours = 12   # for a repeat_interval of 4h
```

The message states that the source stopped reporting the alert, not that it was resolved.
If the source reports it again later, a new alert is opened.

Stale alerts are only closed while the source keeps sending other alerts, so an
Alertmanager outage doesn't close anything.

Don't use this option with sources that don't resend active alerts, such as Gatus or
Trivy.

### Prometheus links

Alerts include a link to Prometheus only if its URL is reachable from outside. Start
Prometheus with `--web.external-url=https://prometheus.example.com`.

## Gatus (`kind = "gatus"`)

Add a custom alerting provider to the Gatus configuration:

```yaml
alerting:
  custom:
    url: https://alerts.example.com/api/v1/events
    method: POST
    headers:
      Authorization: Bearer ${ALERTFOLD_TOKEN}
    body: |
      status=[ALERT_TRIGGERED_OR_RESOLVED]
      probe=eu
      group=[ENDPOINT_GROUP]
      name=[ENDPOINT_NAME]
      url=[ENDPOINT_URL]
      description=[ALERT_DESCRIPTION]
      errors=[RESULT_ERRORS]
    default-alert:
      failure-threshold: 3
      success-threshold: 2
      send-on-resolved: true
```

The body uses plain text because Gatus doesn't escape placeholders, which could produce
invalid JSON. Keep `errors` as the last line.

`probe` is optional. Use it to tell apart instances that check the same endpoints from
different places: each one has its own alerts.

Gatus has no high availability mode, so two copies with the same configuration check and
report everything twice. Keep the same `probe` in both, and
[name each copy](#several-copies-of-a-tool) in `url`. Gatus reads environment variables there:

```yaml
    url: https://alerts.example.com/api/v1/events?copy=${GATUS_COPY}
    default-alert:
      minimum-reminder-interval: 1h   # says again what is still failing
```

### Reading its checks

Alerts only say what goes wrong. If Alertfold can also reach the API of Gatus, the
[Websites](web-interface.md#websites) page shows the uptime, the response time and the
certificate of every endpoint. It's optional, and it doesn't change the alerts:

```toml
[[sources]]
name = "gatus"
kind = "gatus"
token = { env = "ALERTFOLD_GATUS_TOKEN" }

[sources.read]
url = "http://gatus:8080"
place = "Lisbon"
```

| Option | Default | Description |
|---|---|---|
| `url` | | Address of Gatus, as Alertfold reaches it |
| `urls` | | Instead of `url`, the address of each copy |
| `copies` | `"one"` | `"dns"` if the name in `url` has an address for each copy |
| `place` | name of the source | Where it checks from, as the page shows it |
| `every` | `"60s"` | How often to read it, from `"10s"` to `"60m"` |
| `username`, `password` | | If Gatus asks for them. `password` is a secret, such as `{ env = "GATUS_PASSWORD" }` |
| `allow_http` | `false` | Allows `username` and `password` with an `http://` address |
| `open` | | Address of Gatus for people, linked from the page |

Alertfold only reads. The first time it takes the history that Gatus has, up to two weeks of
one check each minute, and then only what is new. To show certificates, set `metrics: true`
in Gatus.

By default, Gatus only keeps the last 100 results of each endpoint, and in memory. Alertfold
can't take what Gatus no longer has: to have more of it on the first read, or after Alertfold
was stopped, raise `storage.maximum-number-of-results` in Gatus and use a `storage.type` that
survives a restart.

The password isn't sent to an `http://` address, where others could read it on the way. If
Gatus is in the same private network, such as that of Docker, set `allow_http = true`.

### Several copies and several places

If you run several copies of the same Gatus, each one has its own history. List them in one
source, with `urls` or with `copies = "dns"`, such as for `tasks.gatus` in Docker Swarm or a
headless service in Kubernetes. Alertfold reads them all: when one stops, the others fill
the gap, and an endpoint is up if any copy reaches it.

Have all the copies running the first time that Alertfold reads them. Afterwards, Alertfold
only takes the checks of the last 48 hours from a copy that it couldn't reach.

A Gatus that checks from somewhere else is another source, with its own `place`. Endpoints
with the same group and name in several sources are shown as one website, which is down when
no place reaches it.

## Diun (`kind = "diun"`)

Add a webhook notifier to the Diun configuration:

```yaml
notif:
  webhook:
    endpoint: https://alerts.example.com/api/v1/events
    method: POST
    headers:
      authorization: Bearer the-token
```

You are notified once per image version, even if several Diun instances report it.

| Diun status | Example message | Meaning |
|---|---|---|
| `new` | nginx 1.30.9 is available | Diun found a tag it hadn't seen before |
| `update` | nginx 1.30.9 was rebuilt | The same version was published again, often with security fixes |
| `update` | nginx 1.30 has changed | A floating tag now points to a newer version or a rebuild |

By default, Diun only watches the tag that is running. To be notified of newer versions,
set `watchMode` to `semver`.

## Watchtower (`kind = "watchtower"`)

> [!IMPORTANT]
> Use a fork of Watchtower: [nicholas-fedor/watchtower](https://github.com/nicholas-fedor/watchtower)
> or [beatkind/watchtower](https://github.com/beatkind/watchtower). The original,
> `containrrr/watchtower`, is archived. Alertfold also works with it, but its last version,
> 1.7.1, didn't update any containers when tested with Docker 29.

Set these environment variables in the Watchtower container:

```yaml
WATCHTOWER_NOTIFICATION_URL: "generic://alerts.example.com/api/v1/events?@Authorization=Bearer%20the-token"
WATCHTOWER_NOTIFICATION_REPORT: "true"
WATCHTOWER_NOTIFICATION_TEMPLATE: "json.v1"
WATCHTOWER_NOTIFICATIONS_HOSTNAME: "app-1"
```

- Write the space in the token as `%20`, because Watchtower splits its URLs at spaces.
- If Alertfold isn't behind TLS, add `&disabletls=yes` to the URL.
- Set the hostname to a fixed name, different on each server. By default it is the ID of the
  Watchtower container, which changes when the container is recreated, and an open alert
  would never be resolved.

| Watchtower report | Nature | Severity |
|---|---|---|
| Container updated | `update` | `info` |
| New image for a container that is only monitored | `update` | `info` |
| Update failed | `task` | `warning` |
| Message without a report, such as the one sent at startup | `task` | `info` or `warning` |

An alert for a failed update is resolved when Watchtower finds the container up to date.
The rest are notices, sent once per image. The container may be stopped after a failed
update, so check it.

### Limitations

- Containers that Watchtower couldn't check are ignored, because every image built on the
  server is reported that way on each run. This includes images from a private registry
  that rejects Watchtower's credentials.
- Only nicholas-fedor's fork reports version numbers, and only for images with the
  `org.opencontainers.image.version` label.
- To turn off the startup message, set `WATCHTOWER_NO_STARTUP_MESSAGE` to `true`.

## Trivy (`kind = "trivy"`)

Scan each image and send the JSON report:

```sh
trivy image --scanners vuln --severity HIGH,CRITICAL --list-all-pkgs=false \
  --format json --output report.json nginx:1.30.9
curl --fail -H "Authorization: Bearer $TOKEN" --data-binary @report.json \
  https://alerts.example.com/api/v1/events
```

Alertfold opens up to two alerts per image and resolves them when a later report no
longer contains the vulnerabilities:

- **Fixable vulnerabilities.** The severity depends on the worst one: `critical` for
  critical, `warning` for high and `info` for the rest.
- **Vulnerabilities without a fix.** Always `info`. To see these only in the web
  interface, use a route with `min_severity = "warning"`.

### Comparing with an update

Trivy considers a vulnerability fixable when the affected package has a patched version.
The image itself may not have been rebuilt with it yet. To be alerted only about
vulnerabilities that an image update fixes, scan both versions and send the two reports
together:

```sh
jq -n --slurpfile current old.json --slurpfile update new.json \
  '{current: $current[0], update: $update[0]}'
```

If no update is available, set `update` to `null`.

### Removing an image

Alerts are tracked by image name, regardless of the tag, so scan the version you are
running. When you stop using an image, resolve its alerts by sending
`{"ArtifactName": "nginx:1.30.9"}`.

## CrowdSec (`kind = "crowdsec"`)

Create `/etc/crowdsec/notifications/alertfold.yaml`:

```yaml
type: http
name: alertfold
log_level: info
group_wait: 10s
max_retry: 5
timeout: 10s
format: |
  {{.|toJson}}
url: https://alerts.example.com/api/v1/events
method: POST
headers:
  Authorization: Bearer the-token
```

Then enable it in each profile of `profiles.yaml` that should send alerts:

```yaml
notifications:
  - alertfold
```

Run `cscli notifications test alertfold` to send a test alert.

CrowdSec alerts are sent as notices. You aren't notified when a ban expires.

| Decision | Example message | Severity |
|---|---|---|
| Applied | 198.51.100.23 was banned: ssh-bf | `info` |
| Simulated | 198.51.100.23 would have been banned: ssh-bf | `info` |
| None | 198.51.100.23 was not blocked: ssh-bf | `warning` |

CrowdSec's default profiles only notify about alerts that result in a decision. To
receive the others, add a profile without decisions. Any context you have configured in
CrowdSec is included in the message.

A server exposed to the internet can generate many bans a day. A destination with `grouping`
gets [one message a day](grouping.md) about them, and an alert if there are many more
than usual. To see blocked attacks only in the web interface, use a route with
`min_severity = "warning"`: the alert about many more than usual is a warning, so you still get it.

### CrowdSec dashboard

The Attacks page of the web interface shows the source addresses,
countries, targets and scenarios of each attack. Bans are listed there instead of in the main
alert list.

To identify the server targeted by attacks that aren't against a website, such as SSH,
add a `server` context, for example in `/etc/crowdsec/contexts/alertfold.yaml`:

```yaml
context:
  server:
    - evt.Meta.machine
```

### Health metrics

Alertfold can read CrowdSec's Prometheus metrics to check that it is parsing your logs
and that your bouncers are requesting decisions. Set `metrics_url` in the source:

```toml
[[sources]]
name = "crowdsec"
kind = "crowdsec"
token = { env = "ALERTFOLD_CROWDSEC_TOKEN" }
metrics_url = "http://crowdsec:6060/metrics"
```

The metrics are read every minute, and the last 24 hours are kept in memory.

CrowdSec exposes metrics on `127.0.0.1` by default. To change this, set
`prometheus.listen_addr` in its `config.yaml`. The endpoint has no authentication, so
only make it reachable from Alertfold and Prometheus.

### Server locations

To show your servers on the attack map, add their coordinates:

```toml
[[places]]
name = "Lisbon"
latitude = 38.72
longitude = -9.14
servers = ["edge-1", "db-1"]
```

If `metrics_url` is set and a server has the same name as its CrowdSec bouncer, the map
also marks it when it stops requesting decisions.

## fail2ban (`kind = "fail2ban"`)

Create `/etc/fail2ban/action.d/alertfold.conf`:

```ini
[Definition]
# Don't report existing bans again when fail2ban restarts.
norestored = 1
actionban = curl -sSf --max-time 10 -o /dev/null -H @/etc/fail2ban/alertfold.header \
            --data-urlencode "host=<fq-hostname>" \
            --data-urlencode "jail=<name>" \
            --data-urlencode "ip=<ip>" \
            --data-urlencode "time=<time>" \
            --data-urlencode "failures=<failures>" \
            --data-urlencode "bantime=<bantime>" \
            --data-urlencode "matches=<matches>" \
            https://alerts.example.com/api/v1/events
```

Store the token in `/etc/fail2ban/alertfold.header`, readable only by root, so that it
doesn't appear in the process list:

```
Authorization: Bearer the-token
```

Then add the action to `jail.local`, after the one that applies the ban:

```ini
[DEFAULT]
action = %(action_)s
         alertfold
```

Each ban is sent as a notice with severity `info`, or with the others in
[one message a day](grouping.md) if the destination has `grouping`. You aren't notified
when it expires. Bans are listed in the Attacks page of the web interface, next to those of
CrowdSec, instead of in the main alert list.

Only `jail`, `ip` and `time` are required. Without `bantime`, Alertfold can't tell if the
address is still banned. Use `host` to tell servers apart when several
of them share a source. `matches` contains the log lines that triggered the ban, so remove
it if you don't want them to reach your destinations.

## Beszel (`kind = "beszel"`)

In Beszel, go to **Settings → Notifications** and add this webhook URL. You can test it
from the same page:

```
generic://alerts.example.com/api/v1/events?template=json&@Authorization=Bearer the-token
```

If Alertfold isn't behind TLS, add `&disabletls=yes`. If it has a private address, only
Beszel administrators can send notifications to it.

| Beszel alert | Nature | Severity |
|---|---|---|
| System down | `outage` | `critical` |
| CPU, memory, disk, battery, containers, services, network and similar | `degradation` | `warning` |
| Certificate about to expire, or expired | `task` | `warning` or `critical` |
| Disk (SMART) or storage pool failure | `degradation` | `warning` or `critical` |

### Limitations

- Beszel doesn't report when a disk or a storage pool recovers, so those alerts are sent
  as notices.
- Beszel doesn't send a resolved notification during quiet hours, or if the system or the
  alert is paused or deleted. The alert then stays open in Alertfold. Silence alerts in
  Alertfold instead of using quiet hours.
- Beszel only sends text, so Alertfold identifies alerts by their title. It supports the
  titles used in Beszel 0.21. Alerts it doesn't recognize are sent as notices.

## Uptime Kuma (`kind = "uptimekuma"`)

In Uptime Kuma, go to **Settings → Notifications** and add one of type **Webhook**. You can
test it from the same page:

- **Post URL:** `https://alerts.example.com/api/v1/events`
- **Request Body:** `Preset - application/json`
- **Additional Headers:** `{"Authorization": "Bearer the-token"}`

Then turn it on in each monitor, or select **Default enabled** and **Apply on all existing
monitors**.

| Uptime Kuma alert | Nature | Severity |
|---|---|---|
| Monitor down | `outage` | `critical` |
| Push monitor down, such as a job that didn't report | `task` | `warning` |
| Certificate or domain about to expire | `task` | `warning` |

The monitor's groups and tags are added as labels. The link to the monitored page doesn't
include the query string, and is left out if the URL has a username or a password.

### Limitations

- Uptime Kuma identifies monitors by number, so each instance needs its own source.
- Uptime Kuma doesn't report when a certificate or a domain is renewed, so those alerts are
  sent as notices.
- Uptime Kuma doesn't send a notification when a monitor that was down is paused or deleted,
  or recovers during a maintenance window. The alert then stays open in Alertfold.
- If a group and its monitors all use the notification, an outage opens an alert for each
  of them. Turn it on in only one of the two.

## Healthchecks (`kind = "healthchecks"`)

In Healthchecks, go to **Integrations** and add a webhook. Use the same settings for the
"down" and "up" events:

- **Method and URL:** `POST https://alerts.example.com/api/v1/events`
- **Request headers:** `Authorization: Bearer the-token`
- **Request body:**

  ```
  {
    "status": "$STATUS",
    "exit_status": "$EXITSTATUS",
    "check": $JSON
  }
  ```

If you self-host Healthchecks and Alertfold has a private address, set
`INTEGRATIONS_ALLOW_PRIVATE_IPS=True` in Healthchecks.

A check that goes down opens a `task` alert with severity `warning`, which is resolved
when the check is up again. The title says that the job failed if it reported an exit
status. Otherwise it says that the check is down, because Healthchecks doesn't include the
reason.

To also get an `info` notice when a check is up again, set `success_notices = true` in the
source. Healthchecks only reports changes, so there isn't one for each successful run. It
needs a version newer than 0.0.5.

Anyone who has a check's ping URL can report a successful run, so Alertfold treats it as a
secret. The check's identifier is stored in the database but never shown in messages or in
the web interface. For the same reason, alerts link to the Healthchecks home page and not
to the check.

## GitHub (`kind = "github"`)

In your repository, go to **Settings → Webhooks** and add a webhook:

- **Payload URL:** `https://alerts.example.com/api/v1/events`. It must be reachable from
  the internet.
- **Content type:** `application/json`.
- **Secret:** the token of the source. You can use the same source for several
  repositories.
- **Events:** choose **Let me select individual events** and select the ones in this
  table. Any other event is ignored.

| Event | Nature | Severity |
|---|---|---|
| Dependabot alerts | `vulnerability` | `critical` for critical, `warning` for high, `info` for the rest |
| Code scanning alerts | `vulnerability` | Same as Dependabot. For rules that aren't about security, `warning` for errors and `info` for the rest |
| Secret scanning alerts | `security` | `critical`. The message includes the type of secret but never its value |
| Workflow runs | `task` | `warning` |

Alerts are resolved when GitHub reports them as fixed or closed. A workflow alert is
resolved when the workflow succeeds again. Workflow runs and code scanning alerts are only
reported for the default branch.

GitHub doesn't retry failed deliveries. If Alertfold was unavailable, you can resend them
from **Recent deliveries** in the webhook settings.

## TLS certificates (`kind = "tls"`)

Use this source for normalized certificate alerts from self-hosted ACME hooks,
`alertfold check-tls`, managed KMS or managed edge push adapters, and Certificate
Transparency watchers:

```toml
[[sources]]
name = "tls"
kind = "tls"
token = { env = "ALERTFOLD_TLS_TOKEN" }

# Optional: domains probed directly by `alertfold check-tls`.
[[sources.checks]]
domain = "shop.example.com"
port = 443          # defaults to 443
warn_days = 14      # defaults to 14
provider = "check-tls" # defaults to "check-tls"
```

### Authentication

Requests to `POST /api/v1/events` accept either authentication method with the same source
`token`:

- `Authorization: Bearer $TOKEN`
- `X-Hub-Signature-256: sha256=<hex>` where `<hex>` is the lowercase hexadecimal HMAC-SHA256
  of the raw request body using `$TOKEN` as the key

### Payload format

| Field | Required | Description |
|---|---|---|
| `scope` | Yes | `self_hosted`, `managed_edge`, `managed_kms`, or `ct_log` |
| `provider` | Yes | Lowercased identifier without whitespace or colons (for example `certbot`, `acme.sh`, `caddy`, `check-tls`, `certspotter`) |
| `account_or_zone` | No | Account, project, or zone identifier |
| `domain` | Yes | Domain name or IP address (lowercased, no whitespace, no port). An IPv6 address is between brackets in the alert key |
| `port` | No | Port `1..=65535`, defaults to `443` |
| `status` | Yes | `expiring`, `expired`, `renewal_failed`, `invalid`, `unreachable`, `unexpected_issuance`, or `ok` |
| `expires_at` | No | Expiry timestamp in RFC 3339 format (UTC) |
| `days_left` | No | Whole days remaining (negative once expired). For `expiring`, it is calculated from `expires_at` if missing |
| `issuer` | No | Certificate issuer name |
| `fingerprint` | No | Certificate fingerprint or serial (colons and spaces are stripped, lowercased). `unexpected_issuance` needs this or `expires_at` |
| `detail` | No | Optional error reason (for example TCP/DNS timeout or handshake error) |

### Alert key and status mapping

Ongoing conditions share the key `tls:{scope}:{provider}:{account_or_zone}:{domain}:{port}`
when `account_or_zone` is set (or `tls:{scope}:{provider}:{domain}:{port}` when omitted),
so alerts from different accounts, regions, or vaults never collide or resolve each other.
Alertfold folds updates in place as expiry escalates from warning to critical to expired,
and resolves when the same source later reports `status: "ok"`.

`renewal_failed` appends `:renewal` to that key. It is an alert of its own, so that the
notices of an approaching expiry don't replace it, and `status: "ok"` closes both.

For `unexpected_issuance` (CT log watchers), Alertfold emits a one-off notice and appends
`:{fingerprint}` (or `:{expires_at}` when no fingerprint is provided) so separate
unexpected certificates aren't suppressed while retries of the same certificate stay
idempotent.

| `status` | Condition | Nature | Severity | Kind |
|---|---|---|---|---|
| `expiring` | `days_left > 2` or unknown | `task` | `warning` | firing |
| `expiring` | `days_left <= 2` | `degradation` | `critical` | firing |
| `expired` | — | `outage` | `critical` | firing |
| `renewal_failed` | — | `outage` | `critical` | firing |
| `invalid` | — | `security` | `critical` | firing |
| `unreachable` | — | `outage` | `critical` | firing |
| `unexpected_issuance` | — | `security` | `warning` | notice |
| `ok` | — | — | — | resolved |

Setting `nature` on the source overrides the default nature mapping above.

### Self-hosted hooks

Store the token in a root-readable file (for example `/etc/alertfold/tls.token`, mode `600`).
Each example below posts normalized JSON to `POST /api/v1/events`. To sign requests instead
of sending a Bearer header, replace the `Authorization` header line with:

```sh
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$TOKEN" | awk '{print $NF}')"
curl -fsS --max-time 10 -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: $SIG" --data "$BODY" https://alerts.example.com/api/v1/events
```

#### certbot

Save `/etc/letsencrypt/renewal-hooks/deploy/alertfold.sh` (`chmod +x`) to resolve open
alerts on every successful renewal:

```sh
#!/bin/sh
set -euf

TOKEN="$(cat /etc/alertfold/tls.token)"
URL="https://alerts.example.com/api/v1/events"
EXPIRES_RAW="$(openssl x509 -enddate -noout -in "$RENEWED_LINEAGE/fullchain.pem" | cut -d= -f2)"
EXPIRES_AT="$(date -u -d "$EXPIRES_RAW" +%Y-%m-%dT%H:%M:%SZ)"
ISSUER="$(openssl x509 -issuer -noout -in "$RENEWED_LINEAGE/fullchain.pem" | sed 's/^issuer= *//')"

# The failures are reported with the name of the certificate, and not with its domains.
CERT_NAME="$(basename "$RENEWED_LINEAGE")"

for DOMAIN in "$CERT_NAME" $RENEWED_DOMAINS; do
  BODY="$(jq -n \
    --arg domain "$DOMAIN" \
    --arg expires "$EXPIRES_AT" \
    --arg issuer "$ISSUER" \
    '{scope:"self_hosted",provider:"certbot",domain:$domain,port:443,status:"ok",expires_at:$expires,issuer:$issuer}')"
  curl -fsS --max-time 10 \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    --data "$BODY" "$URL" >/dev/null
done
```

For renewal failures, run this for each certificate, with its name in `certbot certificates`.
It says nothing if it works, as `certbot renew` also succeeds when it is too early to renew. The
deploy hook above closes the alert once there is a new certificate:

```sh
#!/bin/sh
set -eu
TOKEN="$(cat /etc/alertfold/tls.token)"
URL="https://alerts.example.com/api/v1/events"
CERT_NAME="${1:?cert-name required}"

if certbot renew --cert-name "$CERT_NAME" --quiet; then
  exit 0
fi

BODY="$(jq -n --arg domain "$CERT_NAME" \
  '{scope:"self_hosted",provider:"certbot",domain:$domain,port:443,status:"renewal_failed"}')"
curl -fsS --max-time 10 \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data "$BODY" "$URL" >/dev/null
```

#### acme.sh

Pass `--reloadcmd` when issuing or installing a certificate to resolve alerts after renewal,
and wrap `acme.sh --renew -d "$DOMAIN"` per domain (rather than blaming a single fixed
domain for every failure in `--cron`):

```sh
#!/bin/sh
# Save as /usr/local/bin/acme-alertfold-hook.sh (chmod +x)
# Usage: acme.sh --install-cert -d shop.example.com \
#          --reloadcmd "/usr/local/bin/acme-alertfold-hook.sh ok shop.example.com"
set -eu

STATUS="${1:-ok}"
DOMAIN="${2:?domain required}"
TOKEN="$(cat /etc/alertfold/tls.token)"
URL="https://alerts.example.com/api/v1/events"

BODY="$(jq -n --arg domain "$DOMAIN" --arg status "$STATUS" \
  '{scope:"self_hosted",provider:"acme.sh",domain:$domain,port:443,status:$status}')"
curl -fsS --max-time 10 \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data "$BODY" "$URL" >/dev/null
```

Run this from cron. `acme.sh` exits with 2 when it is not yet time to renew, which is not a
failure:

```sh
#!/bin/sh
for DOMAIN in shop.example.com api.example.com; do
  acme.sh --renew -d "$DOMAIN" --home /root/.acme.sh
  CODE=$?
  if [ "$CODE" -ne 0 ] && [ "$CODE" -ne 2 ]; then
    /usr/local/bin/acme-alertfold-hook.sh renewal_failed "$DOMAIN"
  fi
done
```

#### Caddy

Caddy manages renewals internally without shell hooks in its default configuration. Use
`alertfold check-tls` (below) to probe the live certificate served by Caddy every 6 to 12
hours, or post from a lightweight helper:

```sh
#!/bin/sh
set -eu

TOKEN="$(cat /etc/alertfold/tls.token)"
URL="https://alerts.example.com/api/v1/events"
DOMAIN="shop.example.com"

EXPIRES_RAW="$( (echo | timeout 10 openssl s_client -servername "$DOMAIN" -connect "$DOMAIN:443" 2>/dev/null \
  | openssl x509 -enddate -noout | cut -d= -f2) || true)"

if [ -z "$EXPIRES_RAW" ]; then
  BODY="$(jq -n --arg domain "$DOMAIN" \
    '{scope:"self_hosted",provider:"caddy",domain:$domain,port:443,status:"unreachable",detail:"TLS connection failed"}')"
else
  EXPIRES_EPOCH="$(date -u -d "$EXPIRES_RAW" +%s)"
  NOW_EPOCH="$(date -u +%s)"
  EXPIRES_AT="$(date -u -d "@$EXPIRES_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
  DIFF_SECS="$(( EXPIRES_EPOCH - NOW_EPOCH ))"
  DAYS_LEFT="$(( DIFF_SECS / 86400 ))"

  if [ "$DIFF_SECS" -le 0 ]; then
    STATUS="expired"
  elif [ "$DAYS_LEFT" -le 14 ]; then
    STATUS="expiring"
  else
    STATUS="ok"
  fi

  BODY="$(jq -n \
    --arg domain "$DOMAIN" --arg status "$STATUS" \
    --arg expires "$EXPIRES_AT" --argjson days "$DAYS_LEFT" \
    '{scope:"self_hosted",provider:"caddy",domain:$domain,port:443,status:$status,expires_at:$expires,days_left:$days}')"
fi

curl -fsS --max-time 10 \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data "$BODY" "$URL" >/dev/null
```

### Managed edge & KMS providers

Alertfold keeps its server binary free of provider SDKs. External edge and KMS services push
certificate events through tiny zero-dependency adapters in `integrations/tls/` that emit the
same normalized JSON.

Configure a dedicated source in `alertfold.toml` so alerts from managed providers never
share credentials with self-hosted hooks:

```toml
[[sources]]
name = "tls-managed"
kind = "tls"
token = { env = "ALERTFOLD_TLS_MANAGED_TOKEN" }
```

Test the endpoint with `curl`:

```sh
curl -fsS -X POST https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $ALERTFOLD_TLS_MANAGED_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "managed_kms",
    "provider": "aws-acm",
    "account_or_zone": "123456789012/eu-west-1",
    "domain": "api.example.com",
    "port": 443,
    "status": "expiring",
    "days_left": 14
  }'
```

| Provider | Scope | Adapter | Trigger |
|---|---|---|---|
| Cloudflare | `managed_edge` | [`cloudflare-worker.js`](../integrations/tls/cloudflare-worker.js) | SSL/TLS and custom hostname notification webhooks (requires `WEBHOOK_SECRET` matched against `cf-webhook-auth`) |
| AWS ACM | `managed_kms` | [`aws-acm-lambda.mjs`](../integrations/tls/aws-acm-lambda.mjs) + [`aws-acm-eventbridge.json`](../integrations/tls/aws-acm-eventbridge.json) | EventBridge rule for expiring, expired, renewal-action, and `ACM Certificate Available` events |
| Azure Key Vault | `managed_kms` | [`azure-keyvault-adapter.mjs`](../integrations/tls/azure-keyvault-adapter.mjs) | Event Grid `CertificateNearExpiry`, `CertificateExpired`, `CertificateNewVersionCreated` (set `CERT_DOMAIN_MAP` to map object names to hostnames) |
| GCP Certificate Manager | `managed_kms` | [`gcp-certmanager-adapter.mjs`](../integrations/tls/gcp-certmanager-adapter.mjs) | Log Sink push of the `certificates_expiry` log, raw or Pub/Sub-wrapped |

Each adapter reads `ALERTFOLD_URL` and `ALERTFOLD_TLS_TOKEN`, and supports
`ALERTFOLD_USE_HMAC="true"` to sign payloads with `X-Hub-Signature-256`. Set
`ALERTFOLD_SOURCE` to the `name` of the source to send to `/api/v1/sources/{name}/events`,
which is needed if your proxy blocks `/api/v1/events`. The token is only sent over `https://`,
or to the same machine. In a private network, set `ALERTFOLD_ALLOW_HTTP="true"` to send it
without encryption. The Cloudflare
Worker requires `WEBHOOK_SECRET` (fails closed with `500` when unset). The Azure, GCP, and
CT log adapters can be imported as handlers or run directly as standalone HTTP servers
(`node integrations/tls/<adapter>.mjs`, listening on `PORT`, default `8080`).

The adapters for AWS, Azure, GCP and CT logs need
[`shared.mjs`](../integrations/tls/shared.mjs) beside them: include it in what you deploy.

Without authentication, anyone who reaches an adapter can open and close your alerts. Set
`WEBHOOK_SECRET` and send it in the `x-webhook-secret` header. Cert Spotter can't send
headers of your own: put the secret in the URL of its webhook, as the password
(`https://certspotter:SECRET@ct.example.com/`). Pub/Sub can't send them either: leave the
GCP adapter without a secret, and behind something that checks the identity token of the
subscription.

For Cloudflare custom hostnames, only `deployment.succeeded` closes an alert: until then the
old certificate is still in use. Notifications that the Worker can't use are written to its
logs, and those about a certificate without a domain are answered with `422`.

ACM certificates are told apart by their ID, which `account_or_zone` has after the account
and the region. A renewal keeps it and closes the alert. If you replace a certificate with
another one instead, close the alert of the old one yourself.

GCP logs certificates that are about to expire or have expired, but nothing when they are
renewed. To close those alerts, send `status: "ok"` with the same `scope`, `provider`,
`account_or_zone`, `domain` and `port`.

### Certificate Transparency (`ct_log`)

To catch unexpected certificate issuances across your domains proactively, point a CT log
watcher (such as Certspotter) at [`ct-log-adapter.mjs`](../integrations/tls/ct-log-adapter.mjs)
or post directly to a dedicated `kind = "tls"` source:

```toml
[[sources]]
name = "tls-ct"
kind = "tls"
token = { env = "ALERTFOLD_TLS_CT_TOKEN" }
```

```sh
curl -fsS -X POST https://alerts.example.com/api/v1/events \
  -H "Authorization: Bearer $ALERTFOLD_TLS_CT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "ct_log",
    "provider": "certspotter",
    "account_or_zone": "example.com",
    "domain": "*.example.com",
    "port": 443,
    "status": "unexpected_issuance",
    "expires_at": "2030-04-01T00:00:00Z",
    "issuer": "Unknown CA",
    "fingerprint": "AA:BB:CC:DD"
  }'
```

Set `EXPECTED_ISSUERS` (comma-separated substrings, case-insensitive) on `ct-log-adapter.mjs`
to suppress routine renewals from CAs you expect.

### Edge cases

- **Wildcard domains (`*.example.com`)**: supported in pushed events and CT log alerts;
  `[[sources.checks]]` rejects wildcards because active probing dials a concrete hostname.
- **Multiple ports / SNI**: each `(scope, provider, domain, port)` tuple has its own key, so
  `443` and `8443` on the same hostname open and resolve independently.
- **Trailing dots**: `shop.example.com.` is normalized to `shop.example.com` so FQDN and bare
  names fold into the same alert.
- **Fast renewal**: sending `status: "ok"` immediately resolves an open `expiring`, `expired`,
  or `renewal_failed` alert without waiting for another scheduled probe.

### Active probing with `alertfold check-tls`

When `[[sources.checks]]` is configured on a `kind = "tls"` source, Alertfold can probe
those endpoints directly using its built-in TLS verifier (no external binaries required):

```sh
# Check once and print one line per endpoint (exits 1 if any cert is expired or invalid, or can't be reached)
alertfold check-tls --config alertfold.toml

# Check once and report normalized events to a running Alertfold server
alertfold check-tls --config alertfold.toml --once --url http://127.0.0.1:8080

# Run continuously every 6 hours until interrupted
alertfold check-tls --config alertfold.toml --interval 6 --url http://127.0.0.1:8080
```

Each probe verifies the full certificate chain with the platform trust store, extracts
`notAfter`, `issuer`, and the SHA-256 leaf fingerprint, and maps the result to `ok`,
`expiring` (when `days_left <= warn_days`), `expired`, `invalid`, or `unreachable` when the
connection fails before the certificate can be judged. An endpoint that can't be reached is
tried three times before it is reported. If a server requires a client certificate, only its
own certificate is judged.

When `--url` is passed, each result is posted to `POST URL/api/v1/sources/{name}/events` with
that source's token, and the command exits `0` once all reports are accepted. The `name` has to
be the same in the configuration of the server. Redirects aren't followed, so use the final
address. It has to be `https://`, except for the same machine. In a private network, add
`--allow-http` to send the token without encryption.

## Proxmox VE (`kind = "proxmox"`)

It needs a version of Alertfold newer than 0.0.4. In Proxmox VE 8.3 or later, go to **Datacenter → Notifications → Notification Targets →
Add → Webhook**:

- **URL:** `https://alerts.example.com/api/v1/sources/proxmox/events`
- **Method:** `POST`
- **Secrets:** add `token` with your source token
- **Headers:**
  - `Content-Type`: `application/json`
  - `Authorization`: `Bearer {{ secrets.token }}`
- **Body:**

  ```json
  {
    "title": {{ json title }},
    "message": {{ json message }},
    "severity": {{ json severity }},
    "timestamp": {{ timestamp }},
    "fields": {{ json fields }}
  }
  ```

Use `{{ json ... }}` so multi-line logs and quotes produce valid JSON, and keep
`{{ timestamp }}` unquoted.

Creating a target alone doesn't send anything. Add a **Notification Matcher** that targets
it, and clear any legacy `mailto` setting on backup jobs in `/etc/pve/jobs.cfg` (and set
`notification-mode` to `notification-system` or `auto` if a job explicitly sets
`legacy-sendmail`) so backups go through the central notification system.

```toml
[[sources]]
name = "proxmox"
kind = "proxmox"
token = { env = "ALERTFOLD_PROXMOX_TOKEN" }
# Set true to also receive an info notice when a scheduled backup succeeds.
# success_notices = false
```

| Proxmox VE event (`fields.type`) | Nature | Severity | Behavior |
|---|---|---|---|
| `vzdump` (with `job-id`) | `task` | `critical` / `warning` | Opens on failure, resolves on next `info` success |
| `vzdump` (manual or **Run now**, no `job-id`) | `task` | `critical` / `warning` | Notice (never cross-resolves unrelated manual runs) |
| `replication` | `degradation` | `critical` | Notice. Proxmox reports the first three failures, and then fewer |
| `fencing` | `outage` | `critical` | Notice when fencing starts, and another when it succeeds |
| `multipath` | `degradation`, or `task` if `info` | mapped from severity | Notice |
| `package-updates` | `update` | `info` | Daily notice per host (UTC) |
| `system-mail` (SMART, ZFS `zed`, `mdadm`) | `degradation` | `warning` / `critical` | Notice (parsed from title and message) |
| `system-mail` (clean ZFS scrub, `0 errors`) | `task` | `info` | Notice |
| `system-mail` (other root mail or unmatched storage mail) | `task` | `warning` | Notice |
| GUI **Test** (empty `fields`) | `task` | `info` | Notice |
| Unrecognized `fields.type` | `task` | mapped from severity | Notice |

### Complete Proxmox onboarding stack

Proxmox webhooks don't detect a dead node, a backup that never ran, or brute-force attempts
against SSH and port `8006`. Combine `kind = "proxmox"` (and `kind = "pbs"` if you run
Proxmox Backup Server) with Alertfold's existing sources:

```toml
[[sources]]
name = "proxmox"
kind = "proxmox"
token = { env = "ALERTFOLD_PROXMOX_TOKEN" }

[[sources]]
name = "backup-watchdog"
kind = "jobs"
token = { env = "ALERTFOLD_BACKUP_WATCHDOG_TOKEN" }

[[sources.jobs]]
name = "vzdump-nightly"
max_silence = "26h"
severity = "critical"
server = "pve-1"

[[servers]]
name = "pve-1"
aliases = ["pve-1.example.com", "10.20.0.10"]
sites = ["pve.example.com"]
```

From a `vzdump` hookscript attached via `script /usr/local/bin/vzdump-alertfold-hook.sh` in
`/etc/pve/jobs.cfg`, ping the `jobs` source so a silent or disabled backup still alerts
when `max_silence` expires. `vzdump` doesn't inherit shell environment variables, so keep the
token in a file. Only root can read those in `/etc/pve/priv/`, and every node of the cluster
has them:

```sh
#!/bin/sh
# Save as /usr/local/bin/vzdump-alertfold-hook.sh (chmod +x)
phase="$1"
case "$phase" in
  job-end)   status=ok ;;
  job-abort) status=failed ;;
  *)         exit 0 ;;
esac
token=$(cat /etc/pve/priv/alertfold-watchdog.token)
curl -sS --fail --retry 5 --retry-connrefused --max-time 10 -o /dev/null \
  -H "Authorization: Bearer $token" \
  --data-urlencode "job=vzdump-nightly" \
  --data-urlencode "status=$status" \
  https://alerts.example.com/api/v1/sources/backup-watchdog/events \
  || echo "alertfold report failed" >&2
exit 0
```

Note that `vzdump` calls `job-end` even when an individual guest fails (`backup-abort`).
The `jobs` watchdog checks that the schedule ran; `kind = "proxmox"` reports guest and job
failures.

In a cluster, a job for all nodes runs the script on each of them, so install it on every
node. Any of them would close the alert of the others: add a `[[sources.jobs]]` for each node,
such as `vzdump-pve-1`, and report `job=vzdump-$(hostname)`.

Add host monitoring with [Beszel](#beszel-kind--beszel) or
[Alertmanager](#alertmanager-kind--alertmanager) (`node_exporter` /
`prometheus-pve-exporter`) so `wait_for_server = true` can suppress downstream alerts while
a node is down. Run [Gatus](#gatus-kind--gatus) or [Uptime Kuma](#uptime-kuma-kind--uptimekuma)
**outside** the watched Proxmox host to monitor both the node (`icmp://`) and Alertfold's
`/healthz`. Add [CrowdSec](#crowdsec-kind--crowdsec) or [fail2ban](#fail2ban-kind--fail2ban)
for SSH and web UI brute-force alerts.

### Limitations

- Don't set `stale_after_hours` on `proxmox`: Proxmox doesn't resend active alerts.
- Don't set `nature` on `proxmox` unless you want every event on that source (including
  `fencing` and `package-updates`) to use that single nature.
- Proxmox doesn't send resolved events for `fencing`, `replication`, `package-updates`, or
  `system-mail`, so those are sent as notices.
- A failed scheduled backup stays open until the schedule succeeds. Proxmox doesn't say which
  job **Run now** belongs to, so its success doesn't close the alert.
- `success_notices = true` sends an `info` notice for every successful run; route `info`
  quietly so routine backups don't wake you.

## Proxmox Backup Server (`kind = "pbs"`)

It needs a version of Alertfold newer than 0.0.4. In Proxmox Backup Server 3.3 or later, go
to **Configuration → Notifications →
Notification Targets → Add → Webhook** and use the same template as Proxmox VE, pointing to
`/api/v1/sources/pbs/events`:

- **URL:** `https://alerts.example.com/api/v1/sources/pbs/events`
- **Method:** `POST`
- **Secrets:** add `token` with your source token
- **Headers:**
  - `Content-Type`: `application/json`
  - `Authorization`: `Bearer {{ secrets.token }}`
- **Body:**

  ```json
  {
    "title": {{ json title }},
    "message": {{ json message }},
    "severity": {{ json severity }},
    "timestamp": {{ timestamp }},
    "fields": {{ json fields }}
  }
  ```

Add a **Notification Matcher** targeting the webhook so events are sent. Check that
`notification-mode` is `notification-system` in every datastore and tape job: with
`legacy-sendmail`, which older versions use if it is unset, they only send email.

```toml
[[sources]]
name = "pbs"
kind = "pbs"
token = { env = "ALERTFOLD_PBS_TOKEN" }
# Set true to also receive an info notice for every successful job run.
# success_notices = false
```

| PBS event (`fields.type`) | Nature | Severity | Behavior |
|---|---|---|---|
| `prune`, `sync`, `verify`, `tape-backup` (with `job-id`) | `task` | `critical` | Opens on failure, resolves on next `info` success |
| `gc` | `task` | `critical` | The same, for each datastore |
| `tape-backup` (manual, no `job-id`) | `task` | `critical` | Notice |
| `tape-load` | `task` | `warning` | Notice |
| `acme` (a certificate wasn't renewed) | `degradation` | `warning` / `critical` | Daily notice per host (UTC) |
| `package-updates` | `update` | `info` | Daily notice per host (UTC) |
| `system-mail` (SMART, ZFS `zed`, `mdadm`) | `degradation` | `warning` / `critical` | Notice (parsed from title and message) |
| `system-mail` (clean ZFS scrub, `0 errors`) | `task` | `info` | Notice |
| `system-mail` (other root mail or unmatched storage mail) | `task` | `warning` | Notice |
| GUI **Test** (empty `fields`) | `task` | `info` | Notice |
| Unrecognized `fields.type` | `task` | mapped from severity | Notice |

Each job has its own alert, so several verification or sync jobs that share a datastore stay
separate. The documentation of PBS calls `verify` `verification`: Alertfold accepts both.

### Complete Proxmox Backup Server onboarding stack

Pair `kind = "pbs"` with the same companion sources used for Proxmox VE:

- **Scheduled jobs (`kind = "jobs"`):** catch a sync or verification schedule that stops running.
- **Host monitoring (`beszel` or `alertmanager`):** CPU, memory, datastore disk usage, and
  node-down detection.
- **External reachability (`gatus` or `uptimekuma`):** check PBS outside the watched host
  and monitor Alertfold's `/healthz`.
- **`[[servers]]`:** link the PBS hostname, FQDN, IP, and web UI domain so alerts from
  different tools appear together on the alert page.
- **Security (`crowdsec` or `fail2ban`):** cover SSH and port `8007` brute-force alerts.

### Limitations

- PBS doesn't send a notification for the backups that it receives. Proxmox VE reports them, as
  `vzdump`. To know that other clients still send theirs, use `kind = "jobs"`.
- Don't set `stale_after_hours` on `pbs`: PBS doesn't resend active alerts.
- Don't set `nature` on `pbs` unless you want every event on that source (including
  `package-updates`) to use that single nature.
- Frequent sync or prune schedules with `success_notices = true` generate one
  `info` notice per run. Route `info` quietly if you enable it.

# Webhook destination

Use a webhook to send alerts to your own programs:

```toml
[[destinations]]
name = "archive"
[destinations.webhook]
url = "https://example.com/hooks/alertfold"
secret = { env = "ALERTFOLD_WEBHOOK_SECRET" }   # optional, signs each request. At least 32 characters
```

Alertfold sends a `POST` request with the alert as JSON when it opens, when its severity
changes and when it is resolved:

```json
{
  "id": 42,
  "source": "backups",
  "status": "open",
  "nature": "task",
  "severity": "critical",
  "title": "Backup failed",
  "summary": "",
  "service": null,
  "labels": {},
  "links": [],
  "about": [],
  "count": 1,
  "episode": 1,
  "recurring_since": "2026-12-27T05:12:04Z",
  "first_seen": "2026-12-27T05:12:04Z",
  "last_seen": "2026-12-27T05:12:04Z",
  "resolved_at": null,
  "returned_as": null,
  "acknowledged_by": null,
  "silenced": null
}
```

Respond with any 2xx status to confirm delivery. Otherwise, Alertfold retries the request.
The same alert can be delivered more than once, so make your handler idempotent.

If `resolved_at` is later than `last_seen`, the source never reported the resolution and
the alert was closed by `stale_after_hours`, or because the only
[copies](#several-copies-of-a-tool) that still reported it went silent.

An alert that comes back within 30 minutes has a new `id`, and `episode` says which time in
a row it is. `recurring_since` is when the first of them began.

## Verifying the signature

If the destination has a `secret`, each request includes two headers:

| Header | Value |
|---|---|
| `X-Alertfold-Timestamp` | Unix time in seconds |
| `X-Alertfold-Signature` | `sha256=` followed by a hexadecimal HMAC-SHA256 |

To verify a request, compute the HMAC-SHA256 of the timestamp, a dot and the raw request
body, using the secret as the key. Compare it with the header in constant time. To prevent
replay attacks, reject requests whose timestamp is more than a few minutes old.
