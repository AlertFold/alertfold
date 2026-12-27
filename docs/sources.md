# Sources

Each source has a token of its own, sent as `Authorization: Bearer ...`. They
all post to `/api/v1/events`: the token says which source it is, and `kind`
says how to read what it sends. GitHub is different: it signs with the token.

| Answer | Meaning |
|---|---|
| 202 | Kept. It will reach its destinations |
| 401 | No source has that token, or signed it |
| 403 | The source may not send that nature |
| 413 | Over 16 MB |
| 422 | It cannot be read; the body says why |

## Your own events (`kind = "events"`)

One event, or a list of them, which is taken whole or not at all.

| Field | |
|---|---|
| `status` | `firing`, `resolved`, or `notice` for what happens once and has no end |
| `key` | What identifies the problem. The same key is the same problem |
| `nature` | `outage`, `degradation`, `security`, `vulnerability`, `update`, `task` |
| `severity` | `info`, `warning`, `critical` |
| `title` | |
| `summary`, `service` | Optional |
| `labels` | Optional, an object of texts |
| `links` | Optional, a list of `{"title", "url"}` |

`resolved` only needs the `key`. A `notice` is told once per key: give each
occurrence its own, such as `deploy/1.4.2`.

## Jobs that have to report (`kind = "jobs"`)

A backup that stops running says nothing. Here each job reports when it ends, and
Alertfold tells you if one fails, or if it says nothing for too long.

```toml
[[sources]]
name = "cron"
kind = "jobs"
token = { env = "ALERTFOLD_CRON_TOKEN" }

[[sources.jobs]]
name = "backup-db-1"
max_silence = "26h"
severity = "critical" # by default, "warning"
```

`max_silence` is the longest time without a report, in minutes (`"90m"`), hours or
days (`"8d"`). Make it longer than the time between two of them: one that runs
every night may take longer some day, and one day a year has 25 hours.

At the end of the job:

```sh
/usr/local/bin/backup
curl -sS --fail --retry 5 --retry-connrefused --max-time 10 -o /dev/null \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "job=backup-db-1" --data-urlencode "status=$?" \
  https://alerts.example.com/api/v1/events
```

| Field | |
|---|---|
| `job` | Its name in the configuration |
| `status` | `ok`, `failed`, or its exit status, where 0 is `ok` |
| `summary` | Optional, for one that fails: the last lines of its log, for example |

- With `set -e` a script stops at the first error, before it reports. It is still
  missed, but later: report from whatever starts the script instead.
- A job that fails, or that is missed, has one alert, which ends when it reports
  `ok`. Failing is also a report.
- One that has never reported is missed too, counting from when Alertfold first
  had it in its configuration.
- Alertfold looks every 30 seconds, and not in its first five minutes. If it was
  down when a job reported, and trying again was not enough, the job is missed until
  the next time.
- Alertfold cannot tell you that it is down itself: watch its `/healthz` with
  something else.

## Alertmanager (`kind = "alertmanager"`)

```yaml
receivers:
  - name: alertfold
    webhook_configs:
      - url: https://alerts.example.com/api/v1/events
        send_resolved: true
        # The message changes by itself, so there is no need to group.
        http_config:
          authorization:
            credentials_file: /run/secrets/alertfold_token
```

Say what an alert is with a label in its rule:

```yaml
- alert: DiskSpaceLow
  labels:
    severity: warning
    nature: degradation
```

Without a `nature` label it is the `nature` of the source, if it has one, and
otherwise an outage if it is critical and degradation if not.

Some rules find something that happened, such as a login, and not a problem that
lasts. Their end only means that time passed. With the label `once: "true"` they
are a notice, which is never resolved, and the next time is a new one.

An alert that ends while Alertmanager mutes it, with a silence or an
`inhibit_rule`, is never resolved, because Alertmanager does not tell. What is
going on is repeated every `repeat_interval`, so `stale_after_hours` in the
source closes what is not. Make it more than twice that interval:

```toml
[[sources]]
name = "prometheus"
kind = "alertmanager"
stale_after_hours = 12 # repeat_interval: 4h
```

- The message says that there is no news of it, and not that it is resolved.
- It is closed when the source sends something else. If the source is down,
  nothing is closed.
- If it is still going on, the next time it is a new alert.

Leave it out for a source that does not repeat, such as Gatus or Trivy.

The link to Prometheus is only there if it opens from outside: start it with
`--web.external-url=https://prometheus.example.com`.

## Gatus (`kind = "gatus"`)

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

These are lines and not JSON because Gatus does not escape what it fills in.
`errors` goes last. `probe` is optional, and tells apart several Gatus that
watch the same things.

## Diun (`kind = "diun"`)

```yaml
notif:
  webhook:
    endpoint: https://alerts.example.com/api/v1/events
    method: POST
    headers:
      authorization: Bearer the-token
```

Each version of an image is told once, however many Diun report it.

| Diun says | The message | |
|---|---|---|
| `new` | "nginx 1.30.9 is available" | A tag that Diun had not seen |
| `update` | "nginx 1.30.9 was rebuilt" | The same version, often with security fixes |
| `update` | "nginx 1.30 has changed" | A tag that moves: a newer version, or a rebuild |

On its own, Diun only looks at the tag that runs. To hear of newer versions, set
its `watchMode` to `semver`.

## Trivy (`kind = "trivy"`)

One report for each image:

```sh
trivy image --scanners vuln --severity HIGH,CRITICAL --list-all-pkgs=false \
  --format json --output report.json nginx:1.30.9
curl --fail -H "Authorization: Bearer $TOKEN" --data-binary @report.json \
  https://alerts.example.com/api/v1/events
```

Each image has up to two alerts, which end when a later report no longer has
those vulnerabilities:

- **With a fix**, as severe as the worst one: critical, warning for high, and
  information for the rest.
- **Without a fix yet**, always information. A route with
  `min_severity = "warning"` leaves these only in the page.

For Trivy, a fix is a newer version of the library. That does not mean that the
image has a version with it. To be told only of what an update really fixes, send
the reports of both, or `null` if there is no update:

```sh
jq -n --slurpfile current old.json --slurpfile update new.json \
  '{current: $current[0], update: $update[0]}'
```

An image is the same one in every version, so scan the one that runs. For one
that is no longer used, send `{"ArtifactName": "nginx:1.30.9"}`.

## CrowdSec (`kind = "crowdsec"`)

In `/etc/crowdsec/notifications/alertfold.yaml`:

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

And in each profile of `profiles.yaml` that should tell:

```yaml
notifications:
  - alertfold
```

`cscli notifications test alertfold` sends an example. Each alert is a notice,
told once. Nobody is told when a ban ends.

| CrowdSec | The message | Severity |
|---|---|---|
| Decided something | "198.51.100.23 was banned: ssh-bf" | `info` |
| Is simulating | "198.51.100.23 would have been banned: ssh-bf" | `info` |
| Only saw it | "198.51.100.23 was not blocked: ssh-bf" | `warning` |

The last one needs a profile without decisions: with the standard ones, CrowdSec
only tells what it decides. What its `contexts` add is in the message.

The page has an area for CrowdSec: who attacks, from where, what and how. Its
bans are only there, and not in the lists of all the alerts. To tell apart the
servers of an attack that is not on a website, such as SSH, add a context named
`server`, for example in `/etc/crowdsec/contexts/alertfold.yaml`:

```yaml
context:
  server:
    - evt.Meta.machine
```

CrowdSec's own counters say if it works: whether it reads the logs and
understands them, and whether the servers ask it for the addresses to block. For
that, tell Alertfold where its Prometheus metrics are:

```toml
[[sources]]
name = "crowdsec"
kind = "crowdsec"
token = { env = "ALERTFOLD_CROWDSEC_TOKEN" }
metrics_url = "http://crowdsec:6060/metrics"
```

Alertfold reads them every minute, and keeps a day of them in memory. CrowdSec
only listens on 127.0.0.1 unless its `config.yaml` says otherwise in
`prometheus.listen_addr`. Nobody but Alertfold and Prometheus has to reach that
port: it has no password.

The map of where the attacks come from shows your servers too, if you say where
they are. With `metrics_url`, one that no longer asks CrowdSec what to block is
marked, if it has the same name there:

```toml
[[places]]
name = "Lisbon"
latitude = 38.72
longitude = -9.14
servers = ["edge-1", "db-1"]
```

On a server that anyone can reach, this is many messages a day. A route with
`min_severity = "warning"` leaves the bans only in the page.

## fail2ban (`kind = "fail2ban"`)

In `/etc/fail2ban/action.d/alertfold.conf`:

```ini
[Definition]
# Not again for each address when fail2ban restarts.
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

The token goes in `/etc/fail2ban/alertfold.header`, that only root can read, so
that it is not in the list of processes:

```
Authorization: Bearer the-token
```

And in `jail.local`, after the action that bans:

```ini
[DEFAULT]
action = %(action_)s
         alertfold
```

Each ban is a notice with severity `info`, and nobody is told when it ends.
`host` tells apart several servers that share a source. `matches` are the lines
of the log that caused it: leave it out if they should not reach your
destinations. Only `jail`, `ip` and `time` are needed.

## Beszel (`kind = "beszel"`)

In Beszel, in Settings → Notifications, add this as a webhook and press the
button to test it:

```
generic://alerts.example.com/api/v1/events?template=json&@Authorization=Bearer the-token
```

Without TLS, add `&disabletls=yes`. If Alertfold has a private address, only an
administrator of Beszel can send there.

| Beszel says | Nature | Severity |
|---|---|---|
| A system is down | `outage` | `critical` |
| CPU, memory, disk, battery and the like, containers, services and network | `degradation` | `warning` |
| A certificate expires soon, or has expired | `task` | `warning`, `critical` |
| A disk (SMART) or a storage pool is failing | `degradation` | `warning`, `critical` |

Beszel does not tell when a disk or a storage pool is well again, so those are
notices. The others end when Beszel says so, and it does not always: not during
its quiet hours, nor if the system or the alert is paused or deleted. Use the
silences of Alertfold instead of the quiet hours of Beszel, or the alert stays
open.

Beszel only sends text, so this reads the titles of its version 0.21. One that it
does not know arrives as a notice.

## Healthchecks (`kind = "healthchecks"`)

In Healthchecks, in Integrations, add a webhook. It has two halves, for when a
check goes down and for when it is up again. Fill in both with the same:

- **Method and URL:** `POST https://alerts.example.com/api/v1/events`
- **Request body:**

  ```
  {
    "status": "$STATUS",
    "exit_status": "$EXITSTATUS",
    "check": $JSON
  }
  ```

- **Request headers:** `Authorization: Bearer the-token`

If Alertfold has a private address, Healthchecks needs
`INTEGRATIONS_ALLOW_PRIVATE_IPS=True`.

Each check that is down is a `task` with severity `warning`, which ends when it
is up. The title says that it failed if the job sent its exit status, and
otherwise only that it is down, because Healthchecks does not say why.

The address to ping a check is a secret: whoever has it can say that the job ran.
Healthchecks sends it, and Alertfold keeps the identifier in its database, but
neither is ever in a message or in the page. The link goes to the first page of
Healthchecks for the same reason.

## GitHub (`kind = "github"`)

In a repository, in Settings → Webhooks, add one:

- **Payload URL:** `https://alerts.example.com/api/v1/events`. GitHub has to be
  able to reach it from the internet.
- **Content type:** `application/json`.
- **Secret:** the token of the source. GitHub signs with it what it sends, so
  several webhooks can share a source.
- **Events:** choose "Let me select individual events" and the ones of the table.
  The others are taken and ignored.

| Event | Nature | Severity |
|---|---|---|
| Dependabot alerts | `vulnerability` | `critical`, `warning` if it is high, `info` for the rest |
| Code scanning alerts | `vulnerability` | The same. If the rule is not about security, `warning` for an error and `info` for the rest |
| Secret scanning alerts | `security` | `critical`. It says what kind of secret, never which one |
| Workflow runs | `task` | `warning` |

They end when GitHub says that they are fixed or closed, and a workflow when it
works again. Workflows and code scanning only count in the default branch: those
of a pull request are already told there.

GitHub does not try again if Alertfold does not answer. What was lost can be sent
again from "Recent deliveries", in the settings of the webhook.

# Receiving Alertfold's webhook

A `webhook` destination gets the incident as JSON when it starts, when its
severity changes and when it ends. With a `secret`, each request has:

- `X-Alertfold-Timestamp`: seconds since 1970.
- `X-Alertfold-Signature`: `sha256=` and the HMAC-SHA256, in hexadecimal, of the
  timestamp, a dot and the body.

Compare the signature in constant time, and refuse a timestamp that is a few
minutes old. The same incident may arrive twice.

If its `resolved_at` is after its `last_seen`, nobody said that it ended: it was
closed by `stale_after_hours`.
