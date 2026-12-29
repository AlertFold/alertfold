# Web interface

The dashboard shows open alerts, a timeline of recent ones and the health of your sources
and destinations. You can acknowledge or silence an open alert there or on its own page. In
a list of alerts, press `J` and `K` to go to the next and the previous one.

The theme and the language follow your browser. To use others, press the buttons at the end
of the bar, which is at the side on wide screens and at the top on the rest: your browser
remembers them.

The list at `/alerts` can be filtered by status, category, severity and source. Filters
are kept in the URL, so you can bookmark a view such as `/alerts?nature=security`.

The page of an alert also lists the [related ones](sources.md#related-alerts), whichever tool
sent them.

## Websites

If a source has a [`[sources.read]`](sources.md#reading-its-checks) section, the page at
`/websites` shows how each website is, also while nothing is wrong:

- **Uptime**: how much of the time the website answered to somebody. If it fails from one
  place and works from another, it counts as up. It is counted in minutes, so a failure of a
  few seconds may only show in the failed checks. Periods without checks are left out.
- **Response time** from each place, and the share of its checks that went well.
- **Certificate**: how many days it has left.

Those that are down, or that only some places reach, come first. The page of each website
adds its alerts, its latest failed checks and what is checked. It also warns
you when the checks of every place have failed for 15 minutes and no alert about it is open,
which usually means that Gatus isn't sending them. If the checks stop, the website is shown as
not checked lately instead.

Each check is kept for two days, or up to four if there are few of them, and then the totals
of each hour for as long as `retention_days` says. To change when a certificate is shown as a
problem, or to hide the page and stop reading:

```toml
[web.pages]
certificate_warning = "30d" # 14d by default
websites = false
```

## Attacks

If you have a source of kind `crowdsec` or `fail2ban`, the page at `/attacks` shows who
attacks, how and what was done about it. Each attack and each address says which source saw
it. With both of them:

- The attacks of an address are together, whichever tool saw them. If both saw the same
  attack, it counts twice.
- fail2ban doesn't say where an address is from. If CrowdSec has seen it too, its country and
  network are used.
- **Worth a look** lists the addresses that both tools caught, and those that fail2ban banned
  on one server after another.
- CrowdSec blocks on all its servers, and fail2ban only on its own. If only fail2ban blocks an
  address, the page says on which servers.

On the map, each country is redder the more attacks came from it in the days that you chose.
The lights are where the newest ones came from, whatever the days: those of the last 24 hours,
or of the last 12, 6, 3 or 1 if there are more than 300. The text below the map says which.
CrowdSec gives the coordinates of an address if it has the `crowdsecurity/geoip-enrich` parser,
and Alertfold keeps them to a tenth of a degree. Without them, the light is in the middle of the
country.

A block is shown until it is due to end: Alertfold doesn't know if somebody removes it
before. If a ban of fail2ban came without `bantime`, the page says that how long it lasts is
unknown.

Blocks are known from the alerts, which are deleted after `retention_days`. A ban that lasts
longer than that, such as one for good, is no longer shown after it, although fail2ban still
applies it.

## Software

If you have a source of kind `trivy`, `github`, `diun` or `watchtower`, the page at
`/software` joins what they say about each image and repository:

- **To do**: open vulnerabilities with a fix, failed updates and workflows, exposed secrets,
  and new versions. Something can be done about these.
- **Vulnerabilities in several places**: those that are open in more than one image or
  repository.
- **Without a fix yet**: images and repositories with nothing to do but wait.
- **Latest updates made**, as Watchtower reports them.

A new version that Diun reports stays there for 30 days, or until Watchtower says that it was
installed in one server. One that Watchtower reports leaves 8 days after it stops repeating it,
such as when you update by hand. Only Watchtower says where an image runs. When Trivy knows which repository an image is built
from, each one shows the other. These alerts are also in the general lists.

## Linking messages to alerts

Set `url` in `[web]` to the public address of Alertfold, and every message will include a
link to its alert:

```toml
[web]
url = "https://alerts.example.com"
```

## Playground

Use `/playground` to preview the message template of any destination as you write it and
to send a test message.

- Edit the template in the **Visual** or **Code** tab. Some templates, such as those with
  conditional HTML tags, can only be edited as code.
- Under **Values**, pick a sample or a real alert and change its fields to see how the
  message handles long titles or missing values. This doesn't modify the alert.
- The playground doesn't save anything. When you are done, copy the result from the
  **Configuration** tab into `alertfold.toml`.
