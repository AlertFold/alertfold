# Deployment

Alertfold serves plain HTTP. Put it behind a reverse proxy with TLS before exposing it.

## Securing the web interface

Anyone with access to the web interface can read every alert, silence it and send test
messages. Choose at least one of these methods to protect it:

| Method | Setup | Recommended for |
|---|---|---|
| **Single sign-on** | Forward authentication in your reverse proxy: Traefik [`ForwardAuth`](https://doc.traefik.io/traefik/middlewares/http/forwardauth/), Caddy [`forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth) or nginx [`auth_request`](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html), with an identity provider such as [authentik](https://docs.goauthentik.io/add-secure-apps/providers/proxy/), [Authelia](https://www.authelia.com/integration/proxies/introduction/) or [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/) | Teams. Each person has their own account, with two-factor authentication if the provider supports it |
| **HTTP Basic authentication** | Set `password` in `[web]`. Use a long random password, such as one generated with `openssl rand -hex 32`, and only over HTTPS. Alertfold doesn't start if it has fewer than 16 characters | One person or a small team |
| **VPN** | Don't expose Alertfold to the internet. Reach it through WireGuard, Tailscale or similar | Private networks |
| **IP allowlist** | Restrict access by address in the reverse proxy, for example with Traefik's [`IPAllowList`](https://doc.traefik.io/traefik/middlewares/http/ipallowlist/) | An extra layer when you have a fixed address |

If you use forward authentication:

- Exclude `/api/v1/events`, everything under `/api/v1/sources/` (if you use per-source paths),
  `/healthz`, `/healthz/deliveries` and `/telegram/`, because tools can't sign in. The
  events APIs and the Telegram webhook have their own authentication. To accept
  only per-source paths, set [`per_source_only = true`](sources.md), in versions newer than
  0.0.4. It also applies to what doesn't go through the proxy.
- Protect every other path, including `/playground` and what is under it.
- Make sure Alertfold can only be reached through the proxy. Otherwise, other containers
  on the same network could bypass the login. If you can't guarantee this, set a
  `password` as well.
- To show who acknowledged an alert, set `user_header` in `[web]` to the header that
  contains the username, such as `Remote-User` for Authelia or `X-authentik-username` for
  authentik. The proxy must overwrite this header if a client sends it. If it isn't set,
  actions are attributed to `username`, or to "Somebody" if there is no password.

## Securing the Telegram webhook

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

## Upgrading

Stop the old version and start the new one. If the new version changes the database,
Alertfold updates it on startup, before it receives or sends anything. You can skip
versions.

### From 0.0.3 or earlier

- **Templates:** if you have your own for Telegram, run `alertfold check` with the new version first.
  Some functions and filters [aren't available](templates.md#errors) any more, and Alertfold doesn't
  start with a template that uses them.
- **Blocked attacks:** a destination with `grouping` gets one message a day about what CrowdSec and
  fail2ban block, instead of one for each attack. With `preset = "quiet"` it only gets an alert if
  there are many more than usual. To hear of each one, set [`attacks = "each"`](grouping.md#attacks).
- **Restricted sources:** if you take a destination out of `allowed_destinations`, it hears nothing
  more of the alerts of that source, not even of those that were open.
- **Scripts:** what `/api/v1/crowdsec` answered is now in `/api/v1/attacks`, together with the bans of
  fail2ban.

### From 0.0.2 or earlier

Alertfold doesn't start if a secret is too short: 32 characters for the token
of a source and the `secret` of a webhook, and 16 for the web `password`. Before you
upgrade, replace the short ones in Alertfold and in the tools that use them. If you
forget one, the error says which, and the database isn't touched.

### The copy of the database

Before updating, Alertfold saves a copy next to the database, named after the version of
its schema, such as `alertfold.db.schema-5`. There must be enough free space for it. If
the copy or the update fails, Alertfold reports the error and doesn't start, and the
database stays as it was.

### Going back

An older version can't open an updated database. To go back:

1. Stop Alertfold.
2. Move `alertfold.db` to another folder, together with `alertfold.db-wal` and
   `alertfold.db-shm` if they exist. Don't rename or delete them: the last changes may
   only be in those files.
3. Copy `alertfold.db.schema-5` to `alertfold.db`. Keep the original.
4. Start the older version, and check that your alerts are there.

Keep both databases until you have checked it. The older version won't have anything that
happened after the upgrade, but the database that you moved does. If the older version
doesn't start, put those files back and start the newer one.

Alertfold never deletes the copies, so delete them when you no longer need them.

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
