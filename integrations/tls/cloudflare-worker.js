// Zero-dependency Cloudflare Worker forwarding SSL/TLS and custom hostname
// notification webhooks to Alertfold's `kind = "tls"` source.
//
// Bindings / environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE    - optional name of that entry, to send to its own path
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   ALERTFOLD_ALLOW_HTTP - optional "true" to send the token without encryption
//   WEBHOOK_SECRET      - REQUIRED shared secret verified via cf-webhook-auth

function parseDaysLeft(expiresAt, nowMs = Date.now()) {
  if (!expiresAt) return undefined;
  const ts = Date.parse(expiresAt);
  if (Number.isNaN(ts)) return undefined;
  return Math.floor((ts - nowMs) / 86_400_000);
}

/** What a type of event says: a status, `null` if it is to be left out, or `undefined`. */
function statusOfType(value) {
  const type = String(value ?? "").toLowerCase();
  // That an old certificate could not be deleted is not a problem of the one in use.
  if (type.includes("deletion")) return null;
  if (type.includes("expired")) return "expired";
  if (type.includes("failed") || type.includes("error")) return "renewal_failed";
  if (type.includes("invalid") || type.includes("mismatch")) return "invalid";
  if (type.includes("upcoming") || type.includes("expir") || type.includes("approaching")) {
    return "expiring";
  }
  if (type.includes("deployment.succeeded") || type.includes("deployed")) return "ok";
  // Validated, issued or renewed, but the old one is in use until it is deployed.
  if (type.includes("succeeded") || type.includes("renewed") || type.includes("issued")) {
    return null;
  }
  return undefined;
}

/** For those without a type that says it. In doubt it does not say `ok`. */
function statusOfText(value) {
  const text = String(value ?? "").toLowerCase();
  const denied = /\b(not|cannot|unable|unsuccessful\w*)\b|n't\b/.test(text);
  if (/\b(failed|failure|error)\b/.test(text)) return "renewal_failed";
  if (
    !denied &&
    /\b(succeeded|successfully|(was|been|certificate) (renewed|issued|deployed))\b/.test(text)
  ) {
    return "ok";
  }
  if (/\bexpired\b/.test(text)) return "expired";
  if (text.includes("invalid") || text.includes("mismatch")) return "invalid";
  if (text.includes("expir")) return "expiring";
  return undefined;
}

// The type goes before `data.ssl.status`, which is often "active" in a warning about the
// expiry, and "inactive" when a validation fails.
function classifyEvent(payload, data, daysLeft, expiresAt, nowMs) {
  const types = [
    payload?.metadata?.event?.type,
    data.event_type,
    payload?.alert_type,
    payload?.type,
  ];
  let status = types.map(statusOfType).find((one) => one !== undefined);
  if (status === undefined) status = statusOfText(payload?.text ?? payload?.message);
  const expiresMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const isOver = expiresMs <= nowMs || (typeof daysLeft === "number" && daysLeft < 0);
  if (isOver && (status === "expiring" || status === undefined)) return "expired";
  return status ?? null;
}

/** The names of the certificate, or its zone if it says no other. */
function domainsOf(payload, data) {
  const listed = Array.isArray(data.hostnames)
    ? data.hostnames
    : String(data.hostnames ?? "").split(/[\s,]+/);
  for (const names of [
    [data.hostname ?? data.domain ?? data.common_name],
    listed,
    [data.zone_name ?? payload?.hostname],
  ]) {
    const clean = names.map((name) => String(name ?? "").trim().toLowerCase()).filter(Boolean);
    if (clean.length > 0) return [...new Set(clean)];
  }
  return [];
}

function readNotification(payload, nowMs) {
  const data = payload?.data ?? {};
  const ssl = data.ssl ?? {};
  const expiresAt = data.expires_on ?? data.expires_at ?? data.not_after ?? ssl.expires_on;
  const daysLeft =
    [data.days_left, data.days_til_expiration].find((days) => typeof days === "number") ??
    parseDaysLeft(expiresAt, nowMs);
  const status = classifyEvent(payload, data, daysLeft, expiresAt, nowMs);
  return { data, ssl, expiresAt, daysLeft, status, domains: domainsOf(payload, data) };
}

export function normalizeCloudflareEvent(payload, nowMs = Date.now()) {
  const { data, ssl, expiresAt, daysLeft, status, domains } = readNotification(payload, nowMs);
  if (!status) return [];

  return domains.map((domain) => {
    const event = { scope: "managed_edge", provider: "cloudflare", domain, port: 443, status };
    // Not in `account_or_zone`, which is part of the key: only some notifications have the
    // zone, and what one opens has to be closed by any other.
    const zone = data.zone_name ?? payload?.metadata?.zone?.id ?? data.zone_id ?? data.zone_tag;
    if (zone) event.detail = `Zone: ${zone}`;
    if (expiresAt) event.expires_at = String(expiresAt);
    if (typeof daysLeft === "number") event.days_left = daysLeft;
    const issuer =
      data.certificate_authority ?? data.issuer ?? ssl.certificate_authority ?? ssl.issuer;
    if (issuer) event.issuer = String(issuer);
    const fingerprint = data.fingerprint ?? ssl.id ?? data.certificate_id;
    if (fingerprint) event.fingerprint = String(fingerprint);
    return event;
  });
}

async function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b))),
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < viewA.length; i += 1) {
    diff |= viewA[i] ^ viewB[i];
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, body) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(body)));
  return Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function postToAlertfold(env, event) {
  // The token is sent as it is, so it has to be encrypted unless it stays in this machine.
  const { protocol, hostname } = new URL(env.ALERTFOLD_URL);
  const isHere = /^(localhost|\[::1\]|127(\.\d+){3})$/.test(hostname);
  const signs = env.ALERTFOLD_USE_HMAC === "true";
  if (protocol !== "https:" && !isHere && !signs && env.ALERTFOLD_ALLOW_HTTP !== "true") {
    throw new Error(
      "ALERTFOLD_URL would send the token in the clear: use https://, ALERTFOLD_USE_HMAC, " +
        "or ALERTFOLD_ALLOW_HTTP in a private network",
    );
  }
  const body = JSON.stringify(event);
  const headers = { "Content-Type": "application/json" };
  if (env.ALERTFOLD_USE_HMAC === "true") {
    headers["X-Hub-Signature-256"] = `sha256=${await hmacSha256Hex(env.ALERTFOLD_TLS_TOKEN, body)}`;
  } else {
    headers.Authorization = `Bearer ${env.ALERTFOLD_TLS_TOKEN}`;
  }
  let base = env.ALERTFOLD_URL;
  while (base.endsWith("/")) base = base.slice(0, -1);
  const path = env.ALERTFOLD_SOURCE
    ? `/api/v1/sources/${encodeURIComponent(env.ALERTFOLD_SOURCE)}/events`
    : "/api/v1/events";
  const response = await fetch(`${base}${path}`, {
    method: "POST",
    headers,
    body,
    // What answers after a redirect, such as a login, is not Alertfold.
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`Alertfold returned ${response.status}`);
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    if (!env.WEBHOOK_SECRET) {
      return new Response("WEBHOOK_SECRET is not configured", { status: 500 });
    }
    const provided = request.headers.get("cf-webhook-auth") ?? "";
    if (!(await constantTimeEqual(provided, env.WEBHOOK_SECRET))) {
      return new Response("unauthorized", { status: 401 });
    }
    let payload;
    try {
      payload = await request.json();
    } catch {
      return new Response("invalid JSON", { status: 400 });
    }
    const events = normalizeCloudflareEvent(payload);
    if (events.length === 0) {
      const { status } = readNotification(payload, Date.now());
      const type =
        payload?.metadata?.event?.type ?? payload?.data?.event_type ?? payload?.alert_type;
      // For the logs of the Worker, as nobody would know of it otherwise.
      console.warn(`Not sent: ${type ?? "no type"}, ${status ? "without a domain" : "not a problem or an end"}`);
      // The test message of Cloudflare says nothing about a certificate, and has to pass.
      if (status) return new Response("missing domain", { status: 422 });
    }
    for (const event of events) {
      await postToAlertfold(env, event);
    }
    return new Response("accepted", { status: 202 });
  },
};
