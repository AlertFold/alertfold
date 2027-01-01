// Zero-dependency Cloudflare Worker forwarding SSL/TLS and custom hostname
// notification webhooks to Alertfold's `kind = "tls"` source.
//
// Bindings / environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   WEBHOOK_SECRET      - REQUIRED shared secret verified via cf-webhook-auth

function parseDaysLeft(expiresAt, nowMs = Date.now()) {
  if (!expiresAt) return undefined;
  const ts = Date.parse(expiresAt);
  if (Number.isNaN(ts)) return undefined;
  return Math.floor((ts - nowMs) / 86_400_000);
}

function classifyEvent(eventType = "", text = "", daysLeft, expiresAt, nowMs) {
  const type = String(eventType).toLowerCase();
  const body = String(text).toLowerCase();
  const expiresMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const isAlreadyExpired =
    (!Number.isNaN(expiresMs) && expiresMs <= nowMs) ||
    (typeof daysLeft === "number" && daysLeft < 0);

  // Event type always takes precedence over object state (`data.ssl.status` is often
  // "active" during an expiration warning and "inactive" during validation failures).
  if (type.includes("expired")) return "expired";
  if (
    type.includes("failed") ||
    type.includes("error") ||
    type.includes("validation.failed") ||
    type.includes("renewal.failed")
  ) {
    return "renewal_failed";
  }
  if (type.includes("invalid") || type.includes("mismatch")) return "invalid";
  if (
    type.includes("upcoming") ||
    type.includes("expir") ||
    type.includes("approaching")
  ) {
    return isAlreadyExpired ? "expired" : "expiring";
  }
  if (
    type.includes("validation.succeeded") ||
    type.includes("issuance.succeeded") ||
    type.includes("deployment.succeeded") ||
    type.includes("renewal.succeeded") ||
    type.includes("deployed") ||
    type.includes("renewed") ||
    type.includes("issued")
  ) {
    return "ok";
  }

  // Fallback for generic/legacy text-only payloads when eventType is absent.
  if (body.includes("expired") || isAlreadyExpired) return "expired";
  if (body.includes("failed") || body.includes("error")) return "renewal_failed";
  if (body.includes("invalid") || body.includes("mismatch")) return "invalid";
  if (body.includes("expir") || body.includes("renewal")) return "expiring";

  return null;
}

export function normalizeCloudflareEvent(payload, nowMs = Date.now()) {
  const data = payload?.data ?? {};
  const ssl = data.ssl ?? {};
  const metaEvent = payload?.metadata?.event ?? {};
  const eventType = metaEvent.type ?? payload?.alert_type ?? payload?.type ?? "";
  const text = payload?.text ?? payload?.message ?? "";
  const domain = String(
    data.hostname ?? data.domain ?? data.common_name ?? data.zone_name ?? payload?.hostname ?? "",
  )
    .trim()
    .toLowerCase();
  if (!domain) return [];

  const expiresAt = data.expires_on ?? data.expires_at ?? data.not_after ?? ssl.expires_on ?? undefined;
  const daysLeft =
    typeof data.days_left === "number" ? data.days_left : parseDaysLeft(expiresAt, nowMs);
  const status = classifyEvent(eventType, text, daysLeft, expiresAt, nowMs);
  if (!status) return [];

  const event = {
    scope: "managed_edge",
    provider: "cloudflare",
    domain,
    port: 443,
    status,
  };

  const zone =
    payload?.metadata?.zone?.id ??
    data.zone_id ??
    data.zone_name ??
    payload?.metadata?.account?.id ??
    payload?.account_id;
  if (zone) event.account_or_zone = String(zone);
  if (expiresAt) event.expires_at = String(expiresAt);
  if (typeof daysLeft === "number") event.days_left = daysLeft;
  const issuer = data.certificate_authority ?? data.issuer ?? ssl.certificate_authority;
  if (issuer) event.issuer = String(issuer);
  const fingerprint = data.fingerprint ?? ssl.id;
  if (fingerprint) event.fingerprint = String(fingerprint);

  return [event];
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
  const body = JSON.stringify(event);
  const headers = { "Content-Type": "application/json" };
  if (env.ALERTFOLD_USE_HMAC === "true") {
    headers["X-Hub-Signature-256"] = `sha256=${await hmacSha256Hex(env.ALERTFOLD_TLS_TOKEN, body)}`;
  } else {
    headers.Authorization = `Bearer ${env.ALERTFOLD_TLS_TOKEN}`;
  }
  let base = env.ALERTFOLD_URL;
  while (base.endsWith("/")) base = base.slice(0, -1);
  const url = `${base}/api/v1/events`;
  const response = await fetch(url, { method: "POST", headers, body });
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
    const payload = await request.json();
    const events = normalizeCloudflareEvent(payload);
    for (const event of events) {
      await postToAlertfold(env, event);
    }
    return new Response("accepted", { status: 202 });
  },
};
