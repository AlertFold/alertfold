// Zero-dependency Cloudflare Worker forwarding SSL/TLS and custom hostname
// notification webhooks to Alertfold's `kind = "tls"` source.
//
// Bindings / environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   WEBHOOK_SECRET      - optional shared secret verified via cf-webhook-auth

function parseDaysLeft(expiresAt, nowMs = Date.now()) {
  if (!expiresAt) return undefined;
  const ts = Date.parse(expiresAt);
  if (Number.isNaN(ts)) return undefined;
  return Math.floor((ts - nowMs) / 86_400_000);
}

function classifyStatus(alertType = "", text = "", daysLeft) {
  const combined = `${alertType} ${text}`.toLowerCase();
  if (combined.includes("expired")) return "expired";
  if (combined.includes("failed") || combined.includes("error") || combined.includes("validation")) {
    return "renewal_failed";
  }
  if (combined.includes("invalid") || combined.includes("mismatch")) return "invalid";
  if (
    combined.includes("deployed") ||
    combined.includes("active") ||
    combined.includes("renewed") ||
    combined.includes("issued") ||
    combined.includes("ok")
  ) {
    return "ok";
  }
  if (typeof daysLeft === "number" && daysLeft < 0) return "expired";
  return "expiring";
}

export function normalizeCloudflareEvent(payload, nowMs = Date.now()) {
  const data = payload?.data ?? {};
  const alertType = payload?.alert_type ?? payload?.type ?? "";
  const text = payload?.text ?? payload?.message ?? "";
  const domain = String(
    data.hostname ?? data.domain ?? data.common_name ?? data.zone_name ?? payload?.hostname ?? "",
  )
    .trim()
    .toLowerCase();
  if (!domain) return [];

  const expiresAt = data.expires_on ?? data.expires_at ?? data.not_after ?? undefined;
  const daysLeft =
    typeof data.days_left === "number" ? data.days_left : parseDaysLeft(expiresAt, nowMs);
  const status = data.status
    ? classifyStatus(String(data.status), text, daysLeft)
    : classifyStatus(alertType, text, daysLeft);

  const event = {
    scope: "managed_edge",
    provider: "cloudflare",
    domain,
    port: 443,
    status,
  };

  const zone = data.zone_id ?? data.zone_name ?? payload?.account_id;
  if (zone) event.account_or_zone = String(zone);
  if (expiresAt) event.expires_at = String(expiresAt);
  if (typeof daysLeft === "number") event.days_left = daysLeft;
  if (data.certificate_authority ?? data.issuer) {
    event.issuer = String(data.certificate_authority ?? data.issuer);
  }
  if (data.fingerprint) event.fingerprint = String(data.fingerprint);

  return [event];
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
    if (env.WEBHOOK_SECRET && request.headers.get("cf-webhook-auth") !== env.WEBHOOK_SECRET) {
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
