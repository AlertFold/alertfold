// Zero-dependency adapter translating GCP Certificate Manager Eventarc / Log
// Sink payloads (delivered directly or wrapped in Pub/Sub push envelopes) into
// Alertfold's normalized `kind = "tls"` format.
//
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256

import { createHmac } from "node:crypto";

function decodePubSub(envelope) {
  const raw = envelope?.message?.data;
  if (typeof raw !== "string") return envelope;
  return JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
}

function mapStatus(state = "", messageText = "") {
  const text = `${state} ${messageText}`.toLowerCase();
  if (text.includes("expired")) return "expired";
  if (text.includes("failed") || text.includes("error")) return "renewal_failed";
  if (text.includes("invalid") || text.includes("mismatch")) return "invalid";
  if (text.includes("active") || text.includes("renewed") || text.includes("succeeded")) {
    return "ok";
  }
  return "expiring";
}

function extractProject(resourceName = "") {
  const match = /^projects\/([^/]+)\//.exec(resourceName);
  return match ? match[1] : undefined;
}

export function normalizeGcpEvent(envelope, nowMs = Date.now()) {
  const payload = decodePubSub(envelope);
  const resource = payload?.resource?.labels ?? {};
  const proto = payload?.protoPayload ?? {};
  const jsonPayload = payload?.jsonPayload ?? payload;

  const domain = String(
    jsonPayload.domain ??
      jsonPayload.hostname ??
      (Array.isArray(jsonPayload.domains) ? jsonPayload.domains[0] : "") ??
      resource.certificate_name ??
      "",
  )
    .trim()
    .toLowerCase();
  if (!domain) return [];

  const expiresAt = jsonPayload.expireTime ?? jsonPayload.expires_at ?? undefined;
  const daysLeft =
    typeof jsonPayload.days_left === "number"
      ? jsonPayload.days_left
      : expiresAt && !Number.isNaN(Date.parse(expiresAt))
        ? Math.floor((Date.parse(expiresAt) - nowMs) / 86_400_000)
        : undefined;

  const status = mapStatus(
    jsonPayload.state ?? jsonPayload.status ?? proto.status?.message,
    payload?.textPayload ?? "",
  );
  const project =
    resource.project_id ??
    jsonPayload.project_id ??
    extractProject(proto.resourceName ?? jsonPayload.name);

  const event = {
    scope: "managed_kms",
    provider: "gcp-cert-manager",
    domain,
    port: 443,
    status,
  };
  if (project) event.account_or_zone = String(project);
  if (expiresAt) event.expires_at = String(expiresAt);
  if (typeof daysLeft === "number") event.days_left = daysLeft;
  if (jsonPayload.issuer) event.issuer = String(jsonPayload.issuer);
  return [event];
}

async function postToAlertfold(env, payload) {
  const body = JSON.stringify(payload);
  const headers = { "Content-Type": "application/json" };
  if (env.ALERTFOLD_USE_HMAC === "true") {
    const digest = createHmac("sha256", env.ALERTFOLD_TLS_TOKEN).update(body).digest("hex");
    headers["X-Hub-Signature-256"] = `sha256=${digest}`;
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

export async function handleGcpPush(envelope, env = process.env) {
  const normalized = normalizeGcpEvent(envelope);
  for (const item of normalized) {
    await postToAlertfold(env, item);
  }
  return { forwarded: normalized.length };
}
