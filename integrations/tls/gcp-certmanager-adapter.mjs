// Zero-dependency HTTP adapter translating GCP Certificate Manager Eventarc /
// Log Sink payloads (raw LogEntry, Eventarc event, or Pub/Sub push envelope) into
// Alertfold's normalized `kind = "tls"` format.
//
// Run standalone: `node integrations/tls/gcp-certmanager-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE    - optional name of that entry, to send to its own path
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   WEBHOOK_SECRET      - optional shared secret verified via x-webhook-secret
//   PORT                - optional listen port when run standalone (default 8080)

import { createAdapterServer, postToAlertfold, serveIfMain } from "./shared.mjs";

function unwrapEnvelope(envelope) {
  const raw = envelope?.message?.data;
  if (typeof raw === "string") {
    return JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
  }
  // A CloudEvent in structured mode has the Pub/Sub message inside `data`.
  if (typeof envelope?.data?.message?.data === "string") return unwrapEnvelope(envelope.data);
  // Eventarc HTTP envelopes wrap the LogEntry inside `data`.
  if (envelope?.data && (envelope.data.jsonPayload || envelope.data.protoPayload || envelope.data.resource)) {
    return envelope.data;
  }
  return envelope;
}

// `certificates_expiry` logs only have the first two. The others are for what you send yourself.
const STATUS_BY_STATE = {
  CLOSE_TO_EXPIRY: "expiring",
  EXPIRED: "expired",
  FAILED: "renewal_failed",
  ACTIVE: "ok",
};

function extractProject(resourceName = "") {
  const match = /^projects\/([^/]+)\//.exec(resourceName);
  return match ? match[1] : undefined;
}

// Names are only unique inside of a location.
function extractLocation(resourceName = "") {
  const match = /\/locations\/([^/]+)\//.exec(resourceName);
  return match && match[1] !== "global" ? match[1] : undefined;
}

function extractCertShortName(resourceName = "") {
  const match = /\/certificates\/([^/]+)$/.exec(String(resourceName).trim());
  return match ? match[1] : undefined;
}

function readEntry(envelope) {
  const payload = unwrapEnvelope(envelope);
  const jsonPayload = payload?.jsonPayload ?? payload ?? {};
  const state = String(jsonPayload.state ?? jsonPayload.status ?? "").toUpperCase();
  return { payload, jsonPayload, status: STATUS_BY_STATE[state] };
}

/** One event for each certificate: a log entry has those that expire at about the same time. */
export function normalizeGcpEvent(envelope, nowMs = Date.now()) {
  const { payload, jsonPayload, status } = readEntry(envelope);
  // Any other log entry, such as the audit ones, says nothing about the expiry.
  if (!status) return [];

  const labels = payload?.resource?.labels ?? {};
  // See the message CertificatesExpiry in the logs.proto of Certificate Manager.
  const resources = Array.isArray(jsonPayload.certificates)
    ? jsonPayload.certificates
    : [jsonPayload.certificate ?? ""];
  const named =
    jsonPayload.domain ??
    jsonPayload.hostname ??
    (Array.isArray(jsonPayload.domains) ? jsonPayload.domains[0] : undefined);

  const expiresAt = jsonPayload.expireTime ?? jsonPayload.expire_time ?? jsonPayload.expires_at;
  const expiresMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const daysLeft =
    typeof jsonPayload.days_left === "number"
      ? jsonPayload.days_left
      : !Number.isNaN(expiresMs)
        ? Math.floor((expiresMs - nowMs) / 86_400_000)
        : undefined;

  const events = [];
  for (const entry of resources) {
    const resource = String(entry ?? "");
    const domain = String(
      named ?? extractCertShortName(resource) ?? labels.certificate_name ?? resource,
    )
      .trim()
      .toLowerCase();
    if (!domain) continue;

    const event = {
      scope: "managed_kms",
      provider: "gcp-cert-manager",
      domain,
      port: 443,
      status,
    };
    const project = labels.project_id ?? jsonPayload.project_id ?? extractProject(resource);
    const zone = [project, extractLocation(resource)].filter(Boolean).join("/");
    if (zone) event.account_or_zone = zone;
    if (expiresAt) event.expires_at = String(expiresAt);
    if (typeof daysLeft === "number") event.days_left = daysLeft;
    if (jsonPayload.issuer) event.issuer = String(jsonPayload.issuer);
    if (resource && !domain.includes(".")) {
      event.detail = `Certificate resource: ${resource}`;
    }
    events.push(event);
  }
  return events;
}

export async function handleGcpPush(envelope, env = process.env) {
  const normalized = normalizeGcpEvent(envelope);
  // Only for the entries of interest: Pub/Sub sends again what gets an error.
  if (normalized.length === 0 && readEntry(envelope).status) {
    return { status: 422, body: { error: "missing domain or certificate identifier" } };
  }
  for (const item of normalized) {
    await postToAlertfold(env, item);
  }
  return { status: 202, body: { forwarded: normalized.length } };
}

export function createHttpServer(env = process.env) {
  return createAdapterServer(handleGcpPush, env);
}

serveIfMain(import.meta.url, createHttpServer);
