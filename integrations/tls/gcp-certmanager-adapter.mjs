// Zero-dependency HTTP adapter translating GCP Certificate Manager Eventarc /
// Log Sink payloads (raw LogEntry, Eventarc event, or Pub/Sub push envelope) into
// Alertfold's normalized `kind = "tls"` format.
//
// Run standalone: `node integrations/tls/gcp-certmanager-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   WEBHOOK_SECRET      - optional shared secret verified via x-webhook-secret
//   PORT                - optional listen port when run standalone (default 8080)

import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 1024 * 1024;

function unwrapEnvelope(envelope) {
  const raw = envelope?.message?.data;
  if (typeof raw === "string") {
    return JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
  }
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

function secretsMatch(provided, expected) {
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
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
  const expiresMs = expiresAt ? Date.parse(expiresAt) : NaN;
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
  // Only for the entries of interest: Pub/Sub sends again what gets an error.
  if (normalized.length === 0 && readEntry(envelope).status) {
    return { status: 422, body: { error: "missing domain or certificate identifier" } };
  }
  for (const item of normalized) {
    await postToAlertfold(env, item);
  }
  return { status: 202, body: { forwarded: normalized.length } };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

export function createHttpServer(env = process.env) {
  return createServer(async (req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "method not allowed" }));
      return;
    }
    if (env.WEBHOOK_SECRET && !secretsMatch(req.headers["x-webhook-secret"] ?? "", env.WEBHOOK_SECRET)) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    try {
      const payload = await readJsonBody(req);
      const result = await handleGcpPush(payload, env);
      res.writeHead(result.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(result.body));
    } catch (error) {
      const status = error?.status ?? 500;
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: error?.message ?? "internal error" }));
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8080);
  if (!process.env.WEBHOOK_SECRET) {
    console.warn("WEBHOOK_SECRET is not set: anyone who reaches this port can open and close alerts");
  }
  createHttpServer(process.env).listen(port);
}
