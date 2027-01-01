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

function mapStatus(state = "", messageText = "") {
  const text = `${state} ${messageText}`.toLowerCase();
  if (text.includes("expired")) return "expired";
  if (text.includes("failed") || text.includes("error")) return "renewal_failed";
  if (text.includes("invalid") || text.includes("mismatch")) return "invalid";
  if (text.includes("active") || text.includes("renewed") || text.includes("succeeded")) {
    return "ok";
  }
  if (text.includes("close_to_expiry") || text.includes("expir")) {
    return "expiring";
  }
  return "expiring";
}

function extractProject(resourceName = "") {
  const match = /^projects\/([^/]+)\//.exec(resourceName);
  return match ? match[1] : undefined;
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

export function normalizeGcpEvent(envelope, nowMs = Date.now()) {
  const payload = unwrapEnvelope(envelope);
  const resource = payload?.resource?.labels ?? {};
  const proto = payload?.protoPayload ?? {};
  const jsonPayload = payload?.jsonPayload ?? payload;

  // Native `certificatemanager.googleapis.com/certificates_expiry` logs provide
  // `jsonPayload.certificate` (resource name) rather than a DNS domain field.
  const certResource = jsonPayload.certificate ?? proto.resourceName ?? jsonPayload.name ?? "";
  const domain = String(
    jsonPayload.domain ??
      jsonPayload.hostname ??
      (Array.isArray(jsonPayload.domains) ? jsonPayload.domains[0] : undefined) ??
      resource.certificate_name ??
      extractCertShortName(certResource) ??
      "",
  )
    .trim()
    .toLowerCase();
  if (!domain) return [];

  const expiresAt = jsonPayload.expireTime ?? jsonPayload.expires_at ?? undefined;
  const expiresMs = expiresAt ? Date.parse(expiresAt) : NaN;
  const daysLeft =
    typeof jsonPayload.days_left === "number"
      ? jsonPayload.days_left
      : !Number.isNaN(expiresMs)
        ? Math.floor((expiresMs - nowMs) / 86_400_000)
        : undefined;

  const status = mapStatus(
    jsonPayload.state ?? jsonPayload.status ?? proto.status?.message,
    jsonPayload.message ?? payload?.textPayload ?? "",
  );
  const project =
    resource.project_id ??
    jsonPayload.project_id ??
    extractProject(certResource);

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
  if (certResource && !domain.includes(".")) {
    event.detail = `Certificate resource: ${certResource}`;
  }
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
  if (normalized.length === 0) {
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
  createHttpServer(process.env).listen(port);
}
