// Zero-dependency HTTP adapter translating Azure Key Vault Event Grid notifications
// into Alertfold's normalized `kind = "tls"` format.
//
// Run standalone: `node integrations/tls/azure-keyvault-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   CERT_DOMAIN_MAP     - optional JSON map {"kv-cert-name": "app.example.com"}
//   WEBHOOK_SECRET      - optional shared secret verified via x-webhook-secret
//   PORT                - optional listen port when run standalone (default 8080)

import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 1024 * 1024;

function unixSecondsToIso(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined;
  return new Date(value * 1000).toISOString();
}

function mapStatus(eventType = "") {
  switch (eventType) {
    case "Microsoft.KeyVault.CertificateNearExpiry":
      return "expiring";
    case "Microsoft.KeyVault.CertificateExpired":
      return "expired";
    case "Microsoft.KeyVault.CertificateNewVersionCreated":
      return "ok";
    default:
      return null;
  }
}

function extractVaultName(item, data) {
  if (data.vaultName ?? data.VaultName) {
    return String(data.vaultName ?? data.VaultName);
  }
  const topic = String(item?.topic ?? "");
  const topicMatch = /\/vaults\/([^/]+)/i.exec(topic);
  if (topicMatch) return topicMatch[1];
  const id = String(data.id ?? data.Id ?? "");
  const idMatch = /^https:\/\/([^.]+)\.vault\./i.exec(id);
  return idMatch ? idMatch[1] : undefined;
}

function parseDomainMap(raw) {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function secretsMatch(provided, expected) {
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

export function normalizeEventGridBatch(events, nowMs = Date.now(), domainMap = {}) {
  const list = Array.isArray(events) ? events : [events];
  const validation = list.find(
    (item) => item?.eventType === "Microsoft.EventGrid.SubscriptionValidationEvent",
  );
  if (validation?.data?.validationCode) {
    return {
      validationResponse: validation.data.validationCode,
      normalized: [],
    };
  }

  const normalized = [];
  for (const item of list) {
    const status = mapStatus(item?.eventType);
    if (!status) continue;
    const data = item?.data ?? {};
    const certName = String(data.objectName ?? data.ObjectName ?? item?.subject ?? "")
      .trim()
      .toLowerCase();
    if (!certName) continue;

    // Azure Key Vault Event Grid does not include the X.509 SAN/hostname.
    // Operators can map certificate object names to hostnames via CERT_DOMAIN_MAP.
    const mapped = domainMap[certName] ?? domainMap[String(data.objectName ?? data.ObjectName ?? "")];
    const domain = String(mapped ?? certName).trim().toLowerCase();

    const exp = typeof data.exp === "number" ? data.exp : data.EXP;
    const expiresAt = typeof exp === "number" ? unixSecondsToIso(exp) : data.expires_at ?? undefined;
    const daysLeft =
      typeof exp === "number" ? Math.floor((exp * 1000 - nowMs) / 86_400_000) : undefined;

    const event = {
      scope: "managed_kms",
      provider: "azure-keyvault",
      domain,
      port: 443,
      status,
    };
    const vaultName = extractVaultName(item, data);
    if (vaultName) event.account_or_zone = vaultName;
    if (expiresAt) event.expires_at = expiresAt;
    if (typeof daysLeft === "number") event.days_left = daysLeft;
    const version = data.version ?? (data.id ?? data.Id ? String(data.id ?? data.Id).split("/").pop() : undefined);
    if (version) event.fingerprint = String(version);
    if (!mapped && !domain.includes(".")) {
      event.detail = `Key Vault certificate object: ${certName} (set CERT_DOMAIN_MAP to map to a hostname)`;
    }
    normalized.push(event);
  }
  return { validationResponse: null, normalized };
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

export async function handleEventGridRequest(events, env = process.env) {
  const domainMap = parseDomainMap(env.CERT_DOMAIN_MAP);
  const { validationResponse, normalized } = normalizeEventGridBatch(events, Date.now(), domainMap);
  if (validationResponse) {
    return { status: 200, body: { validationResponse } };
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
      const result = await handleEventGridRequest(payload, env);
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
