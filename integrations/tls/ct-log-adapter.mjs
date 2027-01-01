// Zero-dependency HTTP adapter translating Certificate Transparency (CT) webhook
// payloads (Certspotter-compatible or generic JSON) into Alertfold's normalized
// `kind = "tls"` format with `scope: "ct_log"` and `status: "unexpected_issuance"`.
//
// Run standalone: `node integrations/tls/ct-log-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL            - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN      - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC       - optional "true" to sign with X-Hub-Signature-256
//   EXPECTED_ISSUERS         - optional comma-separated allowed issuer substrings
//   WEBHOOK_SECRET           - optional shared secret verified via x-webhook-secret
//   PORT                     - optional listen port when run standalone (default 8080)

import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 1024 * 1024;

function cleanDomain(value) {
  let domain = String(value ?? "").trim().toLowerCase();
  while (domain.endsWith(".")) domain = domain.slice(0, -1);
  return domain;
}

function cleanFingerprint(value) {
  const compact = String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/[:\s]+/g, "");
  return compact || undefined;
}

function isExpectedIssuer(issuer, expectedIssuers) {
  if (!issuer || !expectedIssuers?.length) return false;
  const lower = issuer.toLowerCase();
  return expectedIssuers.some((entry) => lower.includes(entry.toLowerCase()));
}

function secretsMatch(provided, expected) {
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

export function normalizeCtLogEvent(payload, options = {}) {
  const provider = String(payload?.provider ?? options.provider ?? "certspotter")
    .trim()
    .toLowerCase();
  const issuer =
    typeof payload?.issuer === "string"
      ? payload.issuer.trim()
      : payload?.issuer?.name
        ? String(payload.issuer.name).trim()
        : undefined;

  if (isExpectedIssuer(issuer, options.expectedIssuers)) {
    return [];
  }

  const rawNames = [];
  if (Array.isArray(payload?.dns_names)) rawNames.push(...payload.dns_names);
  if (Array.isArray(payload?.domains)) rawNames.push(...payload.domains);
  if (payload?.domain) rawNames.push(payload.domain);

  const uniqueDomains = Array.from(new Set(rawNames.map(cleanDomain).filter(Boolean)));
  if (uniqueDomains.length === 0) return [];

  const expiresAt = payload?.not_after ?? payload?.expires_at ?? undefined;
  const fingerprint = cleanFingerprint(payload?.cert_sha256 ?? payload?.fingerprint);
  const zone = payload?.account_or_zone ?? payload?.zone ?? undefined;

  return uniqueDomains.map((domain) => {
    const event = {
      scope: "ct_log",
      provider,
      domain,
      port: 443,
      status: "unexpected_issuance",
    };
    if (zone) event.account_or_zone = String(zone);
    if (expiresAt) event.expires_at = String(expiresAt);
    if (issuer) event.issuer = issuer;
    if (fingerprint) event.fingerprint = fingerprint;
    return event;
  });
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

export async function handleCtWebhook(payload, env = process.env) {
  const expectedIssuers = (env.EXPECTED_ISSUERS ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  const normalized = normalizeCtLogEvent(payload, { expectedIssuers });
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
      const result = await handleCtWebhook(payload, env);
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
