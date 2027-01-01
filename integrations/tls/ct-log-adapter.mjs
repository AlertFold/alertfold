// Zero-dependency adapter translating Certificate Transparency (CT) webhook
// payloads (Certspotter-compatible or generic JSON) into Alertfold's normalized
// `kind = "tls"` format with `scope: "ct_log"` and `status: "unexpected_issuance"`.
//
// Environment variables:
//   ALERTFOLD_URL            - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN      - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC       - optional "true" to sign with X-Hub-Signature-256
//   EXPECTED_ISSUERS         - optional comma-separated allowed issuer substrings

import { createHmac } from "node:crypto";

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
  return { forwarded: normalized.length };
}
