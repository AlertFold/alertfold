// Zero-dependency HTTP adapter translating Azure Key Vault Event Grid notifications
// into Alertfold's normalized `kind = "tls"` format.
//
// Run standalone: `node integrations/tls/azure-keyvault-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE    - optional name of that entry, to send to its own path
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   CERT_DOMAIN_MAP     - optional JSON map {"kv-cert-name": "app.example.com"}
//   WEBHOOK_SECRET      - optional shared secret verified via x-webhook-secret
//   PORT                - optional listen port when run standalone (default 8080)

import { createAdapterServer, postToAlertfold, serveIfMain } from "./shared.mjs";

/** Milliseconds. Azure documents a number, and its example has a text with one. */
function expiryOf(data) {
  const value = data.exp ?? data.EXP;
  const isNumber = typeof value === "number" || /^\d+$/.test(String(value ?? "").trim());
  const ms = isNumber ? Number(value) * 1000 : Number.NaN;
  return Number.isNaN(new Date(ms).getTime()) ? undefined : ms;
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

/** Only what was written in the map: every object also has things such as `constructor`. */
function mappedDomain(domainMap, ...names) {
  const name = names.find((one) => Object.hasOwn(domainMap, one));
  return name === undefined ? undefined : domainMap[name];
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
    const mapped = mappedDomain(
      domainMap,
      certName,
      String(data.objectName ?? data.ObjectName ?? ""),
    );
    const domain = String(mapped ?? certName).trim().toLowerCase();

    const expiresMs = expiryOf(data);
    const expiresAt = expiresMs === undefined ? data.expires_at : new Date(expiresMs).toISOString();
    const daysLeft =
      expiresMs === undefined ? undefined : Math.floor((expiresMs - nowMs) / 86_400_000);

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

export function createHttpServer(env = process.env) {
  return createAdapterServer(handleEventGridRequest, env);
}

serveIfMain(import.meta.url, createHttpServer);
