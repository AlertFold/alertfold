// Zero-dependency adapter translating Azure Key Vault Event Grid notifications
// into Alertfold's normalized `kind = "tls"` format.
//
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256

import { createHmac } from "node:crypto";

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

export function normalizeEventGridBatch(events, nowMs = Date.now()) {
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
    const domain = String(data.ObjectName ?? item?.subject ?? "")
      .trim()
      .toLowerCase();
    if (!domain) continue;

    const expiresAt =
      typeof data.EXP === "number" ? unixSecondsToIso(data.EXP) : data.expires_at ?? undefined;
    const daysLeft =
      typeof data.EXP === "number"
        ? Math.floor((data.EXP * 1000 - nowMs) / 86_400_000)
        : undefined;

    const event = {
      scope: "managed_kms",
      provider: "azure-keyvault",
      domain,
      port: 443,
      status,
    };
    if (data.VaultName) event.account_or_zone = String(data.VaultName);
    if (expiresAt) event.expires_at = expiresAt;
    if (typeof daysLeft === "number") event.days_left = daysLeft;
    if (data.Id) event.fingerprint = String(data.Id).split("/").pop();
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
  const { validationResponse, normalized } = normalizeEventGridBatch(events);
  if (validationResponse) {
    return { status: 200, body: { validationResponse } };
  }
  for (const item of normalized) {
    await postToAlertfold(env, item);
  }
  return { status: 202, body: { forwarded: normalized.length } };
}
