// Zero-dependency AWS Lambda handler transforming EventBridge ACM events into
// Alertfold's normalized `kind = "tls"` format.
//
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256

import { createHmac } from "node:crypto";

export function normalizeAcmEvent(event) {
  const detail = event?.detail ?? {};
  const detailType = String(event?.["detail-type"] ?? "");
  const account = event?.account ? String(event.account) : undefined;
  const region = event?.region ? String(event.region) : undefined;
  const domain = String(detail.CommonName ?? detail.DomainName ?? "")
    .trim()
    .toLowerCase();
  if (!domain) return [];

  const lowerType = detailType.toLowerCase();
  let status = "expiring";
  if (lowerType.includes("expired") || (typeof detail.DaysToExpiry === "number" && detail.DaysToExpiry < 0)) {
    status = "expired";
  } else if (lowerType.includes("action required") || lowerType.includes("failed")) {
    status = "renewal_failed";
  } else if (detail.Status === "ISSUED" && !lowerType.includes("expiration")) {
    status = "ok";
  }

  const normalized = {
    scope: "managed_kms",
    provider: "aws-acm",
    domain,
    port: 443,
    status,
  };

  if (account || region) {
    normalized.account_or_zone = [account, region].filter(Boolean).join("/");
  }
  if (typeof detail.DaysToExpiry === "number") {
    normalized.days_left = detail.DaysToExpiry;
  }
  if (detail.NotAfter) {
    normalized.expires_at = String(detail.NotAfter);
  }
  if (detail.Issuer) {
    normalized.issuer = String(detail.Issuer);
  }
  return [normalized];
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

export async function handler(event) {
  const normalized = normalizeAcmEvent(event);
  for (const item of normalized) {
    await postToAlertfold(process.env, item);
  }
  return { forwarded: normalized.length };
}
