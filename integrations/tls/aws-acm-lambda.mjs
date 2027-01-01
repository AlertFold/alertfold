// Zero-dependency AWS Lambda handler transforming EventBridge ACM events into
// Alertfold's normalized `kind = "tls"` format.
//
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE    - optional name of that entry, to send to its own path
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256

import { postToAlertfold } from "./shared.mjs";

/** Two certificates can have the same name. A renewal keeps the ARN, and so the ID. */
function certificateId(event) {
  const arn = (event?.resources ?? []).find((one) => String(one).includes(":certificate/"));
  return arn ? String(arn).split(":certificate/")[1] : undefined;
}

export function normalizeAcmEvent(event) {
  const detail = event?.detail ?? {};
  const detailType = String(event?.["detail-type"] ?? "");
  const account = event?.account ? String(event.account) : undefined;
  const region = event?.region ? String(event.region) : undefined;
  // The common name can be empty, as it has no room for the long ones.
  const domain = [detail.CommonName, detail.FirstSubjectAlternativeName, detail.DomainName]
    .map((name) => String(name ?? "").trim().toLowerCase())
    .find(Boolean);

  let status;
  switch (detailType) {
    case "ACM Certificate Approaching Expiration":
      status = typeof detail.DaysToExpiry === "number" && detail.DaysToExpiry < 0
        ? "expired"
        : "expiring";
      break;
    case "ACM Certificate Expired":
      status = "expired";
      break;
    case "ACM Certificate Renewal Action Required":
      status = "renewal_failed";
      break;
    case "ACM Certificate Available":
      status = "ok";
      break;
    default:
      return [];
  }
  // So that the Lambda fails, and it is seen and tried again, instead of being lost.
  if (!domain) {
    throw new Error(`${detailType} without a domain: ${event?.resources?.[0] ?? "no ARN"}`);
  }

  const normalized = {
    scope: "managed_kms",
    provider: "aws-acm",
    domain,
    port: 443,
    status,
  };

  const identity = [account, region, certificateId(event)].filter(Boolean);
  if (identity.length > 0) normalized.account_or_zone = identity.join("/");
  if (detail.RenewalStatusReason) normalized.detail = String(detail.RenewalStatusReason);
  if (typeof detail.DaysToExpiry === "number") {
    normalized.days_left = detail.DaysToExpiry;
  }
  const expiresAt = detail.CertificateExpirationDate ?? detail.NotAfter;
  if (expiresAt) {
    normalized.expires_at = String(expiresAt);
  }
  if (detail.Issuer ?? detail.CertificateType) {
    normalized.issuer = String(detail.Issuer ?? detail.CertificateType);
  }
  return [normalized];
}

export async function handler(event) {
  const normalized = normalizeAcmEvent(event);
  for (const item of normalized) {
    await postToAlertfold(process.env, item);
  }
  return { forwarded: normalized.length };
}
