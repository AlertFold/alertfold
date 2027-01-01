// Zero-dependency HTTP adapter translating Certificate Transparency (CT) webhook
// payloads (Certspotter-compatible or generic JSON) into Alertfold's normalized
// `kind = "tls"` format with `scope: "ct_log"` and `status: "unexpected_issuance"`.
//
// Run standalone: `node integrations/tls/ct-log-adapter.mjs`
// Environment variables:
//   ALERTFOLD_URL            - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN      - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE         - optional name of that entry, to send to its own path
//   ALERTFOLD_USE_HMAC       - optional "true" to sign with X-Hub-Signature-256
//   EXPECTED_ISSUERS         - optional comma-separated allowed issuer substrings
//   WEBHOOK_SECRET           - optional shared secret: the password of HTTP Basic
//                              authentication, or the header x-webhook-secret
//   PORT                     - optional listen port when run standalone (default 8080)

import { createAdapterServer, postToAlertfold, secretsMatch, serveIfMain } from "./shared.mjs";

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

function isExpectedIssuer(names, expectedIssuers) {
  if (!expectedIssuers?.length) return false;
  return names.some((name) =>
    expectedIssuers.some((entry) => name.toLowerCase().includes(entry.toLowerCase())),
  );
}

/** The secret is the password in the URL for Cert Spotter, which sends no headers of yours. */
function isAuthorized(headers, secret) {
  if (!secret) return true;
  const [scheme, encoded = ""] = String(headers.authorization ?? "").split(" ");
  if (scheme.toLowerCase() === "basic") {
    const pair = Buffer.from(encoded, "base64").toString("utf8");
    return secretsMatch(pair.slice(pair.indexOf(":") + 1), secret);
  }
  return secretsMatch(headers["x-webhook-secret"] ?? "", secret);
}

function certificateDomains(payload, certificate) {
  const names = [];
  // Cert Spotter: only the names that you monitor, and not all those of the certificate.
  if (Array.isArray(payload?.endpoints)) {
    names.push(...payload.endpoints.map((endpoint) => endpoint?.dns_name));
  }
  if (!names.some(Boolean)) {
    if (Array.isArray(certificate.dns_names)) names.push(...certificate.dns_names);
    if (Array.isArray(certificate.domains)) names.push(...certificate.domains);
    if (certificate.domain) names.push(certificate.domain);
  }
  return Array.from(new Set(names.map(cleanDomain).filter(Boolean)));
}

/** Reads the webhook of Cert Spotter, which has the certificate in `issuance`, or a flat one. */
export function normalizeCtLogEvent(payload, options = {}) {
  const certificate = payload?.issuance ?? payload ?? {};
  const provider = String(payload?.provider ?? options.provider ?? "certspotter")
    .trim()
    .toLowerCase()
    // Alertfold takes neither spaces nor colons here.
    .replace(/[\s:]+/g, "-");
  const by = certificate.issuer;
  const issuerNames = (
    typeof by === "string" ? [by] : [by?.friendly_name, by?.name, ...(by?.caa_domains ?? [])]
  )
    .filter(Boolean)
    .map((name) => String(name).trim());
  const issuer = issuerNames[0];

  if (isExpectedIssuer(issuerNames, options.expectedIssuers)) {
    return [];
  }

  const uniqueDomains = certificateDomains(payload, certificate);
  if (uniqueDomains.length === 0) return [];

  const expiresAt = certificate.not_after ?? certificate.expires_at ?? undefined;
  // The hashes can be null, and the fields of `issuance` are chosen in Cert Spotter.
  const fingerprint = cleanFingerprint(
    certificate.cert_sha256 ??
      certificate.fingerprint ??
      certificate.tbs_sha256 ??
      certificate.id ??
      payload?.id,
  );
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

export async function handleCtWebhook(payload, env = process.env) {
  const expectedIssuers = (env.EXPECTED_ISSUERS ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  const normalized = normalizeCtLogEvent(payload, { expectedIssuers });
  // Those of an expected issuer are left out on purpose, and the ones without a name are not.
  if (certificateDomains(payload, payload?.issuance ?? payload ?? {}).length === 0) {
    return { status: 422, body: { error: "missing domain" } };
  }
  if (normalized.some((event) => !event.fingerprint && !event.expires_at)) {
    return { status: 422, body: { error: "missing what tells the certificate from others" } };
  }
  for (const item of normalized) {
    await postToAlertfold(env, item);
  }
  return { status: 202, body: { forwarded: normalized.length } };
}

export function createHttpServer(env = process.env) {
  return createAdapterServer(handleCtWebhook, env, isAuthorized);
}

serveIfMain(import.meta.url, createHttpServer);
