import assert from "node:assert/strict";
import test from "node:test";

import { normalizeAcmEvent } from "./aws-acm-lambda.mjs";
import { normalizeEventGridBatch } from "./azure-keyvault-adapter.mjs";
import { normalizeCloudflareEvent } from "./cloudflare-worker.js";
import { normalizeCtLogEvent } from "./ct-log-adapter.mjs";
import { normalizeGcpEvent } from "./gcp-certmanager-adapter.mjs";

const NOW = Date.parse("2030-01-01T00:00:00Z");

test("cloudflare normalizes expiring custom hostname event", () => {
  const events = normalizeCloudflareEvent(
    {
      alert_type: "custom_hostname_certificate_expiration",
      text: "Certificate expiring soon",
      data: {
        hostname: "Shop.Example.com",
        zone_id: "zone-123",
        expires_on: "2030-01-11T00:00:00Z",
        certificate_authority: "Let's Encrypt",
      },
    },
    NOW,
  );
  assert.deepEqual(events, [
    {
      scope: "managed_edge",
      provider: "cloudflare",
      account_or_zone: "zone-123",
      domain: "shop.example.com",
      port: 443,
      status: "expiring",
      expires_at: "2030-01-11T00:00:00Z",
      days_left: 10,
      issuer: "Let's Encrypt",
    },
  ]);
});

test("aws acm normalizes approaching expiration and validation failure", () => {
  const expiring = normalizeAcmEvent({
    account: "123456789012",
    region: "eu-west-1",
    "detail-type": "ACM Certificate Approaching Expiration",
    detail: { CommonName: "API.Example.com", DaysToExpiry: 14 },
  });
  assert.deepEqual(expiring, [
    {
      scope: "managed_kms",
      provider: "aws-acm",
      account_or_zone: "123456789012/eu-west-1",
      domain: "api.example.com",
      port: 443,
      status: "expiring",
      days_left: 14,
    },
  ]);

  const failed = normalizeAcmEvent({
    account: "123456789012",
    region: "eu-west-1",
    "detail-type": "ACM Certificate Renewal Action Required",
    detail: { CommonName: "api.example.com" },
  });
  assert.equal(failed[0].status, "renewal_failed");
});

test("azure key vault handles validation handshake and expiry events", () => {
  const handshake = normalizeEventGridBatch([
    {
      eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
      data: { validationCode: "abc-123" },
    },
  ]);
  assert.equal(handshake.validationResponse, "abc-123");
  assert.deepEqual(handshake.normalized, []);

  const expSeconds = Math.floor(Date.parse("2030-01-06T00:00:00Z") / 1000);
  const nearExpiry = normalizeEventGridBatch(
    [
      {
        eventType: "Microsoft.KeyVault.CertificateNearExpiry",
        data: {
          VaultName: "prod-kv",
          ObjectName: "portal.example.com",
          EXP: expSeconds,
          Id: "https://prod-kv.vault.azure.net/certificates/portal/v1",
        },
      },
      {
        eventType: "Microsoft.KeyVault.CertificateNewVersionCreated",
        data: { VaultName: "prod-kv", ObjectName: "portal.example.com" },
      },
    ],
    NOW,
  );
  assert.equal(nearExpiry.validationResponse, null);
  assert.equal(nearExpiry.normalized.length, 2);
  assert.equal(nearExpiry.normalized[0].status, "expiring");
  assert.equal(nearExpiry.normalized[0].days_left, 5);
  assert.equal(nearExpiry.normalized[0].fingerprint, "v1");
  assert.equal(nearExpiry.normalized[1].status, "ok");
});

test("gcp cert manager decodes pub/sub envelope and maps status", () => {
  const inner = {
    resource: { labels: { project_id: "acme-prod" } },
    jsonPayload: {
      domains: ["Edge.Example.com"],
      state: "ACTIVE",
      expireTime: "2030-04-01T00:00:00Z",
    },
  };
  const envelope = {
    message: {
      data: Buffer.from(JSON.stringify(inner)).toString("base64"),
    },
  };
  const events = normalizeGcpEvent(envelope, NOW);
  assert.deepEqual(events, [
    {
      scope: "managed_kms",
      provider: "gcp-cert-manager",
      account_or_zone: "acme-prod",
      domain: "edge.example.com",
      port: 443,
      status: "ok",
      expires_at: "2030-04-01T00:00:00Z",
      days_left: 90,
    },
  ]);
});

test("ct log adapter handles wildcards, dedupes dns names, and filters expected issuers", () => {
  const events = normalizeCtLogEvent({
    dns_names: ["*.AlertFold.com.", "api.alertfold.com", "*.alertfold.com"],
    issuer: { name: "Unknown Test CA" },
    cert_sha256: "AA:BB:CC:DD",
    not_after: "2030-06-01T00:00:00Z",
    zone: "alertfold.com",
  });
  assert.deepEqual(events, [
    {
      scope: "ct_log",
      provider: "certspotter",
      account_or_zone: "alertfold.com",
      domain: "*.alertfold.com",
      port: 443,
      status: "unexpected_issuance",
      expires_at: "2030-06-01T00:00:00Z",
      issuer: "Unknown Test CA",
      fingerprint: "aabbccdd",
    },
    {
      scope: "ct_log",
      provider: "certspotter",
      account_or_zone: "alertfold.com",
      domain: "api.alertfold.com",
      port: 443,
      status: "unexpected_issuance",
      expires_at: "2030-06-01T00:00:00Z",
      issuer: "Unknown Test CA",
      fingerprint: "aabbccdd",
    },
  ]);

  const suppressed = normalizeCtLogEvent(
    {
      domains: ["api.alertfold.com"],
      issuer: "Let's Encrypt",
      fingerprint: "1122",
    },
    { expectedIssuers: ["let's encrypt"] },
  );
  assert.deepEqual(suppressed, []);
});
