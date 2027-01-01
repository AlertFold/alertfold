import assert from "node:assert/strict";
import test from "node:test";

import { handler as acmHandler, normalizeAcmEvent } from "./aws-acm-lambda.mjs";
import { handleEventGridRequest, normalizeEventGridBatch } from "./azure-keyvault-adapter.mjs";
import worker, { normalizeCloudflareEvent } from "./cloudflare-worker.js";
import { handleCtWebhook, normalizeCtLogEvent } from "./ct-log-adapter.mjs";
import { handleGcpPush, normalizeGcpEvent } from "./gcp-certmanager-adapter.mjs";

const NOW = Date.parse("2030-01-01T00:00:00Z");

async function withMockFetch(fn) {
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response("accepted", { status: 202 });
  };
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = original;
  }
}

test("cloudflare normalizes events and worker forwards with bearer/hmac", async () => {
  const events = normalizeCloudflareEvent(
    {
      alert_type: "custom_hostname_certificate_expiration",
      text: "Certificate expiring soon",
      data: {
        hostname: "Shop.Example.com",
        zone_id: "zone-123",
        expires_on: "2030-01-11T00:00:00Z",
        certificate_authority: "Let's Encrypt",
        fingerprint: "aa:bb",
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
      fingerprint: "aa:bb",
    },
  ]);

  assert.equal(normalizeCloudflareEvent({ alert_type: "x", data: {} }).length, 0);
  assert.equal(
    normalizeCloudflareEvent({ alert_type: "ssl_expired", data: { hostname: "a.example" } })[0]
      .status,
    "expired",
  );
  assert.equal(
    normalizeCloudflareEvent({ alert_type: "validation_failed", data: { hostname: "a.example" } })[0]
      .status,
    "renewal_failed",
  );
  assert.equal(
    normalizeCloudflareEvent({ alert_type: "mismatch", data: { hostname: "a.example" } })[0].status,
    "invalid",
  );
  assert.equal(
    normalizeCloudflareEvent({ alert_type: "cert_deployed", data: { hostname: "a.example" } })[0]
      .status,
    "ok",
  );

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com///",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      WEBHOOK_SECRET: "cf-secret",
    };
    const getRes = await worker.fetch(new Request("https://w.example/", { method: "GET" }), env);
    assert.equal(getRes.status, 405);

    const unauth = await worker.fetch(
      new Request("https://w.example/", { method: "POST", body: "{}" }),
      env,
    );
    assert.equal(unauth.status, 401);

    const ok = await worker.fetch(
      new Request("https://w.example/", {
        method: "POST",
        headers: { "cf-webhook-auth": "cf-secret" },
        body: JSON.stringify({ data: { hostname: "shop.example.com", status: "ok" } }),
      }),
      env,
    );
    assert.equal(ok.status, 202);
    assert.equal(calls[0].url, "https://alerts.example.com/api/v1/events");
    assert.equal(calls[0].init.headers.Authorization, "Bearer secret-token");

    const hmacOk = await worker.fetch(
      new Request("https://w.example/", {
        method: "POST",
        headers: { "cf-webhook-auth": "cf-secret" },
        body: JSON.stringify({ data: { hostname: "shop.example.com", status: "ok" } }),
      }),
      { ...env, ALERTFOLD_USE_HMAC: "true" },
    );
    assert.equal(hmacOk.status, 202);
    assert.match(calls[1].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});

test("aws acm normalizes and forwards events", async () => {
  const expiring = normalizeAcmEvent({
    account: "123456789012",
    region: "eu-west-1",
    "detail-type": "ACM Certificate Approaching Expiration",
    detail: { CommonName: "API.Example.com", DaysToExpiry: 14, NotAfter: "2030-01-15T00:00:00Z", Issuer: "Amazon" },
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
      expires_at: "2030-01-15T00:00:00Z",
      issuer: "Amazon",
    },
  ]);

  assert.equal(
    normalizeAcmEvent({
      "detail-type": "ACM Certificate Expired",
      detail: { CommonName: "api.example.com" },
    })[0].status,
    "expired",
  );
  assert.equal(
    normalizeAcmEvent({
      "detail-type": "ACM Certificate Renewal Action Required",
      detail: { CommonName: "api.example.com" },
    })[0].status,
    "renewal_failed",
  );
  assert.equal(
    normalizeAcmEvent({
      "detail-type": "ACM Certificate Issued",
      detail: { CommonName: "api.example.com", Status: "ISSUED" },
    })[0].status,
    "ok",
  );
  assert.deepEqual(normalizeAcmEvent({ detail: {} }), []);

  await withMockFetch(async (calls) => {
    process.env.ALERTFOLD_URL = "https://alerts.example.com/";
    process.env.ALERTFOLD_TLS_TOKEN = "secret-token";
    delete process.env.ALERTFOLD_USE_HMAC;
    const res = await acmHandler({
      "detail-type": "ACM Certificate Approaching Expiration",
      detail: { CommonName: "api.example.com", DaysToExpiry: 7 },
    });
    assert.deepEqual(res, { forwarded: 1 });
    assert.equal(calls[0].init.headers.Authorization, "Bearer secret-token");

    process.env.ALERTFOLD_USE_HMAC = "true";
    await acmHandler({
      "detail-type": "ACM Certificate Approaching Expiration",
      detail: { CommonName: "api.example.com", DaysToExpiry: 7 },
    });
    assert.match(calls[1].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});

test("azure key vault handles validation handshake, expiry, and forwarding", async () => {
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
        eventType: "Microsoft.KeyVault.CertificateExpired",
        data: { VaultName: "prod-kv", ObjectName: "old.example.com" },
      },
      {
        eventType: "Microsoft.KeyVault.CertificateNewVersionCreated",
        data: { VaultName: "prod-kv", ObjectName: "portal.example.com" },
      },
      {
        eventType: "Microsoft.KeyVault.SecretNearExpiry",
        data: { VaultName: "prod-kv", ObjectName: "ignored" },
      },
    ],
    NOW,
  );
  assert.equal(nearExpiry.validationResponse, null);
  assert.equal(nearExpiry.normalized.length, 3);
  assert.equal(nearExpiry.normalized[0].status, "expiring");
  assert.equal(nearExpiry.normalized[0].days_left, 5);
  assert.equal(nearExpiry.normalized[0].fingerprint, "v1");
  assert.equal(nearExpiry.normalized[1].status, "expired");
  assert.equal(nearExpiry.normalized[2].status, "ok");

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com/",
      ALERTFOLD_TLS_TOKEN: "secret-token",
    };
    const valRes = await handleEventGridRequest(
      {
        eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
        data: { validationCode: "code-1" },
      },
      env,
    );
    assert.deepEqual(valRes, { status: 200, body: { validationResponse: "code-1" } });

    const fwdRes = await handleEventGridRequest(
      {
        eventType: "Microsoft.KeyVault.CertificateNearExpiry",
        data: { ObjectName: "portal.example.com" },
      },
      { ...env, ALERTFOLD_USE_HMAC: "true" },
    );
    assert.deepEqual(fwdRes, { status: 202, body: { forwarded: 1 } });
    assert.match(calls[0].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});

test("gcp cert manager decodes pub/sub envelope and forwards", async () => {
  const inner = {
    resource: { labels: { project_id: "acme-prod" } },
    jsonPayload: {
      domains: ["Edge.Example.com"],
      state: "ACTIVE",
      expireTime: "2030-04-01T00:00:00Z",
      issuer: "Google Trust Services",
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
      issuer: "Google Trust Services",
    },
  ]);

  assert.equal(normalizeGcpEvent({ jsonPayload: { domain: "a.example", state: "EXPIRED" } })[0].status, "expired");
  assert.equal(normalizeGcpEvent({ jsonPayload: { domain: "a.example", state: "FAILED" } })[0].status, "renewal_failed");
  assert.equal(normalizeGcpEvent({ jsonPayload: { domain: "a.example", state: "INVALID" } })[0].status, "invalid");
  assert.equal(normalizeGcpEvent({ jsonPayload: { domain: "a.example", state: "PROVISIONING" } })[0].status, "expiring");
  assert.equal(normalizeGcpEvent({ jsonPayload: {} }).length, 0);

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com//",
      ALERTFOLD_TLS_TOKEN: "secret-token",
    };
    const res = await handleGcpPush(envelope, env);
    assert.deepEqual(res, { forwarded: 1 });
    assert.equal(calls[0].init.headers.Authorization, "Bearer secret-token");

    await handleGcpPush(envelope, { ...env, ALERTFOLD_USE_HMAC: "true" });
    assert.match(calls[1].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});

test("ct log adapter handles wildcards, dedupes dns names, filters issuers, and forwards", async () => {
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
  assert.deepEqual(normalizeCtLogEvent({}), []);

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com/",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      EXPECTED_ISSUERS: "Let's Encrypt",
    };
    const res = await handleCtWebhook(
      { domain: "sub.example.com", issuer: "Unknown CA", fingerprint: "ff:00" },
      { ...env, ALERTFOLD_USE_HMAC: "true" },
    );
    assert.deepEqual(res, { forwarded: 1 });
    assert.match(calls[0].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});
