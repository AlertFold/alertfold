import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { handler as acmHandler, normalizeAcmEvent } from "./aws-acm-lambda.mjs";
import {
  createHttpServer as createAzureServer,
  handleEventGridRequest,
  normalizeEventGridBatch,
} from "./azure-keyvault-adapter.mjs";
import worker, { normalizeCloudflareEvent } from "./cloudflare-worker.js";
import {
  createHttpServer as createCtServer,
  handleCtWebhook,
  normalizeCtLogEvent,
} from "./ct-log-adapter.mjs";
import {
  createHttpServer as createGcpServer,
  handleGcpPush,
  normalizeGcpEvent,
} from "./gcp-certmanager-adapter.mjs";

const NOW = Date.parse("2030-01-01T00:00:00Z");

const realFetch = globalThis.fetch;

async function withMockFetch(fn) {
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith("http://127.0.0.1:")) {
      return realFetch(url, init);
    }
    calls.push({ url, init });
    return new Response("accepted", { status: 202 });
  };
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = original;
  }
}

async function withServer(server, fn) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("cloudflare prioritizes event type over ssl status and fails closed without secret", async () => {
  const events = normalizeCloudflareEvent(
    {
      metadata: {
        event: { type: "ssl.custom_hostname_certificate.renewal.upcoming" },
        zone: { id: "zone-123" },
      },
      data: {
        hostname: "Shop.Example.com",
        days_left: 3,
        expires_on: "2030-01-04T00:00:00Z",
        certificate_authority: "Let's Encrypt",
        ssl: { id: "cert-1", status: "active" },
      },
    },
    NOW,
  );
  assert.deepEqual(events, [
    {
      scope: "managed_edge",
      provider: "cloudflare",
      detail: "Zone: zone-123",
      domain: "shop.example.com",
      port: 443,
      status: "expiring",
      expires_at: "2030-01-04T00:00:00Z",
      days_left: 3,
      issuer: "Let's Encrypt",
      fingerprint: "cert-1",
    },
  ]);

  // `status: "inactive"` on a validation failure must NOT become `ok`.
  assert.equal(
    normalizeCloudflareEvent({
      metadata: { event: { type: "ssl.custom_hostname_certificate.validation.failed" } },
      data: { hostname: "a.example", ssl: { status: "inactive" } },
    })[0].status,
    "renewal_failed",
  );
  // Expiry warning with `data.status: "active"` must stay `expiring`.
  assert.equal(
    normalizeCloudflareEvent({
      alert_type: "custom_hostname_certificate_expiration",
      data: { hostname: "a.example", status: "active", days_left: 3 },
    })[0].status,
    "expiring",
  );
  assert.equal(
    normalizeCloudflareEvent({
      alert_type: "ssl_expired",
      data: { hostname: "a.example" },
    })[0].status,
    "expired",
  );
  assert.equal(
    normalizeCloudflareEvent({
      alert_type: "mismatch",
      data: { hostname: "a.example" },
    })[0].status,
    "invalid",
  );
  // See "Webhook definitions" in the documentation of Cloudflare for Platforms: only the
  // deployment makes it "active".
  const ofType = (type) =>
    normalizeCloudflareEvent({
      metadata: { event: { type: `ssl.custom_hostname_certificate.${type}` } },
      data: { hostname: "a.example" },
    }).map((event) => event.status);
  assert.deepEqual(ofType("deployment.succeeded"), ["ok"]);
  assert.deepEqual(ofType("renewal.upcoming_certificate_expiration_notification"), ["expiring"]);
  for (const step of ["validation", "issuance", "deployment", "renewal"]) {
    assert.deepEqual(ofType(`${step}.failed`), ["renewal_failed"]);
  }
  for (const type of [
    "validation.succeeded",
    "issuance.succeeded",
    "renewal.succeeded",
    "deletion.succeeded",
    "deletion.failed",
  ]) {
    assert.deepEqual(ofType(type), [], type);
  }
  // Unknown event type with no text hint must return empty instead of guessing.
  assert.deepEqual(
    normalizeCloudflareEvent({
      metadata: { event: { type: "account.something_else" } },
      data: { hostname: "a.example", ssl: { status: "active" } },
    }),
    [],
  );
  assert.deepEqual(normalizeCloudflareEvent({ alert_type: "x", data: {} }), []);

  await withMockFetch(async (calls) => {
    const baseEnv = {
      ALERTFOLD_URL: "https://alerts.example.com///",
      ALERTFOLD_TLS_TOKEN: "secret-token",
    };

    // Fail closed when WEBHOOK_SECRET is missing.
    const missingSecret = await worker.fetch(
      new Request("https://w.example/", { method: "POST", body: "{}" }),
      baseEnv,
    );
    assert.equal(missingSecret.status, 500);

    const env = { ...baseEnv, WEBHOOK_SECRET: "cf-secret" };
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
        body: JSON.stringify({
          metadata: { event: { type: "ssl.custom_hostname_certificate.deployment.succeeded" } },
          data: { hostname: "shop.example.com" },
        }),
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
        body: JSON.stringify({
          metadata: { event: { type: "ssl.custom_hostname_certificate.deployment.succeeded" } },
          data: { hostname: "shop.example.com" },
        }),
      }),
      { ...env, ALERTFOLD_USE_HMAC: "true" },
    );
    assert.equal(hmacOk.status, 202);
    assert.match(calls[1].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);
  });
});

test("cloudflare reads the notifications of its dashboard, and says what it leaves out", async () => {
  // See "Webhook payload schema" in the documentation of Cloudflare Notifications.
  const access = normalizeCloudflareEvent({
    alert_type: "access_custom_certificate_expiration_type",
    data: {
      hostnames: "shop.example.com, api.example.com",
      zone_name: "example.com",
      zone_tag: "zone-1",
      days_til_expiration: 0,
    },
  });
  assert.deepEqual(
    access.map(({ domain, status, days_left }) => [domain, status, days_left]),
    [
      ["shop.example.com", "expiring", 0],
      ["api.example.com", "expiring", 0],
    ],
  );
  assert.equal(access[0].account_or_zone, undefined);

  const dedicated = (event_type, text) =>
    normalizeCloudflareEvent({
      alert_type: "dedicated_ssl_certificate_event_type",
      text,
      data: { event_type, hostnames: "shop.example.com", zone_name: "example.com" },
    }).map(({ domain, status }) => [domain, status]);
  assert.deepEqual(dedicated("validation.failed"), [["shop.example.com", "renewal_failed"]]);
  for (const [text, status] of [
    ["Certificate renewal for shop.example.com succeeded. It expires in 90 days", "ok"],
    ["Certificate issued for shop.example.com", "ok"],
    ["Certificate for shop.example.com was not successfully renewed and expires soon", "expiring"],
    ["Certificate for shop.example.com has expired", "expired"],
    ["Certificate renewal failed", "renewal_failed"],
  ]) {
    assert.deepEqual(dedicated(undefined, text), [["shop.example.com", status]], text);
  }
  assert.deepEqual(dedicated(undefined, "Certificate renewal for shop.example.com"), []);

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      ALERTFOLD_SOURCE: "tls-managed",
      WEBHOOK_SECRET: "cf-secret",
    };
    const send = async (body) => {
      const request = { method: "POST", headers: { "cf-webhook-auth": "cf-secret" }, body };
      return (await worker.fetch(new Request("https://w.example/", request), env)).status;
    };
    const warnings = [];
    const warn = console.warn;
    console.warn = (text) => warnings.push(text);
    try {
      assert.equal(await send("{"), 400);
      // What the dashboard sends to try it.
      assert.equal(await send(JSON.stringify({ text: "Hello World! This is a test" })), 202);
      assert.equal(await send(JSON.stringify({ alert_type: "ssl_expired", data: {} })), 422);
    } finally {
      console.warn = warn;
    }
    assert.equal(warnings.length, 2);
    assert.equal(calls.length, 0);
    const expired = { alert_type: "ssl_expired", data: { hostname: "shop.example.com" } };
    assert.equal(await send(JSON.stringify(expired)), 202);
    assert.equal(calls[0].url, "https://alerts.example.com/api/v1/sources/tls-managed/events");
    assert.equal(calls[0].init.redirect, "manual");
    assert.ok(calls[0].init.signal);
  });
});

test("the token is not sent in the clear", async () => {
  const fromWorker = (env) =>
    worker.fetch(
      new Request("https://w.example/", {
        method: "POST",
        headers: { "cf-webhook-auth": "cf-secret" },
        body: JSON.stringify({ alert_type: "ssl_expired", data: { hostname: "a.example" } }),
      }),
      { ...env, WEBHOOK_SECRET: "cf-secret" },
    );
  const fromServer = (env) =>
    handleCtWebhook({ domain: "a.example", issuer: "X", fingerprint: "1" }, env);
  for (const send of [fromWorker, fromServer]) {
    await withMockFetch(async (calls) => {
      const env = { ALERTFOLD_URL: "http://alertfold:8080", ALERTFOLD_TLS_TOKEN: "secret-token" };
      await assert.rejects(send(env), /in the clear/);
      await assert.rejects(send({ ...env, ALERTFOLD_URL: "http://127.example.com" }), /in the clear/);
      assert.equal(calls.length, 0);
      await send({ ...env, ALERTFOLD_ALLOW_HTTP: "true" });
      await send({ ...env, ALERTFOLD_USE_HMAC: "true" });
      await send({ ...env, ALERTFOLD_URL: "http://localhost:8080" });
      assert.equal(calls.length, 3);
    });
  }
});

test("the servers work through a link, and say when a body is too large", async () => {
  const folder = mkdtempSync(join(tmpdir(), "alertfold-tls-"));
  const link = join(folder, "current");
  symlinkSync(fileURLToPath(new URL(".", import.meta.url)), link, "dir");
  const child = spawn(process.execPath, [join(link, "gcp-certmanager-adapter.mjs")], {
    env: { ...process.env, PORT: "0", WEBHOOK_SECRET: "" },
    stdio: ["ignore", "ignore", "pipe"],
  });
  try {
    // It warns that there is no secret right before it listens.
    const first = await new Promise((resolve) => {
      child.stderr.once("data", (data) => resolve(String(data)));
      child.once("exit", (code) => resolve(`it ended with ${code}`));
    });
    assert.match(first, /WEBHOOK_SECRET is not set/);
  } finally {
    child.kill();
    rmSync(folder, { recursive: true });
  }

  await withServer(createGcpServer({}), async (base) => {
    const large = await fetch(base, { method: "POST", body: "a".repeat(3 * 1024 * 1024) });
    assert.equal(large.status, 413);
  });
});

test("aws acm handles real EventBridge schemas including ACM Certificate Available", async () => {
  const expiring = normalizeAcmEvent({
    account: "123456789012",
    region: "eu-west-1",
    "detail-type": "ACM Certificate Approaching Expiration",
    detail: {
      CommonName: "API.Example.com",
      FirstSubjectAlternativeName: "api.example.com",
      DaysToExpiry: 14,
    },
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

  const available = normalizeAcmEvent({
    account: "123456789012",
    region: "eu-west-1",
    "detail-type": "ACM Certificate Available",
    detail: {
      Action: "RENEWAL",
      CertificateType: "AMAZON_ISSUED",
      FirstSubjectAlternativeName: "api.example.com",
      CertificateExpirationDate: "2031-01-01T00:00:00Z",
    },
  });
  assert.deepEqual(available, [
    {
      scope: "managed_kms",
      provider: "aws-acm",
      account_or_zone: "123456789012/eu-west-1",
      domain: "api.example.com",
      port: 443,
      status: "ok",
      expires_at: "2031-01-01T00:00:00Z",
      issuer: "AMAZON_ISSUED",
    },
  ]);

  const named = (type, detail) => normalizeAcmEvent({ "detail-type": type, detail })[0]?.domain;
  const names = { CommonName: " ", FirstSubjectAlternativeName: "long.example.com" };
  assert.equal(named("ACM Certificate Available", names), "long.example.com");
  assert.throws(() => named("ACM Certificate Available", { CommonName: "" }), /without a domain/);

  // Another certificate with the same name does not close the alert of this one.
  const zoneOf = (type, id) =>
    normalizeAcmEvent({
      account: "123456789012",
      region: "eu-west-1",
      resources: [`arn:aws:acm:eu-west-1:123456789012:certificate/${id}`],
      "detail-type": type,
      detail: { CommonName: "api.example.com" },
    })[0].account_or_zone;
  const open = zoneOf("ACM Certificate Approaching Expiration", "one");
  assert.equal(open, "123456789012/eu-west-1/one");
  assert.equal(zoneOf("ACM Certificate Available", "one"), open);
  assert.notEqual(zoneOf("ACM Certificate Available", "two"), open);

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
  assert.deepEqual(
    normalizeAcmEvent({
      "detail-type": "ACM Unknown Event",
      detail: { CommonName: "api.example.com" },
    }),
    [],
  );

  await withMockFetch(async (calls) => {
    process.env.ALERTFOLD_URL = "https://alerts.example.com/";
    process.env.ALERTFOLD_TLS_TOKEN = "secret-token";
    delete process.env.ALERTFOLD_USE_HMAC;
    const res = await acmHandler({
      "detail-type": "ACM Certificate Available",
      detail: { CommonName: "api.example.com", Action: "RENEWAL" },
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

test("azure key vault supports real camelCase schema, vault extraction, CERT_DOMAIN_MAP, and HTTP server", async () => {
  const handshake = normalizeEventGridBatch([
    {
      eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
      data: { validationCode: "abc-123" },
    },
  ]);
  assert.equal(handshake.validationResponse, "abc-123");
  assert.deepEqual(handshake.normalized, []);

  const expSeconds = Math.floor(Date.parse("2030-01-06T00:00:00Z") / 1000);
  const batch = normalizeEventGridBatch(
    [
      {
        topic: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv",
        subject: "portal-cert",
        eventType: "Microsoft.KeyVault.CertificateNearExpiry",
        data: {
          objectType: "Certificate",
          objectName: "portal-cert",
          version: "v1abc",
          id: "https://prod-kv.vault.azure.net/certificates/portal-cert/v1abc",
          exp: expSeconds,
        },
      },
      {
        eventType: "Microsoft.KeyVault.CertificateExpired",
        data: {
          objectName: "unmapped-cert",
          id: "https://other-kv.vault.azure.net/certificates/unmapped-cert/v2",
        },
      },
      {
        eventType: "Microsoft.KeyVault.CertificateNewVersionCreated",
        data: { objectName: "portal-cert" },
      },
    ],
    NOW,
    { "portal-cert": "portal.example.com" },
  );
  assert.equal(batch.normalized.length, 3);
  assert.equal(batch.normalized[0].account_or_zone, "prod-kv");
  assert.equal(batch.normalized[0].domain, "portal.example.com");
  assert.equal(batch.normalized[0].days_left, 5);
  assert.equal(batch.normalized[0].fingerprint, "v1abc");
  assert.equal(batch.normalized[1].account_or_zone, "other-kv");
  assert.equal(batch.normalized[1].status, "expired");
  assert.match(batch.normalized[1].detail, /CERT_DOMAIN_MAP/);
  assert.equal(batch.normalized[2].status, "ok");
  const expiring = (data) =>
    normalizeEventGridBatch(
      [{ eventType: "Microsoft.KeyVault.CertificateNearExpiry", data: { objectName: "a", ...data } }],
      NOW,
    ).normalized[0];
  assert.deepEqual(expiring({ EXP: String(expSeconds) }), expiring({ exp: expSeconds }));
  assert.equal(expiring({ EXP: String(expSeconds) }).days_left, 5);
  for (const exp of ["", "soon", "-1", "9".repeat(20), null, Number.NaN]) {
    assert.equal(expiring({ exp }).expires_at, undefined, String(exp));
    assert.equal(expiring({ exp }).days_left, undefined, String(exp));
  }
  const odd = { eventType: "Microsoft.KeyVault.CertificateExpired", data: { objectName: "constructor" } };
  assert.equal(normalizeEventGridBatch([odd]).normalized[0].domain, "constructor");

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com/",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      CERT_DOMAIN_MAP: JSON.stringify({ "portal-cert": "portal.example.com" }),
      WEBHOOK_SECRET: "az-secret",
    };
    const res = await handleEventGridRequest(
      {
        eventType: "Microsoft.KeyVault.CertificateNearExpiry",
        data: { objectName: "portal-cert" },
      },
      { ...env, ALERTFOLD_USE_HMAC: "true" },
    );
    assert.deepEqual(res, { status: 202, body: { forwarded: 1 } });
    assert.match(calls[0].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);

    await withServer(createAzureServer(env), async (base) => {
      const bad = await fetch(base, { method: "POST", body: "[]" });
      assert.equal(bad.status, 401);
      const ok = await fetch(base, {
        method: "POST",
        headers: { "x-webhook-secret": "az-secret", "Content-Type": "application/json" },
        body: JSON.stringify([
          {
            eventType: "Microsoft.EventGrid.SubscriptionValidationEvent",
            data: { validationCode: "code-1" },
          },
        ]),
      });
      assert.equal(ok.status, 200);
      assert.deepEqual(await ok.json(), { validationResponse: "code-1" });
    });
  });
});

test("gcp cert manager parses native expiry logs, rejects empty events, and serves HTTP", async () => {
  const nativeExpiry = {
    resource: { type: "certificatemanager.googleapis.com/Project", labels: { project_id: "acme-prod" } },
    jsonPayload: {
      message: "Certificate projects/acme-prod/locations/global/certificates/my-edge-cert is expired.",
      state: "EXPIRED",
      count: "1",
      certificates: ["projects/acme-prod/locations/global/certificates/my-edge-cert"],
      expireTime: "2029-12-30T00:00:00Z",
    },
  };
  const pubsub = {
    message: { data: Buffer.from(JSON.stringify(nativeExpiry)).toString("base64") },
  };
  const events = normalizeGcpEvent(pubsub, NOW);
  assert.deepEqual(events, [
    {
      scope: "managed_kms",
      provider: "gcp-cert-manager",
      account_or_zone: "acme-prod",
      domain: "my-edge-cert",
      port: 443,
      status: "expired",
      expires_at: "2029-12-30T00:00:00Z",
      days_left: -2,
      detail: "Certificate resource: projects/acme-prod/locations/global/certificates/my-edge-cert",
    },
  ]);

  assert.deepEqual(normalizeGcpEvent({ specversion: "1.0", data: pubsub }, NOW), events);

  const closeToExpiry = normalizeGcpEvent(
    {
      data: {
        resource: { labels: { project_id: "acme-prod" } },
        jsonPayload: {
          state: "CLOSE_TO_EXPIRY",
          certificates: [
            "projects/acme-prod/locations/global/certificates/edge",
            "projects/acme-prod/locations/europe-west1/certificates/edge",
          ],
          expireTime: "2030-01-06T00:00:00Z",
        },
      },
    },
    NOW,
  );
  assert.equal(closeToExpiry[0].status, "expiring");
  assert.equal(closeToExpiry[0].domain, "edge");
  assert.equal(closeToExpiry[0].days_left, 5);
  assert.deepEqual(
    closeToExpiry.map((event) => event.account_or_zone),
    ["acme-prod", "acme-prod/europe-west1"],
  );

  // Nothing but an exact state opens or closes an alert.
  for (const state of ["INACTIVE", "STATE_UNSPECIFIED", undefined]) {
    assert.deepEqual(normalizeGcpEvent({ jsonPayload: { state, domain: "a.example" } }, NOW), []);
  }

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com//",
      ALERTFOLD_TLS_TOKEN: "secret-token",
    };
    const empty = await handleGcpPush({ jsonPayload: { state: "EXPIRED" } }, env);
    assert.equal(empty.status, 422);
    const audit = await handleGcpPush({ protoPayload: { methodName: "CreateCertificate" } }, env);
    assert.deepEqual(audit, { status: 202, body: { forwarded: 0 } });
    assert.equal(calls.length, 0);

    const res = await handleGcpPush(pubsub, env);
    assert.deepEqual(res, { status: 202, body: { forwarded: 1 } });
    assert.equal(calls[0].init.headers.Authorization, "Bearer secret-token");

    await withServer(createGcpServer(env), async (base) => {
      const bad = await fetch(base, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonPayload: { state: "EXPIRED" } }),
      });
      assert.equal(bad.status, 422);
      const ok = await fetch(base, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(pubsub),
      });
      assert.equal(ok.status, 202);
    });
  });
});

test("ct log adapter handles wildcards, filters issuers, and serves HTTP", async () => {
  const events = normalizeCtLogEvent({
    dns_names: ["*.AlertFold.com.", "api.alertfold.com", "*.alertfold.com"],
    issuer: { name: "Unknown Test CA" },
    cert_sha256: "AA:BB:CC:DD",
    not_after: "2030-06-01T00:00:00Z",
    zone: "alertfold.com",
  });
  assert.equal(events.length, 2);
  assert.equal(events[0].domain, "*.alertfold.com");
  assert.equal(events[0].fingerprint, "aabbccdd");
  const spaced = normalizeCtLogEvent({ provider: "Cert Spotter", domain: "a.example" });
  assert.equal(spaced[0].provider, "cert-spotter");

  assert.deepEqual(
    normalizeCtLogEvent(
      { domains: ["api.alertfold.com"], issuer: "Let's Encrypt", fingerprint: "1122" },
      { expectedIssuers: ["let's encrypt"] },
    ),
    [],
  );

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com/",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      EXPECTED_ISSUERS: "Let's Encrypt",
      ALERTFOLD_USE_HMAC: "true",
    };
    const res = await handleCtWebhook(
      { domain: "sub.example.com", issuer: "Unknown CA", fingerprint: "ff:00" },
      env,
    );
    assert.deepEqual(res, { status: 202, body: { forwarded: 1 } });
    assert.match(calls[0].init.headers["X-Hub-Signature-256"], /^sha256=[0-9a-f]{64}$/);

    const unknown = await handleCtWebhook({ domain: "sub.example.com", issuer: "Unknown CA" }, env);
    assert.equal(unknown.status, 422);
    assert.equal(calls.length, 1);

    await withServer(createCtServer(env), async (base) => {
      const ok = await fetch(base, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: "new.example.com", issuer: "Unknown CA", fingerprint: "1" }),
      });
      assert.equal(ok.status, 202);
    });
  });
});

test("ct log adapter reads the webhook of Cert Spotter and its basic authentication", async () => {
  // As in https://sslmate.com/help/reference/certspotter_webhook
  const webhook = {
    id: "17174131604",
    endpoints: [
      { dns_name: "certs.example.com", monitored_domain: ".example.com", wildcard: false },
      { dns_name: "*.api.example.com", monitored_domain: ".example.com", wildcard: true },
    ],
    issuance: {
      id: "17174131604",
      dns_names: ["certs.example.com", "*.api.example.com", "someone-else.example.net"],
      issuer: {
        friendly_name: "Sectigo",
        name: "C=GB, O=Sectigo Limited, CN=Sectigo DV",
        caa_domains: ["sectigo.com"],
      },
      not_after: "2030-03-26T23:59:59Z",
      cert_sha256: null,
      tbs_sha256: "AB12",
    },
  };
  const events = normalizeCtLogEvent(webhook);
  assert.deepEqual(
    events.map((event) => event.domain),
    ["certs.example.com", "*.api.example.com"],
  );
  assert.equal(events[0].issuer, "Sectigo");
  assert.equal(events[0].fingerprint, "ab12");
  assert.equal(events[0].expires_at, "2030-03-26T23:59:59Z");
  assert.deepEqual(normalizeCtLogEvent(webhook, { expectedIssuers: ["sectigo.com"] }), []);

  await withMockFetch(async (calls) => {
    const env = {
      ALERTFOLD_URL: "https://alerts.example.com",
      ALERTFOLD_TLS_TOKEN: "secret-token",
      WEBHOOK_SECRET: "hook:secret",
    };
    assert.equal((await handleCtWebhook({ issuance: {} }, env)).status, 422);

    await withServer(createCtServer(env), async (base) => {
      const send = (headers) =>
        fetch(base, { method: "POST", headers, body: JSON.stringify(webhook) });
      const basic = (pair) => ({ Authorization: `Basic ${Buffer.from(pair).toString("base64")}` });
      assert.equal((await send({})).status, 401);
      assert.equal((await send(basic("user:wrong"))).status, 401);
      assert.equal(calls.length, 0);
      assert.equal((await send(basic("user:hook:secret"))).status, 202);
      assert.equal((await send({ "x-webhook-secret": "hook:secret" })).status, 202);
      assert.equal(calls.length, 4);
    });
  });
});
