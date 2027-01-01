// What the adapters that run in Node.js share: put this file beside the one that you deploy.
//
// Environment variables:
//   ALERTFOLD_URL       - e.g. "https://alerts.example.com"
//   ALERTFOLD_TLS_TOKEN - token of your [[sources]] entry with kind = "tls"
//   ALERTFOLD_SOURCE    - optional name of that entry, to send to its own path
//                         (/api/v1/sources/NAME/events)
//   ALERTFOLD_USE_HMAC  - optional "true" to sign with X-Hub-Signature-256
//   ALERTFOLD_ALLOW_HTTP - optional "true" to send the token without encryption, as in a
//                         private network
//   WEBHOOK_SECRET      - optional shared secret verified via x-webhook-secret
//   PORT                - optional listen port when run standalone (default 8080)

import { createHmac, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 1024 * 1024;
const MAX_DISCARDED_BYTES = 16 * MAX_BODY_BYTES;
const TIMEOUT_MS = 10_000;

export function secretsMatch(provided, expected) {
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

function hasSecretHeader(headers, secret) {
  return !secret || secretsMatch(headers["x-webhook-secret"] ?? "", secret);
}

export async function postToAlertfold(env, payload) {
  // The token is sent as it is, so it has to be encrypted unless it stays in this machine.
  const { protocol, hostname } = new URL(env.ALERTFOLD_URL);
  const isHere = /^(localhost|\[::1\]|127(\.\d+){3})$/.test(hostname);
  const signs = env.ALERTFOLD_USE_HMAC === "true";
  if (protocol !== "https:" && !isHere && !signs && env.ALERTFOLD_ALLOW_HTTP !== "true") {
    throw new Error(
      "ALERTFOLD_URL would send the token in the clear: use https://, ALERTFOLD_USE_HMAC, " +
        "or ALERTFOLD_ALLOW_HTTP in a private network",
    );
  }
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
  const path = env.ALERTFOLD_SOURCE
    ? `/api/v1/sources/${encodeURIComponent(env.ALERTFOLD_SOURCE)}/events`
    : "/api/v1/events";
  const response = await fetch(`${base}${path}`, {
    method: "POST",
    headers,
    body,
    // What answers after a redirect, such as a login, is not Alertfold.
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`Alertfold returned ${response.status}`);
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total <= MAX_BODY_BYTES) {
        chunks.push(chunk);
        return;
      }
      // The rest is read and thrown away, or the sender would not get to see the answer.
      chunks.length = 0;
      if (total > MAX_DISCARDED_BYTES) req.destroy();
    });
    req.on("end", () => {
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("payload too large"), { status: 413 }));
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function answer(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

/** `handle` gets the payload and the environment, and returns the status and the body. */
export function createAdapterServer(handle, env, isAuthorized = hasSecretHeader) {
  return createServer(async (req, res) => {
    if (req.method !== "POST") {
      answer(res, 405, { error: "method not allowed" });
      return;
    }
    if (!isAuthorized(req.headers, env.WEBHOOK_SECRET)) {
      answer(res, 401, { error: "unauthorized" });
      return;
    }
    try {
      const result = await handle(await readJsonBody(req), env);
      answer(res, result.status, result.body);
    } catch (error) {
      answer(res, error?.status ?? 500, { error: error?.message ?? "internal error" });
    }
  });
}

/** Listens if the adapter is what Node.js was told to run, and not if it is imported. */
export function serveIfMain(moduleUrl, createHttpServer) {
  // Node.js resolves the links in `moduleUrl`, and not those in what it was told to run.
  if (!process.argv[1] || moduleUrl !== pathToFileURL(realpathSync(process.argv[1])).href) return;
  if (!process.env.WEBHOOK_SECRET) {
    console.warn("WEBHOOK_SECRET is not set: anyone who reaches this port can open and close alerts");
  }
  createHttpServer(process.env).listen(Number(process.env.PORT ?? 8080));
}
