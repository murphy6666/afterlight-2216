import assert from "node:assert/strict";
import worker, { MAX_REQUEST_BODY_BYTES, MAX_UPSTREAM_BYTES, lookupCertificateNames, readBoundedJsonDomain, readUpstreamText } from "./worker.mjs";

const originalFetch = globalThis.fetch;
let calls = [];
const limiter = {
  limit: async ({ key }) => {
    calls.push({ type: "limit", key });
    return { success: true };
  },
};
const makeRequest = (method = "POST", url = "https://example.test/api/recon", body = { domain: "example.com" }, headers = {}) => new Request(url, {
  method,
  headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.20", ...headers },
  ...(method === "GET" || method === "HEAD" || body === undefined ? {} : { body: typeof body === "string" ? body : JSON.stringify(body) }),
});
const limiterEnv = { AFTERLIGHT_RATE_LIMIT: limiter };

try {
  // The domain is accepted only in a bounded JSON POST body; old query URLs are refused.
  let response = await lookupCertificateNames(makeRequest("GET", "https://example.test/api/recon?domain=example.com"), limiterEnv);
  assert.equal(response.status, 405);
  assert.equal(response.headers.get("allow"), "POST");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon?domain=example.com"), limiterEnv);
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, "query_not_supported");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "example.com" }, { "content-type": "text/plain" }), limiterEnv);
  assert.equal(response.status, 415);

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "example.com", target: "https://internal.invalid" }), limiterEnv);
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, "invalid_json");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "bad_domain" }), limiterEnv);
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, "invalid_domain");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "example.com" }), {});
  assert.equal(response.status, 503);
  assert.equal((await response.json()).error, "abuse_protection_unavailable");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "example.com" }), {
    AFTERLIGHT_RATE_LIMIT: { limit: async () => ({ success: false }) },
  });
  assert.equal(response.status, 429);
  assert.equal(response.headers.get("retry-after"), "60");

  response = await lookupCertificateNames(makeRequest("POST", "https://example.test/api/recon", { domain: "example.com" }), {
    AFTERLIGHT_RATE_LIMIT: { limit: async () => { throw new Error("limiter unavailable"); } },
  });
  assert.equal(response.status, 503);

  // Request-body length is enforced from the stream, even without Content-Length.
  const oversizedBody = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(MAX_REQUEST_BODY_BYTES + 1)); },
    cancel() { calls.push({ type: "request-cancelled" }); },
  }, { highWaterMark: 0 });
  const oversizedRequest = new Request("https://example.test/api/recon", {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.20" },
    body: oversizedBody,
    duplex: "half",
  });
  const bodyResult = await readBoundedJsonDomain(oversizedRequest);
  assert.deepEqual(bodyResult, { error: "request_body_too_large", status: 413 });
  assert(calls.some((call) => call.type === "request-cancelled"));

  const declaredOversize = makeRequest("POST", "https://example.test/api/recon", "{}", {
    "content-length": String(MAX_REQUEST_BODY_BYTES + 1),
  });
  assert.deepEqual(await readBoundedJsonDomain(declaredOversize), { error: "request_body_too_large", status: 413 });

  // Only one fixed upstream is queried; names are scoped, deduplicated, sorted, and capped.
  calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ type: "upstream", url: new URL(url), init });
    return new Response(JSON.stringify([
      { name_value: "example.com\n*.example.com\nsub.example.com\nexample.com.evil.com\nnotexample.com\nsub.example.com" },
      { name_value: "bad_domain\n*.sub.example.com" },
    ]), { headers: { "content-type": "application/json" } });
  };
  response = await lookupCertificateNames(makeRequest(), limiterEnv);
  assert.equal(response.status, 200);
  assert.deepEqual((await response.json()).results, ["*.example.com", "*.sub.example.com", "example.com", "sub.example.com"]);
  const upstreamCall = calls.find((call) => call.type === "upstream");
  assert.equal(upstreamCall.url.origin, "https://crt.sh");
  assert.equal(upstreamCall.url.searchParams.get("q"), "%.example.com");
  assert.equal(upstreamCall.url.searchParams.get("output"), "json");
  assert.equal(upstreamCall.init.redirect, "manual");
  assert.equal(upstreamCall.init.signal instanceof AbortSignal, true);
  assert(calls.some((call) => call.type === "limit" && call.key === "198.51.100.20:/api/recon"));
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.match(response.headers.get("content-security-policy"), /script-src 'self' 'sha256-/);
  assert.match(response.headers.get("content-security-policy"), /style-src 'self' 'sha256-/);
  assert.equal(response.headers.get("content-security-policy").includes("unsafe-inline"), false);
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");

  // Asset and 404 responses also receive browser security headers.
  const assetResponse = await worker.fetch(new Request("https://example.test/"), {
    ASSETS: { fetch: async () => new Response("<html></html>", { headers: { "content-type": "text/html" } }) },
  });
  assert.equal(assetResponse.headers.get("content-security-policy"), response.headers.get("content-security-policy"));
  assert.equal(assetResponse.headers.get("strict-transport-security"), "max-age=31536000");
  const notFound = await worker.fetch(new Request("https://example.test/missing"), {});
  assert.equal(notFound.status, 404);
  assert.equal(notFound.headers.get("x-content-type-options"), "nosniff");

  // Redirects and upstream timeouts are rejected safely.
  globalThis.fetch = async () => new Response(null, { status: 302, headers: { location: "https://evil.invalid" } });
  response = await lookupCertificateNames(makeRequest(), limiterEnv);
  assert.equal(response.status, 502);
  assert.equal((await response.json()).error, "source_redirect_rejected");

  globalThis.fetch = async () => { throw new DOMException("upstream timed out", "TimeoutError"); };
  response = await lookupCertificateNames(makeRequest(), limiterEnv);
  assert.equal(response.status, 504);
  assert.equal((await response.json()).error, "source_timeout");

  // The byte ceiling is applied while reading a stream that has no Content-Length.
  let upstreamCancelled = false;
  const oversizeStream = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(1_000_001)); },
    cancel() { upstreamCancelled = true; },
  }, { highWaterMark: 0 });
  await assert.rejects(() => readUpstreamText(new Response(oversizeStream)), /source_response_too_large/);
  assert.equal(upstreamCancelled, true);
  await assert.rejects(() => readUpstreamText(new Response("{}", { headers: { "content-length": String(MAX_UPSTREAM_BYTES + 1) } })), /source_response_too_large/);

  globalThis.fetch = async () => new Response(null, { status: 200, headers: { "content-length": "n/a" } });
  response = await lookupCertificateNames(makeRequest(), limiterEnv);
  assert.equal(response.status, 502);
  assert.equal((await response.json()).error, "invalid_source_response");
} finally {
  globalThis.fetch = originalFetch;
}

console.log("worker safeguards: ok");
