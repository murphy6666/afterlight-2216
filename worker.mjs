const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const MAX_UPSTREAM_BYTES = 2_000_000;
const MAX_REQUEST_BODY_BYTES = 1_024;
const MAX_RESULTS = 250;
const CRT_ORIGIN = "https://crt.sh";
const API_PATH = "/api/recon";

const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'self'; script-src 'self' 'sha256-ucepXzmEsbRSszkoV/jLy7wK7cKbFzwnrHpf6lg2G1g='; style-src 'self' 'sha256-sUSRHZjvG1hDvvRykZUgNIa2+dJ6XAMg8fhR8dxf82g='; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=31536000",
  "cross-origin-resource-policy": "same-origin",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
};

function withSecurityHeaders(headers = {}) {
  const result = new Headers(headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) result.set(name, value);
  return result;
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  const headers = withSecurityHeaders({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  return new Response(JSON.stringify(payload), { status, headers });
}

function isInScope(name, domain) {
  return name === domain || name.endsWith(`.${domain}`);
}

function parseDomainValue(value) {
  if (typeof value !== "string") return null;
  const domain = value.trim().toLowerCase();
  return DOMAIN_PATTERN.test(domain) ? domain : null;
}

function combineBytes(chunks, total) {
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function readBoundedJsonDomain(request) {
  const declaredLengthHeader = request.headers.get("content-length");
  if (declaredLengthHeader !== null) {
    if (!/^\d+$/.test(declaredLengthHeader)) return { error: "invalid_content_length", status: 400 };
    if (Number(declaredLengthHeader) > MAX_REQUEST_BODY_BYTES) return { error: "request_body_too_large", status: 413 };
  }

  const reader = request.body?.getReader();
  if (!reader) return { error: "invalid_json", status: 400 };
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_REQUEST_BODY_BYTES) {
        try { await reader.cancel(); } catch { /* the size limit remains decisive */ }
        return { error: "request_body_too_large", status: 413 };
      }
      chunks.push(value);
    }
  } catch {
    return { error: "invalid_json", status: 400 };
  } finally {
    try { reader.releaseLock(); } catch { /* reader may already be released */ }
  }

  try {
    const text = new TextDecoder().decode(combineBytes(chunks, total));
    const body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "invalid_json", status: 400 };
    const keys = Object.keys(body);
    if (keys.length !== 1 || keys[0] !== "domain") return { error: "invalid_json", status: 400 };
    const domain = parseDomainValue(body.domain);
    return domain ? { domain } : { error: "invalid_domain", status: 400 };
  } catch {
    return { error: "invalid_json", status: 400 };
  }
}

async function enforceAbuseGuard(request, env) {
  const limiter = env?.AFTERLIGHT_RATE_LIMIT;
  if (!limiter || typeof limiter.limit !== "function") {
    return jsonResponse({ error: "abuse_protection_unavailable" }, 503, { "retry-after": "60" });
  }
  const ip = request.headers.get("cf-connecting-ip") || "anonymous";
  try {
    const decision = await limiter.limit({ key: `${ip}:${API_PATH}` });
    if (decision?.success === true) return null;
    if (decision?.success === false) return jsonResponse({ error: "rate_limited" }, 429, { "retry-after": "60" });
    return jsonResponse({ error: "abuse_protection_unavailable" }, 503, { "retry-after": "60" });
  } catch {
    return jsonResponse({ error: "abuse_protection_unavailable" }, 503, { "retry-after": "60" });
  }
}

async function readUpstreamText(response) {
  const declaredLength = response.headers.get("content-length");
  if (declaredLength !== null) {
    if (!/^\d+$/.test(declaredLength)) throw new Error("source_invalid_content_length");
    if (Number(declaredLength) > MAX_UPSTREAM_BYTES) throw new Error("source_response_too_large");
  }
  if (!response.body) return "";

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_UPSTREAM_BYTES) {
        try { await reader.cancel(); } catch { /* the size limit remains decisive */ }
        throw new Error("source_response_too_large");
      }
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return chunks.join("");
  } finally {
    try { reader.releaseLock(); } catch { /* reader may already be released */ }
  }
}

async function lookupCertificateNames(request, env) {
  if (request.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  if (new URL(request.url).search) return jsonResponse({ error: "query_not_supported" }, 400);

  const abuseResponse = await enforceAbuseGuard(request, env);
  if (abuseResponse) return abuseResponse;

  const contentType = request.headers.get("content-type") || "";
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) return jsonResponse({ error: "content_type_required" }, 415);
  const requested = await readBoundedJsonDomain(request);
  if (requested.error) return jsonResponse({ error: requested.error }, requested.status);
  const { domain } = requested;

  const sourceUrl = new URL(`${CRT_ORIGIN}/`);
  sourceUrl.searchParams.set("q", `%.${domain}`);
  sourceUrl.searchParams.set("output", "json");
  try {
    const upstream = await fetch(sourceUrl.toString(), {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(12_000),
    });
    if (upstream.status >= 300 && upstream.status < 400) return jsonResponse({ error: "source_redirect_rejected" }, 502);
    if (!upstream.ok || (upstream.url && new URL(upstream.url).origin !== CRT_ORIGIN)) return jsonResponse({ error: "source_unavailable" }, 502);
    const body = await readUpstreamText(upstream);
    const records = JSON.parse(body);
    if (!Array.isArray(records)) return jsonResponse({ error: "invalid_source_response" }, 502);

    const names = new Set();
    for (const record of records) {
      if (typeof record?.name_value !== "string") continue;
      for (const rawValue of record.name_value.split(/[\r\n\s,]+/)) {
        const candidate = rawValue.trim().toLowerCase();
        if (!candidate) continue;
        const wildcard = candidate.startsWith("*.");
        const hostname = wildcard ? candidate.slice(2) : candidate;
        if (!DOMAIN_PATTERN.test(hostname) || !isInScope(hostname, domain)) continue;
        names.add(wildcard ? `*.${hostname}` : hostname);
      }
    }
    const sortedNames = Array.from(names).sort();
    return jsonResponse({ domain, source: "crt.sh", results: sortedNames.slice(0, MAX_RESULTS), truncated: sortedNames.length > MAX_RESULTS });
  } catch (error) {
    if (error?.message === "source_response_too_large") return jsonResponse({ error: "source_response_too_large" }, 502);
    if (error?.message === "source_invalid_content_length") return jsonResponse({ error: "invalid_source_response" }, 502);
    const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
    return jsonResponse({ error: timedOut ? "source_timeout" : "source_unavailable" }, timedOut ? 504 : 502);
  }
}

export { DOMAIN_PATTERN, MAX_UPSTREAM_BYTES, MAX_REQUEST_BODY_BYTES, lookupCertificateNames, readBoundedJsonDomain, readUpstreamText };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === API_PATH) return lookupCertificateNames(request, env);
    if (env?.ASSETS) {
      const response = await env.ASSETS.fetch(request);
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers: withSecurityHeaders(response.headers) });
    }
    return new Response("Not found", { status: 404, headers: withSecurityHeaders() });
  },
};
