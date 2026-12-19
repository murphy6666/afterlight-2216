const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const MAX_UPSTREAM_BYTES = 2_000_000;
const MAX_RESULTS = 250;

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function isInScope(name, domain) {
  return name === domain || name.endsWith(`.${domain}`);
}

async function lookupCertificateNames(request) {
  if (request.method !== "GET") {
    return jsonResponse({ error: "method_not_allowed" }, 405);
  }

  const requestUrl = new URL(request.url);
  const suppliedDomain = requestUrl.searchParams.get("domain") ?? "";
  const domain = suppliedDomain.toLowerCase();
  if (!DOMAIN_PATTERN.test(domain)) {
    return jsonResponse({ error: "invalid_domain" }, 400);
  }

  const sourceUrl = new URL("https://crt.sh/");
  sourceUrl.searchParams.set("q", `%.${domain}`);
  sourceUrl.searchParams.set("output", "json");

  try {
    const upstream = await fetch(sourceUrl.toString(), {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(12_000),
    });
    if (!upstream.ok) {
      return jsonResponse({ error: "source_unavailable" }, 502);
    }

    const contentLength = Number(upstream.headers.get("content-length") || 0);
    if (contentLength > MAX_UPSTREAM_BYTES) {
      return jsonResponse({ error: "source_response_too_large" }, 502);
    }

    const body = await upstream.text();
    if (body.length > MAX_UPSTREAM_BYTES) {
      return jsonResponse({ error: "source_response_too_large" }, 502);
    }

    const records = JSON.parse(body);
    if (!Array.isArray(records)) {
      return jsonResponse({ error: "invalid_source_response" }, 502);
    }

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
    return jsonResponse({
      domain,
      source: "crt.sh",
      results: sortedNames.slice(0, MAX_RESULTS),
      truncated: sortedNames.length > MAX_RESULTS,
    });
  } catch (error) {
    const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
    return jsonResponse(
      { error: timedOut ? "source_timeout" : "source_unavailable" },
      timedOut ? 504 : 502,
    );
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/recon") {
      return lookupCertificateNames(request);
    }
    if (env?.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not found", { status: 404 });
  },
};
