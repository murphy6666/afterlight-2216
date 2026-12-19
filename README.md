# AFTERLIGHT / 2216

A fictional, cyber-futurist small-business security self-check prototype inspired by the year 2216. It turns four self-reported answers into practical next-step suggestions.

## Optional passive recon

The page offers four choices:

- **crt.sh lookup** searches public Certificate Transparency records after a visitor enters a valid domain, confirms scope, and clicks the lookup button. The browser sends a bounded JSON `POST` to `/api/recon`; the domain is never placed in that request URL. The Worker queries only the fixed `crt.sh` JSON endpoint and returns deduplicated certificate names within the domain, capped at 250.
- **Subfinder** builds `subfinder -d <domain> -silent`; the page does not run it.
- **OWASP Amass** builds `amass enum --passive -d <domain>`; the page does not run it.
- **Self-check only** keeps the original checklist without a domain lookup or command.

The built-in lookup reads public certificate records only. It does not resolve, connect to, probe, or scan the domain or any returned hostname. Certificate records can be incomplete or out of date and do not establish that a hostname is currently active. The server validates domains, uses a fixed upstream host, rejects redirects, filters names to the requested domain, deduplicates results, and caps the display at 250 names.

### Data sharing

The built-in lookup sends the entered domain to Cloudflare, which hosts this page and Worker, and forwards a search query to [crt.sh](https://crt.sh/), a third-party Certificate Transparency search service. Cloudflare and crt.sh both receive the domain and may log it. The lookup runs only after the visitor's on-page confirmation and explicit button click. That checkbox is a self-attestation, not independent server-side verification. The app does not save the domain or results in its own storage; Cloudflare and crt.sh handle their own service logs.

The Subfinder and Amass choices only create copyable commands. If a visitor runs one, that tool contacts its configured data sources, which may also receive the domain. Review the tools' source policies and output before use.

Official tool references: [Subfinder overview](https://docs.projectdiscovery.io/opensource/subfinder/overview) · [OWASP Amass user guide](https://github.com/owasp-amass/amass/blob/master/doc/user_guide.md).

## Worker safeguards

`worker.mjs` accepts only a bounded JSON `POST` body containing `{ "domain": "..." }`; query-string lookup and other methods are refused. Requests are rate-limited to 30 per minute per client IP through Cloudflare's native Workers Rate Limiting binding. Cloudflare documents these limits as approximate and separately counted by location, so they can be exceeded and are not a strict global ceiling; people sharing a public IP can also share the limit. The numeric namespace in `wrangler.jsonc` must be unique within the owning Cloudflare account. If the binding is missing or fails, the lookup fails closed instead of contacting crt.sh.

The Worker caps request bodies at 1 KiB and streams upstream responses with a 2 MB byte ceiling and a 12-second timeout. It pins upstream requests to `https://crt.sh`, rejects redirects, and adds a restrictive Content Security Policy (hashes for the inline script and styles), Referrer-Policy, Permissions-Policy, HSTS, `nosniff`, and framing protections to HTML, API, and not-found responses. API responses are marked `no-store`.

## Run locally and deploy

Open `index.html` in a modern browser to use the self-check and command builders. The built-in lookup requires the Cloudflare Worker route in `worker.mjs`; it will not work from a `file://` URL or a static host without that route.

The Worker uses `wrangler.jsonc` and serves the deployment copy at `assets/index.html`. Before deploying after editing the root page, sync the asset copy with `cp index.html assets/index.html`, then deploy with Wrangler from this directory. The config retains the existing Worker name `afterlight-2216`.

Run the Worker safeguards tests with `node --test worker.test.mjs`.

## Privacy and scope

The four self-check answers stay in the browser and are not sent to the Worker. No accounts or target systems are accessed. Use only domains you own or have written authorization to assess. The built-in lookup is passive public-record search; the CLI choices are instructions for tools run separately by the visitor.
