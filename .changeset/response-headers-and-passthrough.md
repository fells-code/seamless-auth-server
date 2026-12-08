---
"@seamless-auth/core": patch
"@seamless-auth/express": patch
"@seamless-auth/fastify": patch
"@seamless-auth/nextjs": patch
---

Mark every auth route response `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` in all adapters, not only Next.js. `applyResult` sets both through a new optional `setHeader` on `ResponseAdapter`, which the Express, Fastify and Next.js adapters implement. The Express and Fastify session middleware set both on the error it answers with too, since that response can carry rotated cookies.

A route the adapter passes through as bytes (a CSV report or an NDJSON export) now keeps the upstream media type only when it is `text/csv`, `application/x-ndjson`, `application/ndjson` or `application/octet-stream`, rebuilt with at most its `charset`; anything else is sent as `application/octet-stream`. The body is always sent as `Content-Disposition: attachment`, keeping the upstream file name, and the upstream `Cache-Control` is no longer forwarded. `proxyRequest({ raw: true })` now parses a JSON answer, such as an error, instead of passing it through as bytes, matching the manifest routes.
