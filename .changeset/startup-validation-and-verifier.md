---
"@seamless-auth/core": minor
"@seamless-auth/express": minor
"@seamless-auth/fastify": minor
"@seamless-auth/nextjs": minor
---

Check the auth server settings at startup and tighten the first-party token verifier.

Breaking: an adapter now refuses to start when

- `audience` is missing or empty, since an empty expected audience skipped the `aud` check on the signed sign-in responses;
- `authServerUrl` is not an http or https URL, or is plain http to a host other than loopback while `NODE_ENV` is `production` (outside production it warns);
- `cookieSecure` is `false` while `NODE_ENV` is `production`. That mode drops the `Secure` attribute and accepts placeholder secrets, so it stays for local HTTP development only.

Only the literal loopback hosts `localhost`, `127.0.0.1` and `[::1]` count as loopback. A deployment that reaches the API by an internal name such as `http://auth-api:5312` must switch it to https before running with `NODE_ENV=production`; `next start` sets that value, so a local Next.js production build against a container needs https or a loopback URL too. The same `authServerUrl` and `audience` checks now run when `requireAuth`, `requireRole` and `requirePermission` are created in every adapter, and Express `createEnsureCookiesMiddleware` runs the full startup check.

`assertAdapterConfig` and `assertAuthServerConfig` are exported from `@seamless-auth/core` for custom integrations.

Access tokens and signed sign-in responses verified against the auth server's JWKS must now carry a `kid` header and an `exp` claim, and are checked with 5 seconds of clock tolerance, matching the resource server and the Go, Python and Rust adapters. The auth API already issues both, so no deployed token is affected. `verifySignedAuthResponse` returns `null` for an empty audience or auth server URL instead of verifying loosely.
