# @seamless-auth/core

[![npm version](https://img.shields.io/npm/v/@seamless-auth/core.svg)](https://www.npmjs.com/package/@seamless-auth/core)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](#license "License")

### Seamless Auth – Core

`@seamless-auth/core` contains the **framework-agnostic authentication logic** that powers the Seamless Auth ecosystem.

It is designed to be:

- deterministic
- auditable
- testable
- independent of any web framework

If you are building a custom adapter (Express, Fastify, Next.js, Hono, etc.), this is the package you integrate with.

## Start here

New to Seamless Auth? The [self-hosted quickstart](https://docs.seamlessauth.com/start/quickstart/) runs the full stack locally with Docker. If Seamless hosts your auth instance, follow the [managed quickstart](https://docs.seamlessauth.com/start/managed-quickstart/) instead. The [compatibility matrix](https://docs.seamlessauth.com/build/ecosystem/#compatibility-matrix) lists which package versions work together.

---

## What This Package Is

- Core authentication state machine
- Cookie validation and refresh logic
- Service-token–based API ↔ Auth Server communication
- Framework-agnostic OAuth provider discovery/start/callback helpers
- Stateless, cryptographically verifiable flows

This package **does not**:

- depend on Express or any framework
- read environment variables
- set cookies or headers directly
- manage HTTP requests or responses

---

## Who Should Use This

You should use `@seamless-auth/core` if:

- You are building a backend adapter
- You want full control over your HTTP layer
- You are integrating Seamless Auth into a non-Express runtime
- You want to audit or extend authentication behavior

If you are using Express, you probably want:

```
@seamless-auth/express
```

---

## Design Principles

- **Explicit trust boundaries**  
   Browser cookies are never forwarded upstream.

- **Stateless by default**  
   All session data is encoded and signed.

- **Short-lived assertions**  
   Service tokens are minimal and ephemeral.

- **No hidden magic**  
   All inputs are explicit.

---

## Core Concepts

### Identity States

- **Unauthenticated**
- **Pre-authenticated** (OTP / WebAuthn in progress)
- **Authenticated** (access cookie issued)

Core helpers enforce transitions between these states.

---

## Public API (Overview)

Everything below is available from the package root. The `./handlers/*` subpaths
remain for direct imports.

**Sessions and cookies**

- `ensureCookies(...)` – validates and refreshes session cookies
- `refreshAccessToken(...)` – rotates expired access sessions from a refresh cookie
- `refreshBearerSession(...)` – rotates a session from a raw refresh token, for bearer transport
- `refreshHandler(...)` – the `POST /refresh` route, in either transport
- `sessionResult(...)` – an upstream session as a handler result: cookies for cookie transport, the body whole for bearer
- `resolveAuthTransport(...)` / `AUTH_TRANSPORT_HEADER` – selects cookie or bearer transport for a request
- `verifyCookieJwt(...)` – verifies signed cookie payloads
- `verifyRefreshCookie(...)` – verifies a refresh cookie, returning `null` on failure
- `verifySignedAuthResponse(...)` – verifies an auth API response signature against its JWKS
  (an optional fourth argument, `authServerIssuer`, is the expected `iss`; it defaults to `authServerUrl`)
- `verifyAccessToken(...)` – verifies an auth API access token against its JWKS, requiring `typ: "access"`
  (takes the same optional `authServerIssuer` argument)
- `extractBearerToken(...)` – reads the token out of an `Authorization: Bearer` header
- `AuthServerIssuerOption` – the optional `authServerIssuer` that `getSeamlessUser`, the bearer
  guards, `sessionResult`, `issueSessionCookies`, and the session-issuing handlers take. It is the
  expected `iss` of the auth server's tokens and defaults to `authServerUrl`. Set it when the auth
  server is reached at another URL than the issuer it advertises, for example a host-run app
  against the Docker stack (`http://auth:5312`). Requests and key fetches still use `authServerUrl`.
  The auth API sets `aud` to its issuer as well, so pass the same value as `audience`.
- `getSeamlessUser(...)` – resolves the hydrated user, typed as `SeamlessUser | null`, from a cookie or a bearer token
- `hasScopedRole(...)` – checks scoped role grants such as `admin:read`

**Guards**

- `authenticateCookie(...)` – verifies an access cookie into a session
- `authenticateBearer(...)` – verifies a bearer access token into a session
- `authenticateRequest(...)` – the cookie when present, otherwise the bearer token when enabled
- `authorizeRoles(...)` – role check against an authenticated session
- `authorizePermissions(...)`: permission check against an authenticated session, with the live read for a token that omits its permissions
- `checkOrigin(...)` – cross-site request check for state-changing requests, whatever the `SameSite` setting
- `checkContentType(...)` – refuses a state-changing request a form or `no-cors` fetch could send without a CORS preflight

**Building an adapter**

- `applyResult(result, adapter, opts)` – turns a handler result into a response
- `applyCookies(result, adapter, opts)` – cookie instructions only, for middleware
- `ResponseAdapter` – the three methods an adapter provides: `setCookie`, `clearCookie`, `send`
- `proxyRequest(...)` – forwards a request to the auth API and returns its status and body
- `checkProxyIdentity(...)` – checks a request carries the session a proxied route requires
- `buildQueryString(...)` / `buildUpstreamUrl(...)` – build an upstream URL
- `signSessionCookie(...)` / `resolveCookieSameSite(...)` – cookie format and policy
- `authFetch(...)` – calls the auth API with the adapter's headers and a tolerant `json()`. A call
  that cannot reach the API or takes longer than `timeoutMs` (15 seconds by default) resolves to
  `502 {"error":"upstream_unavailable"}`

**The adapter manifest**

The auth API publishes, at `ADAPTER_MANIFEST_PATH` (`/.well-known/seamless-adapter.json`), which
token each route takes and which tokens its response issues or clears. Adapters serve every route it
lists that they have no handler of their own for, so a new API route works without a new release
of this package.

- `createAdapterManifestSource({ authServerUrl, fetchManifest })` – fetches the manifest once,
  falling back to the copy bundled with this version (`fetchManifest: false` uses only that copy).
  The manifest is not signed, so it is taken only from `authServerUrl` itself (redirects are not
  followed), only over https when `NODE_ENV` is `production` (plain http only to `localhost`,
  `127.0.0.1` or `[::1]`), only up to 1 MiB, and only when its `apiVersion` is not older than the
  bundled copy's. Set `fetchManifest: false` to pin route handling to the installed version
- `matchManifestRoute(manifest, method, path)` – finds the route and its path parameters
- `handleManifestRoute(input, opts)` – proxies a matched route: sends the held token it names, stores
  the session it issues, clears what it clears, and keeps tokens out of cookie-transport bodies
- `parseAdapterManifest(...)` / `buildManifestPath(...)` – validation and upstream path building
- `ensureCookies` takes optional `method` and `manifest`, and then loads the cookie the manifest names

**Reading bounded bodies**

- `readCappedBytes(stream, limit)` / `readCappedResponse(response, limit)` – read a body into memory,
  cancelling the stream and throwing `BodyTooLargeError` once it passes `limit` bytes, whatever
  `Content-Length` says

**Auth flow handlers**

`loginHandler`, `finishLoginHandler`, `registerHandler`, `finishRegisterHandler`,
`logoutHandler`, `meHandler`, `requestOtpHandler`, `verifyLoginOtpHandler`,
`verifyRegistrationOtpHandler`, `requestMagicLinkHandler`, `verifyMagicLinkHandler`,
`pollMagicLinkConfirmationHandler`, `switchOrganizationHandler`,
`listOAuthProvidersHandler`, `startOAuthLoginHandler`, `finishOAuthLoginHandler`.

`verifyMagicLinkHandler` takes an optional `authorization`, the pre-auth credential of the
browser opening the link. `magicLinkVerifyAuthorization` builds it from the signed pre-auth
cookie (cookie transport) or the client's `Authorization` header (bearer transport), and yields
nothing rather than failing when there is none or it does not verify.

**Admin and operations handlers**

User, session, auth-event, metrics, and system-config handlers, for example
`getUsersHandler`, `updateUserHandler`, `listSessionsHandler`,
`getAuthEventsHandler`, `getDashboardMetricsHandler`, and
`getAvailableRolesHandler`.

**Message delivery**

- `deliverAuthMessage(...)` – delivers an auth message through the configured transports
- `applyExternalDelivery(...)` – delivers the payload on a response body and strips it
- `stripDelivery(...)` – removes the delivery payload from a body

**Auth API contract**

- `SERVICE_TOKEN_ISSUER` / `SERVICE_TOKEN_AUDIENCE` – the fixed identity for M2M service tokens
- `AUTH_DELIVERY_MODE_HEADER` / `EXTERNAL_DELIVERY_MODE` / `EXTERNAL_DELIVERY_HEADERS`
- `DEV_JWKS_KID` – the placeholder `kid` for service tokens when an adapter's `jwksKid` is unset
- `createServiceToken(...)` / `buildExternalDeliveryAuthorization(...)` – mint service tokens

**Utilities**

- `assertSecretStrength(...)` / `assertSecrets(...)` – enforce the minimum secret length
- `redactSensitiveText(...)` – masks tokens, bearer values, and secrets before logging

Handlers return **descriptive results**, not HTTP responses. `applyResult` is what
turns one into a response, and it is the only place that decides how.

### Secret strength

`cookieSecret` and `serviceSecret` must be at least 32 characters (`MIN_SECRET_LENGTH`). A shorter
secret can be brute forced offline, which would let an attacker forge cookie sessions and service
tokens.

The check runs wherever a secret enters the core as configuration: `ensureCookies`,
`refreshAccessToken`, `getSeamlessUser`, and `createServiceToken` all throw on a missing or weak
secret. `verifyCookieJwt` and `verifyRefreshCookie` are low-level primitives and keep their
"return `null` on failure" contract unchanged.

Generate secrets with a CSPRNG, for example `openssl rand -base64 48`.

---

## Example (Adapter Pseudocode)

```ts
const result = await ensureCookies(
  { path, cookies },
  {
    authServerUrl,
    cookieSecret,
    serviceSecret,
    issuer,
    audience,
    keyId,
    accessCookieName,
    refreshCookieName,
    preAuthCookieName,
  },
);

if (result.setCookies) {
  // adapter applies cookies
}

if (result.type === "error") {
  // adapter sends HTTP error
}
```

---

## OAuth Helper Flow

The core OAuth helpers are designed for framework adapters. They do not redirect, set cookies, or
read secrets. They proxy to the Seamless Auth API and return plain result objects that your adapter
turns into HTTP responses.

```ts
const providers = await listOAuthProvidersHandler({
  authServerUrl: "https://auth.example.com",
});

const started = await startOAuthLoginHandler(
  {
    providerId: "google",
    body: {
      redirectUri: "https://app.example.com/oauth/callback",
      returnTo: "https://app.example.com/dashboard",
    },
  },
  { authServerUrl: "https://auth.example.com" },
);

const finished = await finishOAuthLoginHandler(
  {
    providerId: "google",
    body: {
      code: "provider-code",
      state: "signed-state-from-start",
    },
  },
  {
    authServerUrl: "https://auth.example.com",
    accessCookieName: "seamless-access",
    refreshCookieName: "seamless-refresh",
  },
);

if (finished.setCookies) {
  // adapter signs and applies access/refresh cookies
}
```

The Seamless Auth API handles state validation, provider token exchange, userinfo lookup, and
provider identity linking. Core and adapter code never store provider access tokens.

---

## Verify-only resource servers

`createResourceServer({ issuer, audience })` verifies the OpenID Provider's RFC 9068 access
tokens for an API that only receives them, with `authenticate`, `authorizeScopes`,
`authorizeRoles` and `stepUp` returning a `GuardRejection` (status, `errorCode`, `detail` and
`headers`, including the `WWW-Authenticate` challenge). `authenticate(authorization,
{ allowClients: false })` refuses a client credentials token (`isClient`) with
`403 user_required` and no challenge, the same shape as `insufficient_role`. The Express, Fastify and Next.js
adapters wrap it; their READMEs list the rules and responses. `tests/fixtures/verify-only`
holds the signed vectors every adapter, including Go, Python and Rust, is tested against, with
the script that generates them.

## Verifying webhooks

`verifyWebhook(rawBody, headers, { secret })` from `@seamless-auth/core/webhook` verifies a
Seamless webhook and returns the event typed with `WebhookEventSchema` from
`@seamless-auth/types`. The Express, Fastify and Next.js adapters wrap it (see their READMEs).
It lives on its own subpath so the main entry stays free of zod.

```ts
import { verifyWebhook, WebhookVerificationError } from "@seamless-auth/core/webhook";

try {
  const event = verifyWebhook(rawBody, headers, {
    secret: process.env.SEAMLESS_WEBHOOK_SECRET!,
  });
  if (event.type === "user.created") await provision(event.data.userId);
} catch (err) {
  if (err instanceof WebhookVerificationError) return reply(400, err.reason);
  throw err;
}
```

It follows Standard Webhooks, the way the auth API signs:

- `rawBody` is the body exactly as received, a string or bytes. The signature covers
  `${webhook-id}.${webhook-timestamp}.${body}`, so parsed and re-serialized JSON does not
  verify, and passing a parsed object throws a `TypeError`.
- `headers` is a Fetch `Headers` or a Node headers object.
- `secret` is the endpoint's `whsec_` secret, or an array of two while it rotates. Each `v1`
  signature in `webhook-signature` is checked against each secret with a constant-time
  comparison; entries of other versions are ignored.
- `webhook-timestamp` must be within 300 seconds of this clock, in either direction.
- The body is parsed only after the signature verifies.

A refused webhook throws `WebhookVerificationError` with a `reason`: `missing_header`,
`malformed_header` (empty, repeated or badly formed), `timestamp_out_of_tolerance`,
`unsupported_version` (no `v1` signature), `invalid_signature`, or `invalid_payload` (signed,
but not a known event). A secret that is not `whsec_` and base64, or more than two secrets,
throws a `TypeError`.

Delivery is at least once and unordered: dedupe on `event.id`, which equals `webhook-id` and
stays the same across retries.

## Scoped Roles

Core exports `hasScopedRole` and `roleGrantsAccess` for framework adapters and custom servers that
need the same authorization semantics as `@seamless-auth/express`.

```ts
import { hasScopedRole } from "@seamless-auth/core";

hasScopedRole(["admin:write"], "admin:read"); // true
hasScopedRole(["admin:read"], "admin:write"); // false
```

Plain roles remain backwards compatible. `admin` grants `admin:read` and `admin:write`, while
`admin:read` does not satisfy a plain `admin` check.

---

## Testing

All logic in this package is tested against compiled output (`dist/`),
ensuring behavior matches production runtime exactly.

---

## License

**Apache-2.0** © 2026 Fells Code LLC

This license ensures:

- transparency of security-critical code
- freedom to self-host and modify
- sustainability of the managed service offering

See [`LICENSE`](./LICENSE) for details.
