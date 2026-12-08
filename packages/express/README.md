# @seamless-auth/express

[![npm version](https://img.shields.io/npm/v/@seamless-auth/express.svg)](https://www.npmjs.com/package/@seamless-auth/express)
[![test coverage](https://img.shields.io/badge/coverage-coming%20soon-lightgrey)](#testing)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](#license)

### Seamless Auth – Express Adapter

A secure, passwordless **server-side adapter** for Express that connects your API to a private **Seamless Auth Server**.

This package:

- Proxies authentication flows
- Manages signed, HttpOnly session cookies
- Enforces authentication and authorization in your API
- Handles all API ↔ Auth Server communication via short-lived service tokens
- Proxies optional OAuth login flows and converts successful callbacks into app cookies
- Establishes the initializer surface for adopter-supplied auth messaging

> **npm:** https://www.npmjs.com/package/@seamless-auth/express  
> **Docs:** https://docs.seamlessauth.com  
> **Repo:** https://github.com/fells-code/seamless-auth-server

Pair this with:

- **React SDK:** https://github.com/fells-code/seamless-auth-js
- **Starter app:** https://github.com/fells-code/seamless-cli

## Start here

New to Seamless Auth? The [self-hosted quickstart](https://docs.seamlessauth.com/start/quickstart/) runs the full stack locally with Docker. If Seamless hosts your auth instance, follow the [managed quickstart](https://docs.seamlessauth.com/start/managed-quickstart/) instead. The [compatibility matrix](https://docs.seamlessauth.com/build/ecosystem/#compatibility-matrix) lists which package versions work together.

---

## Installation

```bash
npm install @seamless-auth/express
# or
yarn add @seamless-auth/express
```

---

## Quick Start

```ts
import express from "express";
import cookieParser from "cookie-parser";
import {
  createSeamlessAuthServer,
  createSeamlessConsoleProxy,
  requireAuth,
  requireRole,
} from "@seamless-auth/express";

const app = express();
app.use(express.json());
app.use(cookieParser());

// Mount Seamless Auth routes
app.use(
  "/auth",
  createSeamlessAuthServer({
    authServerUrl: process.env.AUTH_SERVER_URL!,
    cookieSecret: process.env.COOKIE_SECRET!,
    serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
    audience: process.env.AUTH_SERVER_URL!,
  }),
);

// Serve the Seamless admin dashboard on the same origin as /auth
app.use(
  "/console",
  createSeamlessConsoleProxy({
    authServerUrl: process.env.AUTH_SERVER_URL!,
  }),
);

// Everything below requires authentication
app.use(
  requireAuth({
    cookieSecret: process.env.COOKIE_SECRET!,
    authServerUrl: process.env.AUTH_SERVER_URL!,
    audience: process.env.AUTH_SERVER_URL!,
  }),
);

app.get("/api/me", (req, res) => {
  res.json({ user: req.user });
});

app.get("/admin", requireRole("admin"), (req, res) => {
  res.json({ message: "Welcome admin!" });
});

app.listen(5000, () => console.log("API running on http://localhost:5000"));
```

---

## Overview

`@seamless-auth/express` lets your backend API act as the **security boundary** for authentication and authorization.

Your API:

- owns user session cookies
- verifies identity locally
- asserts identity upstream using service tokens
- never forwards browser cookies to the Auth Server

This keeps trust boundaries clean and auditable.

---

## Architecture

```
[Frontend App]
     │
     ▼
[Your Express API]
   ├─ createSeamlessAuthServer()  ← mounts /auth routes
   ├─ requireAuth()               ← verifies access cookie
   ├─ requireRole("admin")        ← role-based guard
   └─ getSeamlessUser()           ← optional user hydration
     │
     ▼
[Private Seamless Auth Server]
```

---

## Configuration

This adapter reads no environment variables. Every setting is passed explicitly as an option to
`createSeamlessAuthServer`, `createSeamlessConsoleProxy`, or `requireAuth`, so configuration is
visible at the call site and testable without mutating the environment.

Adopters typically source the secrets from their own environment and pass them in:

| Option          | Required | Description                                                    |
| --------------- | -------- | -------------------------------------------------------------- |
| `authServerUrl` | yes      | Base URL of your Seamless Auth Server                          |
| `cookieSecret`  | yes      | Secret used to sign the adapter's session cookies (min 32 chars) |
| `serviceSecret` | yes      | Shared machine-to-machine secret, must match the auth server   |
| `audience`      | yes      | Expected `aud` on auth-server tokens: the auth server's `ISSUER`, so `authServerUrl` or the same value as `authServerIssuer` |
| `authServerIssuer` | no    | Expected `iss` on auth-server tokens; defaults to `authServerUrl` (see below) |

See [`createSeamlessAuthServer(options)`](#createseamlessauthserveroptions) below for the optional
settings (cookie names, cookie security, `jwksKid`, messaging).

### The expected issuer: `authServerUrl` or `authServerIssuer`

The adapter verifies signed auth-server responses and bearer access tokens by requiring the token's
`iss` claim to equal the expected issuer exactly. The auth server stamps `iss` from its own `ISSUER`
environment variable. By default the expected issuer is `authServerUrl`, so the two must be
identical strings, including scheme, host, port, and any trailing slash.

They differ when the adapter reaches the auth server at another address than the one it advertises
(a service name, a private load balancer, or `localhost` on the host against a Docker stack whose
auth server signs as `http://auth:5312`). Set `authServerIssuer` to the auth server's `ISSUER` in
that case. Requests still go to `authServerUrl`, and the key set is still fetched from it; only the
`iss` check reads `authServerIssuer`.

The auth server also sets `aud` to its `ISSUER`, and `audience` is what the adapter checks `aud`
against. So with `authServerIssuer` set, set `audience` to the same value:

```ts
createSeamlessAuthServer({
  authServerUrl: "http://localhost:5312",
  authServerIssuer: "http://auth:5312",
  audience: "http://auth:5312",
  // ...
});
```

Without it, verification fails on every login, and because the check fails closed the only symptom
is a generic `[SeamlessAuth] Failed to verify signed auth response.` log line with no mention of the
mismatch. If logins fail that way, compare the expected issuer against the auth server's `ISSUER`
before looking anywhere else.

---

## API Reference

### `createSeamlessAuthServer(options)`

Mounts an Express router that exposes the full Seamless Auth flow under `/auth`.

Routes include:

- `/auth/login`
- `/auth/oauth/providers`
- `/auth/oauth/:providerId/start`
- `/auth/oauth/:providerId/callback`
- `/auth/webAuthn/*`
- `/auth/step-up/*`
- `/auth/totp/*` (enrollment, disable, status, and `verify-mfa` step-up)
- `/auth/registration/*`
- `/auth/users/me`
- `DELETE /auth/logout` for the current session
- `DELETE /auth/logout/all` for every session owned by the current user
- `DELETE /auth/users/delete` to delete the signed-in user's own account. It answers with the auth
  API's body and clears the session cookies the way `/logout` does; the SDK's `deleteUser()` calls it
- `POST /auth/magic-link` to request a magic-link email
- `GET /auth/magic-link/verify/:token` to open a magic link. It sends the browser's pre-auth
  session along when it has one, so the auth API can recognise the device that asked for the link.
  A browser without one is still answered: opened on another device, the link is not used up and
  the answer is `409 { "error": "confirmation_required", "message", "requestedFrom": { "deviceClass",
  "requestedAt" } }`, so the page can ask the person to approve the sign-in
- `POST /auth/magic-link/verify/:token/confirm` to approve that sign-in. The token in the path is
  the only credential it needs
- `POST /auth/otp/generate-phone-otp`, `-email-otp`, and their `-login-` variants to send an OTP

`GET /auth/logout` and `GET /auth/magic-link` were removed, and the four
`GET /auth/otp/generate-*` routes are now POST only. All were state-changing
routes reachable as simple cross-site requests (an `<img src>` on any page could
revoke every session, trigger magic-link emails, or send unbounded OTP SMS and
email). Use `DELETE /auth/logout/all`, `POST /auth/magic-link`, and the POST
generate routes instead.

**Options**

```ts
{
  authServerUrl: string;   // required
  cookieSecret: string;    // required (min 32 chars)
  serviceSecret: string;   // required (min 32 chars)
  audience: string;        // required, expected `aud`: the auth server's ISSUER
  authServerIssuer?: string; // optional, expected `iss` (defaults to authServerUrl)
  jwksKid?: string;        // optional, kid header on service tokens (defaults to "dev-main", warns)
  cookieDomain?: string;  // optional (defaults to host)
  cookieSecure?: boolean;  // optional (defaults to true)
  cookieSameSite?: "lax" | "none" | "strict";  // optional
  allowedOrigins?: string[];  // optional (older-browser Origin fallback, see Cookie security)
  resolveClientIp?: (req) => string | undefined;  // optional (see Client IP forwarding)
  accessCookieName?: string;
  registrationCookieName?: string;
  refreshCookieName?: string;
  preAuthCookieName?: string;
  messaging?: {
    email?: EmailTransport;
    sms?: SmsTransport;
    handlers?: Partial<AuthMessagingHandlers>;
    overrides?: AuthMessageOverrides;
  };
}
```

#### Secret strength

`cookieSecret` and `serviceSecret` are validated at startup. Each must be at least 32 characters,
otherwise `createSeamlessAuthServer` (and `createEnsureCookiesMiddleware`) throws before the router
is mounted. A short secret can be brute forced offline, which would let an attacker forge cookie
sessions and service tokens.

A known placeholder is refused the same way: `dev-only-cookie-signing-key-replace-me`,
`GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV`, or any value containing `replace-me`. Anyone who has read the
example can forge sessions with one. The router accepts a placeholder only with
`cookieSecure: false`, the local HTTP development mode. The insecure mode is itself refused when `NODE_ENV` is `production`.

`authServerUrl` must be https. Plain http is accepted for a loopback host
(`localhost`, `127.0.0.1`, `[::1]`), and for any other host only outside
production, with a warning. A service that reaches the API by an internal name
(`http://auth-api:5312`) must use https once `NODE_ENV` is `production`, and
`next start` sets it. `audience` must be set; an empty one would accept tokens
minted for any audience. `requireAuth` and the other guards run the same
`authServerUrl` and `audience` checks when they are created.

The length check also applies to the `cookieSecret` given to `requireAuth`, which throws when the guard is
constructed, and to `getSeamlessUser`, which validates through `@seamless-auth/core`.

Generate secrets with a CSPRNG, for example `openssl rand -base64 48`, and supply them through the
environment rather than source.

#### Service token key id

`jwksKid` is the `kid` header on the HS256 service tokens the adapter signs with `serviceSecret`
for its machine-to-machine calls to the auth server. It is not the auth server's RSA signing key,
and the auth server does not check it today. It is optional and falls back to the placeholder
`dev-main`. When it is omitted or set to `dev-main`, the adapter logs a startup warning, because
the placeholder usually means the value was never configured.

#### Client IP forwarding and `trust proxy`

The adapter forwards the end user's IP to the auth server as `x-seamless-client-ip`, alongside a
machine-to-machine service token that proves the call came from your backend. The auth server uses
that IP for rate limiting, lockout, anomaly detection, and audit records, so a caller who can choose
its own value can evade a rate limit or poison an audit trail.

The IP is derived from `req.ip`, which Express computes from your `trust proxy` setting. Configure
it as an explicit hop count or subnet, never blanket `true`:

```ts
// number of proxies between the client and this app
app.set("trust proxy", 1);

// or the addresses you actually trust
app.set("trust proxy", "10.0.0.0/8");
```

With `trust proxy` set to `true`, or to anything else that trusts every address (subnets that
together cover the whole address space, or a function that always returns `true`), Express takes
`req.ip` from the leftmost `X-Forwarded-For` entry, which any client can set. The adapter detects
that case, logs a warning, and forwards no client IP at all rather than forwarding an
attacker-chosen one.

If your topology cannot be expressed as a hop count or subnet, supply `resolveClientIp` and derive
the address yourself, for example from a load-balancer header you know is stripped at the edge:

```ts
createSeamlessAuthServer({
  // ...
  resolveClientIp: (req) => req.get("true-client-ip"),
});
```

The returned value must be a valid IP address, or it is dropped.

#### User agent forwarding

The adapter also forwards the browser's `User-Agent` as `x-seamless-client-user-agent`, under the
same service token. The auth server records it on every audit row and on the session, folds it into
a device class for its sign-in telemetry, and uses it for the magic link device binding. Unlike the
IP it needs no trust decision, since it is self-reported by the browser either way; it is trimmed
and capped at 512 characters. Without it the auth server only ever sees this adapter's own user
agent, and its breakdown by device class reads `unknown` for every sign-in.

#### Cookie security

Auth cookies are issued with `Secure` and `SameSite=Lax` by default, so a deployment that
forgets to set an environment variable still gets safe cookies. Cookie security is driven by
explicit options, never by ambient `NODE_ENV`.

- `cookieSecure` defaults to `true`. Set it to `false` only when serving the adapter over plain
  HTTP on a local development machine.
- `cookieSameSite` defaults to `lax`, which keeps the cookie off a cross-site request. Set it to
  `none` only when your browser app is on a different site from this adapter, and keep
  `cookieSecure` on, since browsers reject `SameSite=None` without `Secure`.

```ts
app.use(
  "/auth",
  createSeamlessAuthServer({
    authServerUrl: "https://identifier.seamlessauth.com",
    cookieSecret: process.env.COOKIE_SECRET,
    serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN,
    audience: "https://identifier.seamlessauth.com",
    // local HTTP dev only, never in a deployed environment
    cookieSecure: false,
  }),
);
```

#### Cross-site request protection

A session cookie rides any request the browser considers allowed by its
`SameSite` setting: every cross-site request for `None`, and every same-site
request (a sibling subdomain included) for `Lax` and `Strict`. So the router
guards state-changing requests whatever the cookie policy. This runs by default
and needs no configuration.

- The guard reads `Sec-Fetch-Site`, which current Chrome, Firefox, and Safari
  send and page JavaScript cannot forge. A non-safe request (anything other than
  `GET`, `HEAD`, or `OPTIONS`) is rejected with `403 { "error":
  "cross_site_request_blocked" }` when that header is `cross-site`, or any value
  the Fetch Metadata spec does not define. `same-origin` passes. A `same-site`
  call, and one with no `Sec-Fetch-Site` or with `none` that names an `Origin`,
  must come from an `Origin` whose host is the request's `Host` (the
  `X-Forwarded-Host` Express reports under `trust proxy`), or from a listed
  `Origin` when `allowedOrigins` is set.
- A non-safe request must also declare `Content-Type: application/json` or carry
  an `x-seamless-auth-transport` header (any value), even with no body, or it is
  rejected with `415 { "error": "unsupported_media_type" }`. An HTML form or a
  `no-cors` fetch can send neither, so this forces a CORS preflight. `POST
  /refresh`, `DELETE /logout` and `DELETE /logout/all` are exempt for now,
  because the browser client sends them bare; they still get the origin check.
- Safe methods are never gated, so `GET /magic-link/verify/:token` and the CORS
  preflight (`OPTIONS`) are unaffected. `POST /magic-link/verify/:token/confirm`
  is a state change and is guarded like any other, so serve the page that calls
  it from your own site.
- A literal `null` `Origin` (a sandboxed or opaque document) is refused
  whatever `Sec-Fetch-Site` and `allowedOrigins` say.
- A caller that sends neither `Origin` nor `Sec-Fetch-Site`, such as a
  server-to-server request, passes the origin check, but still needs the JSON
  content type or the transport header.

`allowedOrigins` is an opt-in `Origin` allowlist. When it is set, the request
`Origin` must appear in the list for a state-changing request that is
`same-site`, and for one from an older browser that sends no `Sec-Fetch-Site`;
otherwise the request is rejected. `same-site` covers every subdomain of your
registrable domain, so without the list a page on a sibling subdomain can send
a request that carries your cookie. A `same-origin` request always passes. An
empty list is a configured list: it admits no `same-site` request and no
metadata-free request that names an `Origin`. When `allowedOrigins` is unset,
those requests must come from an `Origin` whose host is the request's `Host`, so
a sibling subdomain is refused. Set the list when your browser app is served from
a different host than this adapter, or when a proxy in front of it rewrites
`Host` and Express does not trust that proxy's `X-Forwarded-Host`:

```ts
app.use(
  "/auth",
  createSeamlessAuthServer({
    authServerUrl: "https://identifier.seamlessauth.com",
    cookieSecret: process.env.COOKIE_SECRET,
    serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN,
    audience: "https://identifier.seamlessauth.com",
    allowedOrigins: ["https://app.example.com"],
  }),
);
```

`messaging` is the initializer-facing contract for adopter-supplied auth messaging capabilities.

When `messaging` is provided, `@seamless-auth/express` requests external-delivery payloads from the upstream auth server for auth-message flows and completes delivery locally through the configured transports or handlers. These payloads contain OTPs or one-time links and are stripped before the adapter responds to the browser.

This currently applies to:

- OTP email
- OTP SMS (both carry `purpose: "account_recovery"` for an account recovery code, and the
  default wording says so)
- magic-link email
- account notices (`account_notice_email`, `account_notice_sms`) on routes the API's manifest
  marks `notices: true`, today `POST /recovery/verify`

Account notices tell the owner about something that happened to the account, such as account
recovery being requested, and can carry a `cancelUrl`. That link holds a credential, so it goes
only to the notice's recipient and is never logged. The adapter lists the notice kinds it can
send in `x-seamless-auth-delivery-kinds` (email when `email` or `handlers.sendAccountNoticeEmail`
is set, SMS likewise), and the auth API sends the rest itself. The API counts a returned notice
as the owner having been told, so if none of them goes out the adapter cancels the recovery
request with the link's token and answers `503 recovery_notice_failed`, as the API would.
Customize them with `handlers.sendAccountNoticeEmail` / `sendAccountNoticeSms` or
`overrides.accountNoticeEmail` / `accountNoticeSms`; the default sends the API's text as is.

External delivery is a credentialed request. The adapter mints a short-lived service token from `serviceSecret`, and the auth server withholds the delivery payload if that token does not validate. `serviceSecret` must therefore match the auth server's `API_SERVICE_TOKEN` in every environment, including local development. If it does not, auth-message routes still return a success response but no message is delivered, so the adapter logs a warning whenever it requests external delivery and receives no payload back.

The auth server reads the secret from `API_SERVICE_TOKEN`, and the examples here read it in the app from `SEAMLESS_SERVICE_TOKEN`; both hold the same value.

---

### `createSeamlessConsoleProxy(options)`

Mounts an Express router that reverse-proxies the Seamless admin dashboard SPA. Mount it at
top-level `/console`, as a sibling of the `/auth` mount, so the dashboard loads from the same
origin that exposes this adapter's cookie-based `/auth/*` endpoints:

```ts
app.use("/auth", createSeamlessAuthServer(opts));
app.use(
  "/console",
  createSeamlessConsoleProxy({ authServerUrl: opts.authServerUrl }),
);
```

The dashboard is built same-origin (base path `/console`, React Router basename `/console`) and
still speaks the adapter contract: it calls `<origin>/auth<path>` with `credentials: "include"`.
It must therefore be served from the origin that exposes this adapter, which this proxy provides
by forwarding `/console` to the auth API's `/console`.

**Requirements**

- Use the same-origin `/console` dashboard build, not the bare auth API build.
- The auth API (`seamless-auth-api`) must have `SERVE_ADMIN_DASHBOARD` enabled (its default) so it
  serves the SPA at `/console`. When disabled upstream, the proxy forwards the upstream `404`.

**Behavior**

- Reverse-proxies `GET` and `HEAD` requests for the mounted subtree to
  `${authServerUrl}${basePath}${subpath}`, forwarding the upstream status and copying
  `content-type`, `cache-control`, `etag`, and `last-modified`. SPA history fallback and cache
  headers are the auth API's responsibility, so the proxy forwards whatever the upstream returns,
  including its `404`s.
- Rejects requests that would escape the console subtree (such as `/console/../admin/users`) with
  a `400` so they never reach the auth API's admin routes.
- Never forwards the incoming `Cookie` or `Authorization` header upstream; static assets need
  neither, and this avoids leaking the adapter session.
- Other HTTP methods receive `405`, and a request body is ignored.
- Returns `502` when the auth API is unreachable.

**Options**

```ts
{
  authServerUrl: string;  // required, base URL of the Seamless Auth API serving /console
  basePath?: string;      // optional, defaults to "/console"
}
```

---

### OAuth Login Routes

When OAuth is enabled in the Seamless Auth API system config, the Express adapter exposes the
provider flow under your mounted `/auth` path:

- `GET /auth/oauth/providers` returns public provider metadata such as `id`, `name`, and scopes.
- `POST /auth/oauth/:providerId/start` returns a signed `state` and provider `authorizationUrl`.
- `POST /auth/oauth/:providerId/callback` accepts the provider `code` and `state`, then sets the
  same signed access/refresh cookies as passkey, OTP, or magic-link login.

Example OAuth start from a browser:

```ts
const result = await fetch("/auth/oauth/google/start", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    redirectUri: `${window.location.origin}/oauth/callback`,
    returnTo: `${window.location.origin}/dashboard`,
  }),
}).then((response) => response.json());

window.location.assign(result.authorizationUrl);
```

Example callback page:

```ts
const params = new URLSearchParams(window.location.search);

const response = await fetch("/auth/oauth/google/callback", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    code: params.get("code"),
    state: params.get("state"),
  }),
});

if (response.ok) {
  window.location.assign("/dashboard");
}
```

Provider configuration belongs on the Seamless Auth API, not in the Express adapter. Configure
`LOGIN_METHODS` to include `oauth`, add `oauth_providers`, and store provider client secrets in
server environment variables referenced by `clientSecretEnv`.

Provider access tokens are never stored in adapter cookies or returned to the frontend.

---

### Bearer Transport for Native Clients

Browsers get the cookie contract above: the adapter holds the auth API's tokens in signed
`httpOnly` cookies and the page never sees them. A native app has no cookie jar, so the same
routes serve a second contract when the request carries the header
`x-seamless-auth-transport: bearer`:

- The client presents the token a route needs in `Authorization: Bearer`. Pre-auth routes (OTP,
  passkey login, magic link) take the ephemeral token that `/login` or `/registration/register`
  returned; access routes take the access token. The adapter forwards it to the auth API as-is.
- Session-issuing responses come back whole, `token` and `refreshToken` included, and no
  `Set-Cookie` is written. The adapter still verifies the auth API's signature on the access token
  before handing the body back.
- `POST /auth/refresh` rotates the session: send `Authorization: Bearer <refreshToken>` and store
  the pair in the response. The auth API rotates refresh tokens and treats a replayed one as theft
  (revoking the whole chain, `401 { "error": "refresh_token_reused" }`), so refresh once at a time.
  Concurrent rotations of the same token that reach the adapter together are collapsed into one
  upstream call. One that arrives after that rotation completed goes to the auth API as a replay,
  however soon after.
- Message delivery, client IP and user agent forwarding, and the service token behave exactly as
  in cookie transport, since the adapter attaches them regardless of how the client carries its
  session.

The header rather than the presence of `Authorization` selects the transport, because the first
request of a flow carries no token in either. Cookie transport is unchanged for requests without
the header.

```ts
const headers = { "x-seamless-auth-transport": "bearer", "Content-Type": "application/json" };

const started = await fetch("/auth/login", {
  method: "POST",
  headers,
  body: JSON.stringify({ identifier: "user@example.com" }),
}).then((r) => r.json());
// started.token is the ephemeral token for the rest of the flow

const session = await fetch("/auth/otp/verify-login-email-otp", {
  method: "POST",
  headers: { ...headers, Authorization: `Bearer ${started.token}` },
  body: JSON.stringify({ token: code }),
}).then((r) => r.json());
// session.token (access) and session.refreshToken: keep them in the platform keystore

const rotated = await fetch("/auth/refresh", {
  method: "POST",
  headers: { ...headers, Authorization: `Bearer ${session.refreshToken}` },
}).then((r) => r.json());
```

To accept the same access token on your own routes, configure
[`requireAuth`](#requireauthoptions) with `authServerUrl` and `audience`.

`POST /auth/refresh` also works in cookie transport, rotating the refresh cookie into fresh
session cookies, for a browser client that wants an explicit refresh rather than the silent one.
Browser tabs share one refresh cookie, so cookie transport also shares a completed rotation for 5
seconds: a request presenting the old refresh cookie within 5 seconds of a successful rotation gets
that rotated session without calling the auth API. After 5 seconds the old cookie goes to the auth
API as a replay. A failed rotation is never shared.

---

### Admin Hardening Routes

When mounted under `/auth`, the adapter proxies the admin hardening endpoints used by the
Seamless Auth dashboard:

- `DELETE /auth/admin/sessions/by-id/:id`
- `DELETE /auth/admin/sessions/:userId/revoke-all`
- `POST /auth/admin/users/:userId/recovery/device-replacement`

The device-replacement endpoint requires the current admin session to have fresh step-up
authentication in the Seamless Auth API.

---

### `requireAuth(options)`

Express middleware that verifies the request's Seamless Auth session and attaches the decoded user
payload to `req.user`. Two credentials are understood:

- the signed access cookie the `/auth` router issues to browsers;
- the auth API's own access token in `Authorization: Bearer`, which is how a native client with no
  cookie jar authenticates.

Either way the access token (the one inside the cookie, or the bearer one) is verified against the
auth API's JWKS (issuer, audience, expiry, and `typ: "access"`, so a sign-in flow's ephemeral token
is refused), and the session's roles, permissions and organization come from it.

A cookie takes precedence when both are present. `cookieSecret` is required and must match the
secret given to `createSeamlessAuthServer`. This guard does not attempt token refresh; silent
refresh is handled by the `/auth` router's `ensureCookies` middleware for cookies, and a bearer
client refreshes through `POST /auth/refresh` itself.

```ts
const guard = requireAuth({
  cookieSecret: process.env.COOKIE_SECRET!,
  authServerUrl: process.env.AUTH_SERVER_URL!,
  audience: process.env.AUTH_SERVER_URL!,
});

app.get("/api/profile", guard, (req, res) => {
  res.json({ user: req.user });
});
```

**Options**

```ts
{
  cookieSecret: string;    // required, must match createSeamlessAuthServer
  cookieName?: string;     // optional (defaults to "seamless-access")
  authServerUrl: string;   // required, the auth API whose JWKS verifies access tokens
  audience: string;        // required, expected `aud`: the auth server's ISSUER
  authServerIssuer?: string; // expected `iss` (defaults to authServerUrl)
  allowRecoverySession?: boolean; // accept a recovery session (default false)
  allowedOrigins?: string[]; // origin allowlist, as on createSeamlessAuthServer
}
```

On a cookie session the guard runs the same origin check as the auth router on a
state-changing request: a `cross-site` one or a literal `null` `Origin` is
refused with `403 { "error": "cross_site_request_blocked" }`, and with
a `same-site` one or one with no `Sec-Fetch-Site` must come from an `Origin`
whose host is the request's `Host`, or from a listed `Origin` when
`allowedOrigins` is set (pass the router's list). A bearer request is not
checked, since no browser attaches its token on its own. Your own routes need no
JSON content type.

A recovery session comes from account recovery or a recovery code, and its access token carries
`recovery: true`. It can only enroll a new passkey or authenticator app, so the guard refuses it
with `403 { "error": "enrollment_required" }` unless `allowRecoverySession` is set. Set it only on
routes that drive that enrollment. Once a factor is enrolled the auth API lifts the restriction.
In cookie transport the adapter rotates the session as soon as `POST /auth/webAuthn/register/finish`
or `POST /auth/totp/enroll/verify` succeeds from a recovery session, so the new access cookie drops
the claim at once. If that refresh fails the enrollment answer is unchanged and the next
`POST /auth/refresh` drops it instead. A bearer client holds its refresh token and calls
`/auth/refresh` itself.

With `authServerIssuer` set, pass the same value as `audience`: the auth API sets both `iss` and
`aud` to its `ISSUER`.

`authServerUrl` and `audience` are required, and the guard throws when it is constructed without
them. A cookie signed with `cookieSecret` alone cannot carry an identity, roles or permissions of
its own: the access token inside it must verify, and its `sub` must match the cookie's.

**`req.user` shape (`SeamlessAuthUser`)**

```ts
{
  id: string;
  roles: string[];
  email?: string;
  phone?: string | null;
  iat?: number;
  exp?: number;
  token?: string;
}
```

`id` is the user identifier, read from the access token's `sub` claim. Earlier versions also
exposed a duplicate `sub` field on `req.user`, which was removed in `@seamless-auth/express`
0.9.0. See [Migration](#migration-usersub-to-userid).

On the bearer path `email` and `phone` are not set, because the access token does not carry
them. Use [`getSeamlessUser`](#getseamlessuserreq-options) when a route needs the profile.

---

### `requireRole(role: string | string[])`

Role-based authorization middleware with scoped-role support.

Blocks requests when the authenticated user does not have the required role. Scoped roles use
colon-separated names such as `admin:read` and `admin:write`.

```ts
app.get("/admin/users", requireRole("admin:read"), (req, res) => {
  res.json({ users: [] });
});

app.post("/admin/users", requireRole("admin:write"), (req, res) => {
  res.json({ message: "User created" });
});
```

Compatibility rules:

- `admin` grants `admin:read` and `admin:write`
- `admin:write` grants `admin:read`
- `admin:read` does not grant write access or satisfy `requireRole("admin")`

`requireAuth` and `requireRole` refuse a request with these bodies:

| Refusal | Status | Body |
| --- | --- | --- |
| No session, an invalid or expired one, or a sign-in flow's ephemeral token | 401 | `{"error":"unauthenticated"}` |
| A recovery session, unless `allowRecoverySession: true` | 403 | `{"error":"enrollment_required"}` |
| A cookie request the origin check refuses (see `allowedOrigins`) | 403 | `{"error":"cross_site_request_blocked"}` |
| None of the roles granted, or no roles at all | 403 | `{"error":"insufficient_role"}` |

The body never names the user's roles or the required ones. These are the codes
the other Seamless Auth adapters answer with.

---

### `requirePermission(required: string | string[], options?)`

Permission-based authorization middleware, mounted after `requireAuth`. It needs the auth API at
v0.23, which puts permissions in the access token.

```ts
const guard = requireAuth({ cookieSecret, authServerUrl, audience });

app.get("/reports", guard, requirePermission("reports:read"), listReports);

app.post(
  "/invoices",
  guard,
  requirePermission(["invoices:write", "invoices:approve"], { match: "all" }),
  createInvoice,
);

// Bound to the route: lead with this form for a route that names an organization.
app.post(
  "/orgs/:organizationId/projects",
  guard,
  requirePermission("projects:write", { organizationParam: "organizationId" }),
  createProject,
);
```

| Option | Meaning |
| --- | --- |
| `match` | `"any"` (the default) needs one of the permissions, `"all"` needs every one. Each may come from either claim. |
| `organization` | `true` counts only the active organization's permissions, and refuses a token with no active organization. On its own this lets a token for organization A through on `/orgs/B/...`. |
| `organizationParam` | The route parameter naming the organization. Implies `organization`. The parameter must equal the active organization exactly; a missing one or a mismatch is a 403. |
| `authServerUrl` | Where to read a token that omits its permissions. Defaults to the `authServerUrl` on `requireAuth`. |

Matching is exact and case-sensitive, with no trimming, wildcards or implied grants, unlike a
role: `invoices:write` does not satisfy `invoices:read`. Without an organization option a
permission is held if it is in `permissions` or `organizationPermissions`. Organization roles
never count for `requireRole`.

When a user's permissions do not fit in the access token, the token carries `permissions_omitted`
instead, and the guard reads `GET {authServerUrl}/users/me/permissions` with the caller's token on
each such request. There is no caching and no retry. The URL only ever comes from your
configuration.

| Refusal | Status | Body |
| --- | --- | --- |
| No session on the request, or the live read answered 401 | 401 | `{"error":"unauthenticated"}` |
| The requirement is not met, or the required list is empty | 403 | `{"error":"insufficient_permission"}` |
| The live read failed, timed out or answered a malformed body, or no auth server URL is configured | 503 | `{"error":"permissions_unavailable"}` |

The body never names a permission. A missing URL also logs a warning saying what to set.

`req.user` carries `permissions`, `organizationRoles`, `organizationPermissions` and
`permissionsOmitted` whenever the token was read, cookie or bearer. `permissionsOmitted: true`
means the three lists say nothing, not that they are empty. `organizationId` is the verified
token's `org_id`.

A resource server has `api.requirePermission(required, options)` with the same rules, except that
`permissions_omitted` is a 403, not a live read, because the first-party endpoint refuses provider
tokens. Provider tokens do not carry these claims until seamless-auth-oidc-provider#47, so **this
guard denies every provider token today**.

Under the `/auth` router, a path that neither a route of its own nor the auth API's adapter
manifest lists answers `404 { "error": "not_found" }` as JSON, rather than falling through to
the application's own 404 handler.

### Logging

The adapter writes its warnings and errors through one logger, `console` by
default. `setSeamlessLogger` sends them elsewhere: anything with `warn(message)`
and `error(message)` works, including `pino` or a platform logger. Call it with
no argument to go back to `console`.

```ts
import { setSeamlessLogger } from "@seamless-auth/express";

setSeamlessLogger({
  warn: (message) => logger.warn(message),
  error: (message) => logger.error(message),
});
```


---

### `createResourceServer(options)`

Verify-only guards for an API that receives the OpenID Provider's access tokens: a backend for
a mobile or desktop app, or a service behind a gateway. It needs the provider's issuer and this
API's resource identifier, and nothing else: no cookie secret, service secret or `/auth` routes.

```ts
import { createResourceServer } from "@seamless-auth/express";

const api = createResourceServer({
  issuer: "https://login.example.com",
  audience: "https://api.example.com",
});

app.get("/orders", api.requireAuth(), api.requireScope("orders:read"), listOrders);
app.delete("/orders/:id", api.requireAuth(), api.requireRole("orders:write"), deleteOrder);
app.post(
  "/payouts",
  api.requireAuth(),
  api.requireStepUp({ acrValues: ["phr"], maxAge: 300 }),
  createPayout,
);
```

`requireAuth()` sets `req.user`. The other guards only trust a user it verified, so they cannot
be satisfied by a cookie session or anything else that set `req.user`.

`requireAuth({ allowClients: false })` refuses a client credentials token with
`403 { "error": "user_required" }`, after the token itself has verified (a bad token still gets
`401`). The guards mounted after it then only ever see a user, so put the option on
`requireAuth` rather than on `requireScope`, `requireRole` or `requireStepUp`:

```ts
app.get("/me/orders", api.requireAuth({ allowClients: false }), api.requireRole("member"), listMine);
```

Tokens are verified the same way in every Seamless adapter (Express, Fastify, Next.js, Go,
Python and Rust), held to shared signed test vectors:

- RS256 only, with header `typ` `at+jwt` (RFC 9068), a `kid` from the issuer's key set, and no
  `crit` header.
- `iss` equal to `issuer` exactly, `audience` in `aud`, `exp` required, 5 seconds of clock skew.
- `sub` and `client_id` present. A first-party Seamless session token never passes.
- A sender-constrained token (`cnf`) is refused unless you pass a `confirm` hook, which is
  where a DPoP proof check plugs in.

Keys come from `<issuer>/.well-known/openid-configuration` (its `issuer` must match, and its
`jwks_uri` must be https when the issuer is). Pass `jwksUri` to skip discovery. If discovery or
the key set cannot be fetched, the request gets `401 invalid_token`; nothing fails open.

| Refusal                    | Status | Body `error`                       | `WWW-Authenticate`                                                                 |
| -------------------------- | ------ | ---------------------------------- | ---------------------------------------------------------------------------------- |
| No bearer token            | 401    | `missing_token`                    | `Bearer`                                                                           |
| Token fails verification   | 401    | `invalid_token`                    | `Bearer error="invalid_token"`                                                     |
| Missing scope (all needed) | 403    | `insufficient_scope`, plus `scope` | `Bearer error="insufficient_scope", scope="..."`                                   |
| Client token, users only   | 403    | `user_required`                    | none                                                                               |
| Missing role (any one)     | 403    | `insufficient_role`                | none                                                                               |
| Step-up not met            | 401    | `insufficient_user_authentication` | RFC 9470 challenge with `error_description`, and `acr_values` / `max_age` if set   |

`requireStepUp` takes `acrValues` (any of, and `phr` is also met by `phrh`), `amr` (all of) and
`maxAge` (seconds since `auth_time`). A passkey within the last five minutes is
`{ acrValues: ["phr"], maxAge: 300 }`. The challenge tells the client which `acr_values` and
`max_age` to send the user back through the provider with.

The verified user has `id` (`sub`), `clientId`, `scopes`, `roles`, `sid`, `orgId`, `acr`, `amr`
and `authTime`. A client credentials token (`sub` equal to `client_id`) verifies too, with
`isClient` set to `true` and the client id in `id`, and fails role and step-up checks. Check
`isClient` before treating `id` as a user id, or pass `allowClients: false` to `requireAuth`.

---

### `requireWebhook(options)`

Verifies a Seamless webhook and puts the typed event on `req.webhook`. Import it from
`@seamless-auth/express/webhook`.

```ts
import express from "express";
import { requireWebhook } from "@seamless-auth/express/webhook";

const app = express();

// Before express.json(): the signature covers the raw bytes.
app.post(
  "/webhooks/seamless",
  requireWebhook({ secret: process.env.SEAMLESS_WEBHOOK_SECRET! }),
  async (req, res) => {
    const event = req.webhook!;
    if (event.type === "user.created") await provision(event.data.userId);
    res.sendStatus(204);
  },
);

app.use(express.json());
```

The middleware reads the body itself with `express.raw`, whatever the content type, and verifies
those bytes. A route that `express.json()` has already parsed cannot be verified: the request
fails with a `TypeError` passed to `next`, so mount the webhook route first. While the endpoint's
secret rotates, pass both: `secret: [newSecret, oldSecret]`. `limit` caps the body read
(default `"1mb"`).

A refused webhook gets `400 { "error": "invalid_webhook", "reason": "..." }`, with the reason
from `WebhookVerificationError`: `missing_header`, `malformed_header`,
`timestamp_out_of_tolerance`, `unsupported_version`, `invalid_signature` or `invalid_payload`.
The core README lists what each one means.

`verifyWebhook` and `WebhookVerificationError` are re-exported for a route that reads the body
its own way, such as `express.raw({ type: "application/json" })` followed by
`verifyWebhook(req.body, req.headers, { secret })`.

---

### `getSeamlessUser(req, options)`

Optional helper that calls the Auth Server to retrieve the **fully hydrated user object**.

This does **not** enforce authentication.

`options` is the same `SeamlessAuthServerOptions` object passed to
[`createSeamlessAuthServer`](#createseamlessauthserveroptions), so the usual pattern is to build the
options once and reuse them.

```ts
const authOptions = {
  authServerUrl: process.env.AUTH_SERVER_URL!,
  cookieSecret: process.env.COOKIE_SECRET!,
  serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
  audience: process.env.AUTH_AUDIENCE!,
};

app.use("/auth", createSeamlessAuthServer(authOptions));

const user = await getSeamlessUser(req, authOptions);
```

`cookieSecret` is required and must be at least 32 characters, otherwise the call throws. The
access cookie name is read from `accessCookieName` and defaults to `seamless-access`.

A request with no access cookie but an `Authorization: Bearer` access token from the auth API
resolves too: the token is verified against the auth API's JWKS using `authServerUrl`,
`audience`, and `authServerIssuer` from the options, then forwarded as the caller's identity. A request that carries
neither, or a token that fails verification, returns `null` without calling the auth server.

Returns `SeamlessUser | null`:

```ts
{
  id: string;
  email: string;
  phone: string | null;
  roles: string[];
  lastLogin?: string | null;          // ISO 8601, null before the first login
  activeOrganizationId?: string | null; // null when the session carries no org context
}
```

---

## Migration: `user.sub` to `user.id`

`@seamless-auth/express` 0.9.0 removes the `sub` field from `SeamlessAuthUser`. It was a duplicate
of `id`, always populated from the same access token claim.

Replace every read of `req.user.sub` with `req.user.id`:

```diff
-const userId = req.user.sub;
+const userId = req.user.id;
```

If you were coalescing across the two user sources, drop the fallback. Both `requireAuth` and
`getSeamlessUser` now expose the identifier as `id`:

```diff
-const userId = user.sub ?? user.id;
+const userId = user.id;
```

This does not affect the `sub` claim inside JWT payloads, which is unchanged.

---

## End-to-End Flow

1. **Frontend** → `/auth/login`
   API proxies request and sets a short-lived _pre-auth_ cookie.

2. **Frontend** → `/auth/webAuthn/login/finish`  
   API verifies response and sets a signed access cookie.

3. **API routes** → `/api/*`  
   `requireAuth()` verifies the cookie and attaches `req.user`.

For OAuth, the initial identifier step is replaced by `/auth/oauth/:providerId/start`; the callback
completion route sets the same authenticated cookies used by the rest of the adapter.

---

## Local Development

These variable names are yours to choose, since the adapter reads no environment variables. Define
whatever your app already uses and pass the values through as options:

```bash
AUTH_SERVER_URL=http://localhost:5312
COOKIE_SECRET=local-dev-cookie-secret-at-least-32-chars
SEAMLESS_SERVICE_TOKEN=local-dev-service-token-at-least-32-chars
```

```ts
app.use(
  "/auth",
  createSeamlessAuthServer({
    authServerUrl: process.env.AUTH_SERVER_URL!,
    cookieSecret: process.env.COOKIE_SECRET!,
    serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
    audience: process.env.AUTH_SERVER_URL!,
    // local HTTP only, never in a deployed environment
    cookieSecure: false,
  }),
);
```

---

## Testing

This package includes **Express smoke tests** using `supertest`.

Core authentication logic is tested separately in `@seamless-auth/core`.

---

## License

**Apache-2.0** © 2026 Fells Code LLC

This license ensures:

- transparency of security-critical code
- freedom to self-host and modify
- sustainability of the managed service offering

See [`LICENSE`](./LICENSE) for details.
