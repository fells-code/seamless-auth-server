# @seamless-auth/fastify

Fastify adapter for [Seamless Auth](https://seamlessauth.com) passwordless
authentication.

It serves the Seamless Auth routes from your own backend and manages the session
cookies they depend on, so the browser talks to your origin and never holds a
token itself. The decisions all live in `@seamless-auth/core`; this package binds
them to Fastify.

## Start here

New to Seamless Auth? The [self-hosted quickstart](https://docs.seamlessauth.com/start/quickstart/) runs the full stack locally with Docker. If Seamless hosts your auth instance, follow the [managed quickstart](https://docs.seamlessauth.com/start/managed-quickstart/) instead. The [compatibility matrix](https://docs.seamlessauth.com/build/ecosystem/#compatibility-matrix) lists which package versions work together.

## Install

```sh
npm install @seamless-auth/fastify fastify
```

## Use

```ts
import Fastify from "fastify";
import seamlessAuth from "@seamless-auth/fastify";

const app = Fastify();

await app.register(seamlessAuth, {
  prefix: "/auth",
  authServerUrl: "https://identifier.seamlessauth.com",
  audience: "https://identifier.seamlessauth.com",
  cookieSecret: process.env.COOKIE_SECRET!,
  serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
  jwksKid: "2024-09-main",
});

await app.listen({ port: 3000 });
```

Register it under a prefix. Fastify's encapsulation keeps the cookie and origin
hooks scoped to those routes, so the rest of your application is untouched.
`@fastify/cookie` is registered for you inside the plugin.

`cookieSecret` and `serviceSecret` must be at least 32 characters and the
`serviceSecret` must match the auth API's. The auth server reads it from
`API_SERVICE_TOKEN` and the app from `SEAMLESS_SERVICE_TOKEN`, with the same value.
Both are checked at registration, so a
weak secret fails at startup rather than on the first request. A known
placeholder (`dev-only-cookie-signing-key-replace-me`,
`GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV`, or anything containing `replace-me`) is
refused too, unless `cookieSecure` is `false` for local HTTP development. The insecure mode is itself refused when `NODE_ENV` is `production`.

`authServerUrl` must be https. Plain http is accepted for a loopback host
(`localhost`, `127.0.0.1`, `[::1]`), and for any other host only outside
production, with a warning. A service that reaches the API by an internal name
(`http://auth-api:5312`) must use https once `NODE_ENV` is `production`, and
`next start` sets it. `audience` must be set; an empty one would accept tokens
minted for any audience. `requireAuth` and the other guards run the same
`authServerUrl` and `audience` checks when they are created.

## Guarding your own routes

`requireAuth` and `requireRole` are `preHandler` hooks and work anywhere, without
the plugin:

```ts
import { requireAuth, requireRole } from "@seamless-auth/fastify";

const authenticated = requireAuth({
  cookieSecret: process.env.COOKIE_SECRET!,
  authServerUrl: process.env.AUTH_SERVER_URL!,
  audience: process.env.AUTH_SERVER_URL!,
});

app.get("/api/me", { preHandler: authenticated }, async (req) => ({
  user: req.user,
}));

app.get(
  "/api/admin/reports",
  { preHandler: [authenticated, requireRole("admin:read")] },
  listReports,
);
```

`requirePermission` is the same kind of hook, for permissions. It needs the auth API at v0.23:

```ts
import { requirePermission } from "@seamless-auth/fastify";

app.get(
  "/reports",
  { preHandler: [authenticated, requirePermission("reports:read")] },
  listReports,
);

// Bound to the route: lead with this form for a route that names an organization.
app.post(
  "/orgs/:organizationId/projects",
  {
    preHandler: [
      authenticated,
      requirePermission("projects:write", { organizationParam: "organizationId" }),
    ],
  },
  createProject,
);
```

`match` is `"any"` (the default) or `"all"`. `organization: true` counts only the active
organization's permissions, and on its own lets a token for organization A through on
`/orgs/B/...`, so a route that names an organization should use `organizationParam`, which implies
it and must equal the active organization exactly. Matching is exact and case-sensitive, with no
wildcards or implied grants, and an empty list opens nothing. A refusal is
`403 { "error": "insufficient_permission" }`, naming no permissions.

A token whose permissions did not fit carries `permissions_omitted`, and the guard reads
`GET {authServerUrl}/users/me/permissions` with the caller's token, with no caching and no retry.
The URL comes from `requireAuth`, or from an `authServerUrl` option on `requirePermission`. A
failed read is
`503 { "error": "permissions_unavailable" }`, and a 401 from the read is the usual 401.

`request.user` carries `permissions`, `organizationRoles`, `organizationPermissions` and
`permissionsOmitted` whenever the token was read.

`requireAuth` verifies the request's session and puts it on `request.user`. It
understands the signed access cookie the plugin issues to browsers, and the auth
API's own access token in `Authorization: Bearer`, which is how a native client
with no cookie jar authenticates. Either way the access token (the one inside the
cookie, or the bearer one) is verified against the auth API's JWKS, including
`typ: "access"`, so a sign-in flow's ephemeral token is refused, and the
session's roles, permissions and organization come from it. A cookie signed with
`cookieSecret` alone cannot carry claims of its own. `authServerUrl` and
`audience` are required, and the guard throws when it is constructed without
them. The cookie wins when both are present. Pass `authServerIssuer` as well when the auth server signs under an issuer other
than `authServerUrl`, and set `audience` to that same value, since the auth API
uses its issuer as the audience too.

It does not refresh: silent refresh belongs to the plugin's own hook on the auth
routes, and a bearer client refreshes through `POST /auth/refresh` itself. Role
checks understand scoped names, so `admin` grants everything under it and
`admin:write` grants `admin:read`.

A recovery session, from account recovery or a recovery code, carries `recovery:
true` on its access token and can only enroll a new passkey or authenticator app.
`requireAuth` refuses it with `403 { "error": "enrollment_required" }` unless
`allowRecoverySession: true` is set, so set that only on the routes that drive the
enrollment. In cookie transport the plugin rotates the session as soon as
`POST /auth/webAuthn/register/finish` or `POST /auth/totp/enroll/verify` succeeds
from a recovery session, so the new access cookie drops the claim at once. If that
refresh fails, the next `POST /auth/refresh` drops it instead. A bearer client
calls `/auth/refresh` itself.

On a cookie session, `requireAuth` runs the same origin check as the plugin on a
state-changing request: a `cross-site` one or a literal `null` `Origin` is
refused, and a `same-site` one or one with no `Sec-Fetch-Site` must come from an
`Origin` whose host is the request's `Host`, or from a listed `Origin` when
`allowedOrigins` is set (pass the plugin's list). A bearer
request is not checked, since no browser attaches its token on its own. Your own
routes need no JSON content type.

| Refusal | Status | Body |
| --- | --- | --- |
| No session, an invalid or expired one, or a sign-in flow's ephemeral token | 401 | `{"error":"unauthenticated"}` |
| A recovery session, unless `allowRecoverySession: true` | 403 | `{"error":"enrollment_required"}` |
| A cookie request the origin check refuses (see `allowedOrigins`) | 403 | `{"error":"cross_site_request_blocked"}` |
| None of the roles granted, or no roles at all | 403 | `{"error":"insufficient_role"}` |

The body never names the user's roles or the required ones. These are the codes
the other Seamless Auth adapters answer with.

For the hydrated profile rather than the token payload, `getSeamlessUser(request, options)`
fetches it from the auth API and returns `SeamlessUser | null`. It resolves a cookie
session or a bearer access token, and returns `null` without calling the auth API when
the request carries neither or the token fails verification.

## Bearer transport for native clients

A native app has no cookie jar. When a request carries `x-seamless-auth-transport: bearer`
the same routes serve a bearer contract: the client presents the token a route needs in
`Authorization: Bearer` (the ephemeral token from `/login` on pre-auth routes, the access
token on access routes), session-issuing responses come back whole with `token` and
`refreshToken`, no `Set-Cookie` is written, and `POST /auth/refresh` rotates the session
from `Authorization: Bearer <refreshToken>`. Message delivery, client IP forwarding and the
service token behave as in cookie transport. Requests without the header are served exactly
as before. The Express README's "Bearer Transport for Native Clients" section walks through
a flow; the two adapters agree on every step, pinned by the parity suite.

## Verify-only resource servers

`createResourceServer` is for an API that receives the OpenID Provider's access tokens and
only has to check them. It needs the provider's issuer and this API's resource identifier, and
nothing else: no cookie secret, service secret or plugin registration.

```ts
import { createResourceServer } from "@seamless-auth/fastify";

const api = createResourceServer({
  issuer: "https://login.example.com",
  audience: "https://api.example.com",
});

app.post(
  "/payouts",
  { preHandler: [api.requireAuth(), api.requireStepUp({ acrValues: ["phr"], maxAge: 300 })] },
  createPayout,
);
app.get("/orders", { preHandler: [api.requireAuth(), api.requireScope("orders:read")] }, listOrders);
```

`requireAuth()` sets `request.user`. `requireScope`, `requireRole` and `requireStepUp` only trust
a user it verified.

`requireAuth({ allowClients: false })` refuses a client credentials token with
`403 { "error": "user_required" }`, after the token itself has verified (a bad token still gets
`401`). The guards after it then only ever see a user, so put the option on `requireAuth`
rather than on `requireScope`, `requireRole` or `requireStepUp`:

```ts
app.get(
  "/me/orders",
  { preHandler: [api.requireAuth({ allowClients: false }), api.requireRole("member")] },
  listMine,
);
```

`api.requirePermission(required, options)` has the rules of `requirePermission`, except that
`permissions_omitted` is a 403, not a live read, because the first-party endpoint refuses provider
tokens. Provider tokens do not carry these claims until seamless-auth-oidc-provider#47, so **this
guard denies every provider token today**.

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

## Adopter-supplied message delivery

Pass `messaging` to have the adapter deliver OTPs and magic links through your
own transports instead of the auth API sending them:

```ts
await app.register(seamlessAuth, {
  prefix: "/auth",
  // ...
  messaging: {
    email: myEmailTransport,
    defaults: { appName: "Acme", emailFrom: "no-reply@acme.test" },
  },
});
```

Delivery payloads carry one-time codes and links. They are stripped from the
response before it reaches the browser.

The same transports also send account notices (`account_notice_email`,
`account_notice_sms`) on routes the API's manifest marks `notices: true`, today
`POST /recovery/verify`: the notice that account recovery was requested, with a
cancel link that goes only to the account owner and is never logged. A recovery
code arrives with `purpose: "account_recovery"` and is worded as one. Customize
notices with `handlers.sendAccountNoticeEmail` / `sendAccountNoticeSms` or
`overrides.accountNoticeEmail` / `accountNoticeSms`. If no notice can be sent, the
adapter cancels the recovery request and answers `503 recovery_notice_failed`,
as the auth API does, so recovery never runs without the owner being told.

## Serving the admin console

`seamlessConsoleProxy` reverse-proxies the Seamless admin dashboard, so the
console loads from your own origin instead of a second one:

```ts
import seamlessAuth, { seamlessConsoleProxy } from "@seamless-auth/fastify";

await app.register(seamlessAuth, { prefix: "/auth", ...options });

await app.register(seamlessConsoleProxy, {
  prefix: "/console",
  authServerUrl: process.env.AUTH_SERVER_URL!,
});
```

Register it at the top-level `/console` prefix the dashboard is built against,
as a sibling of the auth prefix. The console then talks to the cookie-based
`/auth/*` endpoints on the same origin, with no cross-site request in the way.

Only `GET` and `HEAD` are proxied, and nothing from the incoming request is
forwarded but the method and the path: the console is public static hosting, and
the browser's session cookies have no business at the auth API. Requests that
resolve outside the console subtree are refused with a 400 and never reach the
upstream. `content-type`, `cache-control`, `etag`, and `last-modified` come back
from the upstream unchanged, so the dashboard's own caching still applies.

| Option | Default | Purpose |
| --- | --- | --- |
| `authServerUrl` | required | Base URL of your Seamless Auth instance |
| `basePath` | `/console` | Subtree requested upstream |

Unknown paths under the prefix are forwarded too, which is what makes deep links
into the dashboard work: the upstream answers them with the SPA shell.

## Verifying webhooks

`seamlessWebhook` from `@seamless-auth/fastify/webhook` serves one webhook route, verifies each
delivery and hands the typed event to `onEvent`.

```ts
import { seamlessWebhook } from "@seamless-auth/fastify/webhook";

await app.register(seamlessWebhook, {
  path: "/webhooks/seamless",
  secret: process.env.SEAMLESS_WEBHOOK_SECRET!,
  async onEvent(event, request, reply) {
    if (event.type === "user.created") await provision(event.data.userId);
  },
});
```

The signature covers the raw bytes, so inside its own encapsulated context the plugin replaces
the JSON parser with a content type parser that keeps the body as a buffer:

```ts
fastify.removeAllContentTypeParsers();
fastify.addContentTypeParser("*", { parseAs: "buffer" }, (_request, body, done) =>
  done(null, body),
);
```

The rest of the app keeps parsing JSON. Register the plugin directly, not through
`fastify-plugin`, or the raw parser applies to every route. `onEvent` answers by returning a
value or sending on `reply`; otherwise the route answers 204. While the endpoint's secret
rotates, pass both: `secret: [newSecret, oldSecret]`. `bodyLimit` caps the body read.

A refused webhook gets `400 { "error": "invalid_webhook", "reason": "..." }`, with the reason
from `WebhookVerificationError`: `missing_header`, `malformed_header`,
`timestamp_out_of_tolerance`, `unsupported_version`, `invalid_signature` or `invalid_payload`.
The core README lists what each one means.

`verifyWebhook` and `WebhookVerificationError` are re-exported for a route that sets up its own
raw body parser.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `authServerUrl` | required | Base URL of your Seamless Auth instance |
| `audience` | required | Expected `aud` on the auth server's tokens. The auth API sets it to its `ISSUER`, so this is `authServerUrl`, or the same value as `authServerIssuer` when that is set |
| `authServerIssuer` | `authServerUrl` | Expected `iss` on the auth server's tokens; set it when the auth server advertises an issuer other than the URL you reach it at, for example a host-run app against the Docker stack (`http://auth:5312`), and set `audience` to the same value |
| `cookieSecret` | required | Signs the session cookies, 32 characters minimum |
| `serviceSecret` | required | Shared secret for machine-to-machine calls |
| `jwksKid` | `dev-main` | `kid` header on the HS256 service tokens the adapter signs; warns when left as the placeholder |
| `cookieDomain` | none | Domain attribute for the auth cookies |
| `cookieSecure` | `true` | Set `false` only for local HTTP development |
| `cookieSameSite` | `lax` | SameSite policy. Set `none` only for a browser app on another site |
| `allowedOrigins` | none | Origin allowlist for state-changing requests that are `same-site` or come from browsers without `Sec-Fetch-Site`. Set, even to `[]`, it is enforced. Unset, the `Origin` host must equal the request's `Host`. Whatever it says, a `cross-site` request or a literal `null` `Origin` is refused with `403 cross_site_request_blocked` |
| `accessCookieName` | `seamless-access` | Session cookie name |
| `registrationCookieName` | `seamless-ephemeral` | Registration cookie name |
| `refreshCookieName` | `seamless-refresh` | Refresh cookie name |
| `preAuthCookieName` | `seamless-ephemeral` | Login-initiation cookie name |
| `messaging` | none | Adopter-supplied delivery transports and overrides |
| `resolveClientIp` | none | Resolver for the end user's IP |

Every state-changing request to the auth routes (anything but `GET`, `HEAD` and
`OPTIONS`) must declare `Content-Type: application/json` or carry an
`x-seamless-auth-transport` header (any value), even with no body, or it is
refused with `415 {"error":"unsupported_media_type"}`. An HTML form or a
`no-cors` fetch can send neither, so this forces a CORS preflight. `POST
/refresh`, `DELETE /logout` and `DELETE /logout/all` are exempt for now, because
the browser client sends them bare; they still get the origin check, which runs
whatever `cookieSameSite` is. Guards on your own routes get the origin check
only.

### Client IP

The adapter forwards the end user's IP so the auth API can rate limit and audit
against the real caller. It takes it from `request.ip`, so set Fastify's
`trustProxy` to the address or subnet of the proxy in front of the app (for example
`trustProxy: "10.0.0.0/8"`, or `"loopback"` behind a proxy on the same host), or pass
`resolveClientIp`.

- **Trusting every address** (`trustProxy: true`) makes `request.ip` the leftmost
  `X-Forwarded-For` entry, which any client can set. The adapter detects it, drops
  the address rather than forward one the caller chose, and warns.
- **A hop count** (`trustProxy: 1`) is ignored by Fastify 5.12.1 and later, which
  then trusts no proxy: `request.ip` is the proxy, and every user would share one
  rate-limit bucket and one audit address on the auth API. The adapter warns when
  requests carry `X-Forwarded-For` that nothing trusts.

The browser's `User-Agent` is forwarded alongside it as
`x-seamless-client-user-agent`, capped at 512 characters, so the auth API can
record the device a person signed in from rather than this adapter. It needs no
trust decision: it is self-reported by the browser either way.

## Logging

The adapter writes its warnings and errors through one logger, `console` by
default. `setSeamlessLogger` sends them elsewhere: anything with `warn(message)`
and `error(message)` works, including `pino` or a platform logger. Call it with
no argument to go back to `console`.

```ts
import { setSeamlessLogger } from "@seamless-auth/fastify";

setSeamlessLogger({
  warn: (message) => logger.warn(message),
  error: (message) => logger.error(message),
});
```

## Relationship to `@seamless-auth/express`

Both adapters serve the same routes and issue the same cookies. A parity suite
runs the same requests through both against the same mocked auth API and asserts
the status, body, and every `Set-Cookie` header match, so the two cannot drift.
The console proxy is covered by the same suite.

The Express adapter exposes the console proxy as
`createSeamlessConsoleProxy(options)`, a router you mount. Here it is a plugin
you register under a prefix, so the mount path comes from Fastify rather than
from the options.

## License

Apache-2.0. Copyright © Fells Code, LLC.
