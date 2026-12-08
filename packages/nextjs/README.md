# @seamless-auth/nextjs

Next.js App Router adapter for [Seamless Auth](https://seamlessauth.com)
passwordless authentication.

It serves the Seamless Auth routes from a route handler in your Next.js
application and manages the session cookies they depend on, so the browser
talks to your origin and never holds a token itself. It also reads the session
in server components and `proxy.ts`, and guards your own route handlers. The decisions all live in
`@seamless-auth/core`; this package binds them to web-standard `Request` and
`Response`.

## Start here

New to Seamless Auth? The [self-hosted quickstart](https://docs.seamlessauth.com/start/quickstart/) runs the full stack locally with Docker. If Seamless hosts your auth instance, follow the [managed quickstart](https://docs.seamlessauth.com/start/managed-quickstart/) instead. The [compatibility matrix](https://docs.seamlessauth.com/build/ecosystem/#compatibility-matrix) lists which package versions work together.

## Install

```sh
npm install @seamless-auth/nextjs @seamless-auth/react
```

## Serve the auth routes

Mount a catch-all route at `app/auth/[...seamless]/route.ts`:

```ts
import { createSeamlessAuthHandler } from "@seamless-auth/nextjs";

export const { GET, POST, PUT, PATCH, DELETE } = createSeamlessAuthHandler({
  authServerUrl: process.env.AUTH_SERVER_URL!,
  audience: process.env.AUTH_SERVER_URL!,
  cookieSecret: process.env.COOKIE_SECRET!,
  serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
  jwksKid: process.env.JWKS_KID,
});
```

`/auth` is what the client SDKs call, so point `AuthProvider` at your own
origin:

```tsx
<AuthProvider apiHost={process.env.NEXT_PUBLIC_APP_URL!}>{children}</AuthProvider>
```

`cookieSecret` and `serviceSecret` must be at least 32 characters and the
`serviceSecret` must match the auth API's. The auth server reads it from
`API_SERVICE_TOKEN` and the app from `SEAMLESS_SERVICE_TOKEN`, with the same value.
Both are checked when the handler is
created, so a weak secret fails at startup rather than on the first request.
A known placeholder (`dev-only-cookie-signing-key-replace-me`,
`GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV`, or anything containing `replace-me`) is
refused too, unless `cookieSecure` is `false` for local HTTP development. The insecure mode is itself refused when `NODE_ENV` is `production`.

`authServerUrl` must be https. Plain http is accepted for a loopback host
(`localhost`, `127.0.0.1`, `[::1]`), and for any other host only outside
production, with a warning. A service that reaches the API by an internal name
(`http://auth-api:5312`) must use https once `NODE_ENV` is `production`, and
`next start` sets it. `audience` must be set; an empty one would accept tokens
minted for any audience. `requireAuth` and the other guards run the same
`authServerUrl` and `audience` checks when they are created.

The adapter signs cookies with `jsonwebtoken`, so the route needs the Node.js
runtime. That is the default; do not set `export const runtime = "edge"`.

## Read the session in a server component

```tsx
// app/layout.tsx
import { cookies, headers } from "next/headers";
import { getSeamlessSession } from "@seamless-auth/nextjs";
import { AuthProvider } from "@seamless-auth/react";

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const session = await getSeamlessSession(await cookies(), {
    authServerUrl: process.env.AUTH_SERVER_URL!,
    cookieSecret: process.env.COOKIE_SECRET!,
    serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
    jwksKid: process.env.JWKS_KID,
    headers: await headers(),
    trustedProxies: ["10.0.0.0/8"],
  });

  return (
    <html lang="en">
      <body>
        <AuthProvider apiHost={process.env.NEXT_PUBLIC_APP_URL!} initialSession={session}>
          {children}
        </AuthProvider>
      </body>
    </html>
  );
}
```

`getSeamlessSession` verifies the access cookie locally, asks the auth API for
`/users/me` with the token inside it, and returns the result in the shape
`AuthProvider` takes as `initialSession`. The first paint then renders the
signed-in user instead of a loading state. Given the request `headers`, it
forwards the browser's user agent and, with `trustedProxies` or
`resolveClientIp`, its address, the same way the route handler does.

It never refreshes. When the access cookie has expired it resolves to `null`,
even if the refresh cookie is still valid. A refresh here would rotate the
refresh token in a response the browser never receives, and the browser's own
next refresh would then be refused as a replay and revoke the session. The
React provider revalidates in the background after hydration, which renews the
session through the auth routes as usual.

For the same reason, do not call your own `/auth/users/me` from the server with
the browser's cookies forwarded.

A recovery session, from account recovery or a recovery code, carries `recovery:
true` and can only enroll a new passkey or authenticator app. `getSeamlessSession`
and `getSeamlessClaims` treat it as signed out unless you pass
`allowRecoverySession: true`, so do that only on the pages that drive the
enrollment. `hasSeamlessSession` still reports it, since the session can use the
auth routes to enroll. In cookie transport the route handler rotates the session as
soon as `POST /webAuthn/register/finish` or `POST /totp/enroll/verify` succeeds from a
recovery session, so the new access cookie drops the claim at once. If that refresh
fails, the next refresh drops it instead.

## Protect your own route handlers

`requireAuth` and `requireRole` wrap an App Router route handler so it only runs
for a signed-in user. They accept the access cookie the auth routes set, or the
auth API's access token in `Authorization: Bearer`, which is how a native client
calls. The cookie wins when both are present.

```ts
// lib/seamless.ts
export const seamless = {
  authServerUrl: process.env.AUTH_SERVER_URL!,
  audience: process.env.AUTH_SERVER_URL!,
  cookieSecret: process.env.COOKIE_SECRET!,
  serviceSecret: process.env.SEAMLESS_SERVICE_TOKEN!,
  jwksKid: process.env.JWKS_KID,
};
```

```ts
// app/api/me/route.ts
import { requireAuth } from "@seamless-auth/nextjs";
import { seamless } from "@/lib/seamless";

export const GET = requireAuth(
  async (_request, _context, user) =>
    Response.json({ id: user.id, organizationId: user.organizationId }),
  seamless,
);
```

```ts
// app/api/reports/[id]/route.ts
import { requireRole } from "@seamless-auth/nextjs";
import { seamless } from "@/lib/seamless";

export const DELETE = requireRole(
  ["admin", "reports:write"],
  async (_request, { params }: { params: Promise<{ id: string }> }, user) =>
    Response.json(await deleteReport((await params).id, user.id)),
  seamless,
);
```

The handler gets the request, the route context and the user. The access token
inside a cookie is verified against the auth API's key set as well as the
cookie's own signature, so `roles` and `organizationId` (the token's `org_id`)
always come from a token the auth API signed, for a cookie session as much as a
bearer one. `requireRole` passes when any one of the roles is granted, with the
same scoped matching as `hasScopedRole`: a broad `admin` grants `admin:read`, and
a `:write` role grants the matching `:read`. A role guard with no roles throws when
the module loads.

`requirePermission` guards by permission, and needs the auth API at v0.23:

```ts
// app/api/orgs/[organizationId]/projects/route.ts
import { requirePermission } from "@seamless-auth/nextjs";
import { seamless } from "@/lib/seamless";

export const POST = requirePermission(
  "projects:write",
  async (request, _context, user) => Response.json(await create(request, user)),
  { ...seamless, organizationParam: "organizationId" },
);
```

`match` is `"any"` (the default) or `"all"`. `organization: true` counts only the active
organization's permissions, and on its own lets a token for organization A through on
`/orgs/B/...`, so a route that names an organization should use `organizationParam`, which reads
that dynamic segment from the route context, implies `organization`, and must equal the active
organization exactly. Matching is exact and case-sensitive, with no wildcards or implied grants.
Unlike a role guard, an empty list does not throw when the module loads: it is a 403 on every
request, as in every other adapter.

A token whose permissions did not fit carries `permissions_omitted`, and the guard reads
`GET {authServerUrl}/users/me/permissions` with the caller's token, with no caching and no retry.
The user the handler gets carries `permissions`, `organizationRoles`, `organizationPermissions`
and `permissionsOmitted`, as do the claims from `getSeamlessClaims`.

| Refusal | Status | Body |
| --- | --- | --- |
| No session, an invalid or expired one, or a sign-in flow's ephemeral token | 401 | `{"error":"unauthenticated"}` |
| A recovery session, unless `allowRecoverySession: true` | 403 | `{"error":"enrollment_required"}` |
| A cookie request the origin check refuses (see `allowedOrigins`) | 403 | `{"error":"cross_site_request_blocked"}` |
| None of the roles granted | 403 | `{"error":"insufficient_role"}` |
| The permission requirement is not met, or its list is empty | 403 | `{"error":"insufficient_permission"}` |
| A token that omits its permissions, and they could not be read | 503 | `{"error":"permissions_unavailable"}` |

The body never names the user's roles or the required ones. These are the codes
every Seamless Auth adapter answers with.

The guards never refresh. An expired access cookie is a `401`, and the client
renews the session through the auth routes, as with the Express and Fastify
guards. Refreshing here would rotate the refresh token in a response the
client's other requests never see.

They take `authServerUrl`, `audience`, `cookieSecret`, and optionally
`authServerIssuer`, `accessCookieName`, `cookieSecure`, `cookieSameSite`,
`allowedOrigins` and `allowRecoverySession`: a subset of the route handler's
options, so one object serves both.

## Protect routes in `proxy.ts`

```ts
// proxy.ts
import { NextResponse, type NextRequest } from "next/server";
import { hasSeamlessSession } from "@seamless-auth/nextjs";

export function proxy(request: NextRequest) {
  if (!hasSeamlessSession(request.cookies, { cookieSecret: process.env.COOKIE_SECRET! })) {
    return NextResponse.redirect(new URL("/login", request.url));
  }
}

export const config = { matcher: ["/dashboard/:path*"] };
```

`hasSeamlessSession` checks the cookies locally, with no network call. A valid
refresh cookie counts as a session, because its access cookie may only have
expired and the next call to the auth routes renews it. Treating that as signed
out would send a returning user to the sign-in page once every access-token
lifetime.

`proxy.ts` is the Next.js 16 name and runs on the Node.js runtime. On Next.js
15, use `middleware.ts` with `export const config = { runtime: "nodejs" }`;
the Edge runtime cannot verify the cookies.

For a role check, `getSeamlessClaims` returns what the access cookie says about
the user, also locally:

```ts
import { getSeamlessClaims, hasScopedRole } from "@seamless-auth/nextjs";

const claims = getSeamlessClaims(request.cookies, { cookieSecret });
if (!claims || !hasScopedRole(claims.roles, "admin:read")) {
  return NextResponse.redirect(new URL("/", request.url));
}
```

The claims leave out the upstream access token, so they are safe to pass to a
client component. Treat them as a routing hint: the auth API stays the
authority on every call that matters.

## Serve the admin console

The Seamless admin dashboard is built to load from `/console` on the same
origin as `/auth`, so it calls the cookie-based admin routes without CORS.
Mount a proxy for it at `app/console/[[...path]]/route.ts`:

```ts
import { createSeamlessConsoleProxy } from "@seamless-auth/nextjs";

export const { GET, HEAD } = createSeamlessConsoleProxy({
  authServerUrl: process.env.AUTH_SERVER_URL!,
});
```

It requests the same path under `/console` on the auth server and forwards only
the method and the path: no cookies, no `Authorization`. The response carries
the body and the `content-type`, `cache-control`, `etag`, and `last-modified`
headers. Any other method answers 405, and a path that leaves the console
subtree (including an encoded `%2f` or `%5c`) answers 400 without a request
upstream.

| Option | Default | Purpose |
| --- | --- | --- |
| `authServerUrl` | required | Base URL of the auth server serving the console |
| `basePath` | `/console` | Subtree requested upstream |
| `mountPath` | `/console` | Where the route is mounted, including any Next.js `basePath` |

Only the same-origin shape is supported. A dashboard on another origin cannot
call the route handler, which sends no CORS headers.

## Bearer transport for native clients

A request carrying `x-seamless-auth-transport: bearer` is served without
cookies, exactly as in the other adapters: tokens travel in the response body
and `Authorization`, `ensureCookies` is skipped, and `POST /auth/refresh`
rotates the pair.

## Verify-only resource servers

`createResourceServer` is for route handlers that receive the OpenID Provider's access tokens
and only have to check them. It needs the provider's issuer and this API's resource identifier,
and nothing else: no cookie secret, service secret or auth route handler.

```ts
// app/api/payouts/route.ts
import { createResourceServer } from "@seamless-auth/nextjs";

const api = createResourceServer({
  issuer: process.env.OIDC_ISSUER!,
  audience: "https://api.example.com",
});

export const POST = api.protect(
  async (request, _context, user) => Response.json(await createPayout(user.id)),
  { scopes: "payouts:write", stepUp: { acrValues: ["phr"], maxAge: 300 } },
);
```

`permissions` and `permissionOptions` apply the rules of `requirePermission`, except that
`permissions_omitted` is a 403, not a live read, because the first-party endpoint refuses provider
tokens. Provider tokens do not carry these claims until seamless-auth-oidc-provider#47, so **this
requirement denies every provider token today**. `permissionOptions.organizationParam` reads the
route context, which `protect` has and which `authenticate` takes as a third argument.

`protect` checks `scopes`, then `roles`, then `permissions`, then `stepUp`. `api.authenticate(request, requirements)`
returns `{ user }` or the `{ response }` to send, for handlers that branch on it.

`allowClients: false` in the requirements refuses a client credentials token with
`403 { "error": "user_required" }`. It is checked once the token has verified (a bad token still
gets `401`) and before `scopes`, `roles` and `stepUp`:

```ts
export const GET = api.protect(
  async (_request, _context, user) => Response.json(await listOrdersFor(user.id)),
  { allowClients: false, roles: "member" },
);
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

`stepUp` takes `acrValues` (any of, and `phr` is also met by `phrh`), `amr` (all of) and
`maxAge` (seconds since `auth_time`). A passkey within the last five minutes is
`{ acrValues: ["phr"], maxAge: 300 }`. The challenge tells the client which `acr_values` and
`max_age` to send the user back through the provider with.

The verified user has `id` (`sub`), `clientId`, `scopes`, `roles`, `sid`, `orgId`, `acr`, `amr`
and `authTime`. A client credentials token (`sub` equal to `client_id`) verifies too, with
`isClient` set to `true` and the client id in `id`, and fails role and step-up checks. Check
`isClient` before treating `id` as a user id, or pass `allowClients: false`.

## Verifying webhooks

`createWebhookHandler` from `@seamless-auth/nextjs/webhook` is a route handler that verifies a
Seamless webhook and hands the typed event to `onEvent`.

```ts
// app/api/webhooks/seamless/route.ts
import { createWebhookHandler } from "@seamless-auth/nextjs/webhook";

export const POST = createWebhookHandler({
  secret: process.env.SEAMLESS_WEBHOOK_SECRET!,
  async onEvent(event) {
    if (event.type === "user.created") await provision(event.data.userId);
  },
});
```

`onEvent` answers by returning a `Response`; otherwise the handler answers 204. While the
endpoint's secret rotates, pass both: `secret: [newSecret, oldSecret]`. The handler runs on the
Node.js runtime.

A refused webhook gets `400 { "error": "invalid_webhook", "reason": "..." }`, with the reason
from `WebhookVerificationError`: `missing_header`, `malformed_header`,
`timestamp_out_of_tolerance`, `unsupported_version`, `invalid_signature` or `invalid_payload`.
The core README lists what each one means.

To verify inside a handler of your own, read the body yourself and do not call
`request.json()` first:

```ts
import { verifyWebhookRequest } from "@seamless-auth/nextjs/webhook";

export async function POST(request: Request) {
  const event = await verifyWebhookRequest(request, { secret });
  // ...
}
```

`verifyWebhookRequest` reads `request.arrayBuffer()`, the exact bytes. Passing
`await request.text()` to `verifyWebhook(body, request.headers, { secret })` works for the auth
API's UTF-8 JSON too, but `text()` drops a leading byte order mark, so the raw bytes are the
safer input.

## Options

`createSeamlessAuthHandler` takes the same options as the Express and Fastify
adapters, plus `basePath`.

| Option | Default | Purpose |
| --- | --- | --- |
| `authServerUrl` | required | Base URL of your Seamless Auth instance |
| `audience` | required | Expected `aud` on the auth server's tokens. The auth API sets it to its `ISSUER`, so this is `authServerUrl`, or the same value as `authServerIssuer` when that is set |
| `authServerIssuer` | `authServerUrl` | Expected `iss` on the auth server's tokens; set it when the auth server advertises an issuer other than the URL you reach it at, for example a host-run app against the Docker stack (`http://auth:5312`), and set `audience` to the same value |
| `cookieSecret` | required | Signs the session cookies, 32 characters minimum |
| `serviceSecret` | required | Shared secret for machine-to-machine calls |
| `jwksKid` | `dev-main` | `kid` header on the HS256 service tokens the adapter signs; warns when left as the placeholder |
| `basePath` | `/auth` | Where the catch-all route is mounted |
| `cookieDomain` | none | Domain attribute for the auth cookies |
| `cookieSecure` | `true` | Set `false` only for local HTTP development |
| `cookieSameSite` | `lax` | SameSite policy. Set `none` only for a browser app on another site |
| `allowedOrigins` | none | Origin allowlist for state-changing requests that are `same-site` or come from browsers without `Sec-Fetch-Site`. Set, even to `[]`, it is enforced. Unset, the `Origin` host must equal the request's `Host`. Whatever it says, a `cross-site` request or a literal `null` `Origin` is refused with `403 cross_site_request_blocked` |
| `accessCookieName` | `seamless-access` | Session cookie name |
| `registrationCookieName` | `seamless-ephemeral` | Registration cookie name |
| `refreshCookieName` | `seamless-refresh` | Refresh cookie name |
| `preAuthCookieName` | `seamless-ephemeral` | Login-initiation cookie name |
| `messaging` | none | Adopter-supplied delivery transports and overrides |
| `resolveClientIp` | none | Picks the end user's IP to forward |
| `trustedProxies` | none | Addresses or CIDR ranges of your proxies; the client IP is read from `X-Forwarded-For` past them |

Every state-changing request to the auth routes (anything but `GET`, `HEAD` and
`OPTIONS`) must declare `Content-Type: application/json` or carry an
`x-seamless-auth-transport` header (any value), even with no body, or it is
refused with `415 {"error":"unsupported_media_type"}`. An HTML form or a
`no-cors` fetch can send neither, so this forces a CORS preflight. `POST
/refresh`, `DELETE /logout` and `DELETE /logout/all` are exempt for now, because
the browser client sends them bare; they still get the origin check, which runs
whatever `cookieSameSite` is. Guards on your own routes get the origin check
only.

The session helpers take `authServerUrl`, `cookieSecret`, and optionally
`serviceSecret`, `jwksKid`, the cookie names, `userAgent`, `headers`,
`trustedProxies` and `resolveClientIp`. They also accept
`authServerIssuer`, so one options object can serve the handler and the helpers;
the helpers verify only the adapter's own cookies, so it has no effect there.

### Client IP

The auth API rate limits and audits by client address, so the adapter forwards
one as `x-seamless-client-ip`. A route handler never sees the connecting peer,
and any caller can set `X-Forwarded-For`, so the address has to come from
something you trust. There are two ways to say what that is.

`trustedProxies` lists the addresses or CIDR ranges of the proxies in front of
the app. `X-Forwarded-For` is read from the right, skipping those, and the first
other hop is the client. A hop a client wrote itself sits to the left of the one
your proxy appended, so it is never picked.

```ts
createSeamlessAuthHandler({
  // ...
  trustedProxies: ["10.0.0.0/8", "fd00::/8"],
});
```

There is deliberately no hop count option: a count cannot tell a proxy from a
client that sent its own header.

`resolveClientIp` reads the address yourself, for a platform that sets a header
of its own and strips any copy a client sent. It takes precedence over
`trustedProxies`.

```ts
// Vercel
resolveClientIp: (request) => request.headers.get("x-real-ip") ?? undefined,

// Cloudflare
resolveClientIp: (request) =>
  request.headers.get("cf-connecting-ip") ?? undefined,
```

With neither set, no address is forwarded and the handler logs one warning at
startup saying so. A value that is not an IP address is dropped, and an
IPv4-mapped IPv6 address is sent as IPv4. A `trustedProxies` entry that is not an
address or range throws when the handler is created. The browser's `User-Agent`
is always forwarded, capped at 512 characters: it is self-reported either way.

## Logging

The adapter writes its warnings and errors through one logger, `console` by
default. `setSeamlessLogger` sends them elsewhere: anything with `warn(message)`
and `error(message)` works, including `pino` or a platform logger. Call it with
no argument to go back to `console`.

```ts
import { setSeamlessLogger } from "@seamless-auth/nextjs";

setSeamlessLogger({
  warn: (message) => logger.warn(message),
  error: (message) => logger.error(message),
});
```

## Relationship to the other adapters

This adapter serves the same routes and issues the same cookies as
`@seamless-auth/express` and `@seamless-auth/fastify`. Its tests run the
Fastify parity scenarios, cookie and bearer transport both, against the Express
adapter and assert the status, body, and every `Set-Cookie` header match.

Request bodies are parsed here, since there is no framework underneath, the way
Express's `json()` does: only `application/json`, strict, 100kb maximum. An
unknown route answers `404 { "error": "not_found" }` as JSON, as in the other
adapters.

`requireAuth` and `requireRole` are run against the Express guards of the same
names: status, body, the user handed to the route, and no refresh all match.

The console proxy runs the Fastify parity scenarios against
`createSeamlessConsoleProxy` from `@seamless-auth/express`. A write is refused
by Next.js itself, since the route exports only `GET` and `HEAD`.

## License

Apache-2.0. Copyright © Fells Code, LLC.
