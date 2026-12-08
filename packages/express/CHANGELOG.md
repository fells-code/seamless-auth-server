# @seamless-auth/express

## 0.28.0

### Minor Changes

- 66aa439: Check the auth server settings at startup and tighten the first-party token verifier.
  
  Breaking: an adapter now refuses to start when
  
  - `audience` is missing or empty, since an empty expected audience skipped the `aud` check on the signed sign-in responses;
  - `authServerUrl` is not an http or https URL, or is plain http to a host other than loopback while `NODE_ENV` is `production` (outside production it warns);
  - `cookieSecure` is `false` while `NODE_ENV` is `production`. That mode drops the `Secure` attribute and accepts placeholder secrets, so it stays for local HTTP development only.
  
  Only the literal loopback hosts `localhost`, `127.0.0.1` and `[::1]` count as loopback. A deployment that reaches the API by an internal name such as `http://auth-api:5312` must switch it to https before running with `NODE_ENV=production`; `next start` sets that value, so a local Next.js production build against a container needs https or a loopback URL too. The same `authServerUrl` and `audience` checks now run when `requireAuth`, `requireRole` and `requirePermission` are created in every adapter, and Express `createEnsureCookiesMiddleware` runs the full startup check.
  
  `assertAdapterConfig` and `assertAuthServerConfig` are exported from `@seamless-auth/core` for custom integrations.
  
  Access tokens and signed sign-in responses verified against the auth server's JWKS must now carry a `kid` header and an `exp` claim, and are checked with 5 seconds of clock tolerance, matching the resource server and the Go, Python and Rust adapters. The auth API already issues both, so no deployed token is affected. `verifySignedAuthResponse` returns `null` for an empty audience or auth server URL instead of verifying loosely.

### Patch Changes

- 0a7cc8e: Bound the bodies the adapters read and stop following redirects on their remaining fetches.
  
  - The console proxy in every adapter no longer follows a redirect (the API serves the console with redirects off) and refuses an upstream body over 10 MiB, answering 502 for either (an `opaqueredirect` response included). A `304` still passes through.
  - OIDC discovery in the resource server no longer follows a redirect, and its 256 KiB cap is now enforced while reading rather than after the whole body is buffered.
  - The Next.js adapter caps a JSON request body at 100 KiB while reading, so a chunked body that declares no length gets a 413 too.
  - New `readCappedBytes`, `readCappedResponse` and `BodyTooLargeError` exports in `@seamless-auth/core` do this reading.
  
  The runtime adapter manifest is not signed, so it is now accepted only within limits the adapter can enforce on its own: it is fetched only over https or as plain http from `localhost`, `127.0.0.1` or `[::1]`, read up to 1 MiB, and used only when its `apiVersion` is a release (`x.y.z`) not older than the bundled copy's. A local stack that reaches the API by a container name over http now uses the bundled manifest. Otherwise the bundled manifest is used, as it already was when the fetch failed. `fetchManifest: false` still pins route handling to the installed version.
- d8f0bb7: Mark every auth route response `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` in all adapters, not only Next.js. `applyResult` sets both through a new optional `setHeader` on `ResponseAdapter`, which the Express, Fastify and Next.js adapters implement. The Express and Fastify session middleware set both on the error it answers with too, since that response can carry rotated cookies.
  
  A route the adapter passes through as bytes (a CSV report or an NDJSON export) now keeps the upstream media type only when it is `text/csv`, `application/x-ndjson`, `application/ndjson` or `application/octet-stream`, rebuilt with at most its `charset`; anything else is sent as `application/octet-stream`. The body is always sent as `Content-Disposition: attachment`, keeping the upstream file name, and the upstream `Cache-Control` is no longer forwarded. `proxyRequest({ raw: true })` now parses a JSON answer, such as an error, instead of passing it through as bytes, matching the manifest routes.
- 72fb8b6: `/users/me` passes an upstream 429 or 5xx (including the adapter's own `502 upstream_unavailable`) through with the auth API's body instead of answering 401, so a client no longer signs the user out during an outage or while rate limited. A 401 or a response with no user is still a 401.
  
  Logout always clears the session cookies. `DELETE /logout` and `DELETE /logout/all` now reach their handler when the access cookie is missing or fails verification, or the auth API rejects the silent refresh, and the handler clears the pre-auth cookie as well as the access, registration and refresh cookies, so a custom `preAuthCookieName` is no longer left behind. When no access token reaches the handler there is no session it can revoke, so it clears the cookies and answers 204 without calling the auth API. A silent refresh that fails because the auth API is down or rate limiting still answers with that error and keeps the cookies, since the session may be live and a retry can revoke it. `logoutHandler` takes an optional `preAuthCookieName`.
- Updated dependencies [0a7cc8e]
- Updated dependencies [d8f0bb7]
- Updated dependencies [66aa439]
- Updated dependencies [72fb8b6]
  - @seamless-auth/core@0.28.0

## 0.27.0

### Minor Changes

- 193298a: Tighten cross-site request protection when no `allowedOrigins` list is configured, and default the auth cookies to `SameSite=Lax`.
  
  Behaviour changes:
  
  - Without `allowedOrigins`, a state-changing request that is `Sec-Fetch-Site: same-site`, or that carries an `Origin` and no `Sec-Fetch-Site` (or `none`), must come from an `Origin` whose host equals the request's `Host`. It used to pass, so a page on a sibling subdomain could send a request that carried the session cookie. A `same-site` request with no `Origin` is now refused. Refusals answer `403 {"error":"cross_site_request_blocked"}`. This applies to the auth routes and to the `requireAuth` and role guards on cookie sessions.
  - A `Sec-Fetch-Site` value the Fetch Metadata spec does not define is treated as cross-site and refused.
  - `cookieSameSite` now defaults to `lax` whatever `cookieSecure` says. It used to default to `none` when the cookie was secure.
  - `checkOrigin` in core takes a new `host` input. Without `allowedOrigins`, a caller that leaves it out has every request with a non-same-origin `Origin` refused.
  
  Express and Fastify read the host from `req.host`, which follows `X-Forwarded-Host` only behind a proxy the framework is told to trust (`trust proxy`, `trustProxy`). Next.js reads the `Host` header.
  
  What to do when upgrading: if your browser app is served from a different host than the adapter, or a proxy in front of the adapter rewrites `Host`, set `allowedOrigins` to the origins your app is served from (or configure the framework to trust the proxy). If your browser app is on a different site from the adapter, set `cookieSameSite: "none"` (with `cookieSecure` left on) to keep the cookie on its requests.
- c835725: Verify the access token inside a session cookie against the auth API's JWKS in the Express and Fastify guards, and take the session's roles, permissions and organization from it alone.
  
  Behaviour changes:
  
  - `requireAuth` in `@seamless-auth/express` and `@seamless-auth/fastify` now requires `authServerUrl` and `audience`, and throws when it is constructed without them. The types mark both as required. Before, leaving them out gave a cookie-only guard that trusted the cookie's payload, so anyone holding `cookieSecret` could sign a cookie with any identity, roles or permissions. The Next.js guards already worked this way.
  - With the pair set, the guard verifies the cookie's inner access token (issuer, audience, expiry, `typ: "access"`) and refuses the cookie when it does not verify or its `sub` differs from the token's. It also accepts the auth API's access token as `Authorization: Bearer`, as it already did when the pair was configured.
  - `req.user.roles` (and `request.user.roles`) is the verified token's `roles` claim, or `[]` when the token has none. It no longer falls back to the roles copied into the cookie from the login response. `permissions`, `organizationRoles`, `organizationPermissions` and `organizationId` come from the verified token too.
  
  What to do when upgrading: pass the same `authServerUrl` and `audience` you give `createSeamlessAuthServer` (or the plugin) to every `requireAuth`, plus `authServerIssuer` if you set one there. The guard fetches the auth API's JWKS once and caches it.

### Patch Changes

- Updated dependencies [f24a5a1]
- Updated dependencies [193298a]
- Updated dependencies [c835725]
  - @seamless-auth/core@0.27.0

## 0.26.0

### Minor Changes

- c64cbd1: Verify Seamless webhooks. `@seamless-auth/core/webhook` adds `verifyWebhook`, which checks a Standard Webhooks `v1` signature against the raw body with a constant-time comparison, a 300 second timestamp tolerance in both directions and up to two secrets while one rotates, then returns the event typed with `WebhookEventSchema`. A refused webhook throws `WebhookVerificationError` with a `reason`. The adapters wrap it on their own `/webhook` subpath: `requireWebhook` middleware for Express, the `seamlessWebhook` plugin for Fastify, and `createWebhookHandler` and `verifyWebhookRequest` for Next.js. Core and the Next.js adapter now depend on `@seamless-auth/types` 0.40.0.

### Patch Changes

- Updated dependencies [4217eb5]
- Updated dependencies [c64cbd1]
  - @seamless-auth/core@0.26.0

## 0.25.0

### Minor Changes

- b4224ef: Deliver enrollment invites through adopter messaging (#183). With `messaging` configured, `POST /admin/enrollment/invites` now asks the auth API for external delivery (`x-seamless-auth-delivery-mode: external`, with the `seamless-auth-external-delivery` service token) and sends each invite in `results[].delivery` through `deliverAuthMessage`, so `handlers.sendEnrollmentInviteEmail`, `overrides.enrollmentInviteEmail` or the email transport send it instead of the auth API's mail system. Without `messaging` the route is unchanged.
  
  The response no longer carries `results[].delivery`, so recipient addresses and sign-in links are not echoed to the browser. A recipient whose delivery throws is reported as `{ "status": "skipped", "reason": "delivery_failed" }` and `sent` and `skipped` are adjusted; the other recipients are still sent and the route answers 200. The auth API has already recorded that recipient as invited, so repeating the call within a day reports them as `recently_invited`.
- b4224ef: Keep the session cookies when a refresh fails without the auth API refusing it, matching the Go adapter (fells-code/seamless-auth-go#22). The silent refresh on the auth routes and cookie-transport `POST /refresh` used to clear the access and refresh cookies on any failure, so a network blip or an auth API restart signed the browser out.
  
  The cookies are now cleared only when the auth API answers the refresh with 401, or the refresh cookie cannot be read. Those keep their current answers (`401 {"error":"Refresh failed"}` on a silent refresh, `401 {"error":"invalid_refresh_token"}` on `POST /refresh`). Otherwise the cookies stay and:
  
  - the auth API cannot be reached: `502 {"error":"upstream_unavailable"}`;
  - the auth API answers any other non-2xx status: that status and body pass through;
  - the rotated session fails verification, or a 2xx carries no session: `502 {"error":"upstream_unavailable"}`. `POST /refresh` answered these with 500 before.
  
  Core adds `refreshCookieSession`, which reports how a cookie rotation ended, and `failureBody`. `refreshAccessToken` keeps its signature. In-flight sharing and the 5 second window for a completed cookie rotation are unchanged, and only a successful rotation is kept. No request's abort signal reaches the upstream call, so a caller that goes away does not cancel a rotation other callers share.
- 5d33037: Add `requirePermission` guards, organization aware, on Express, Fastify and Next.js (#218). Needs the auth API at v0.23. `match` is `any` or `all`, `organization: true` counts only the active organization's permissions, and `organizationParam` also binds the check to the organization a route names. Matching is exact. A refusal is `403 insufficient_permission`, and an empty list opens nothing. A token carrying `permissions_omitted` has its permissions read from `GET /users/me/permissions` at the configured auth server URL, and `503 permissions_unavailable` fails closed when that read fails. The URL comes from `requireAuth`, or from an `authServerUrl` option for a cookie-only `requireAuth`.
  
  The guarded user now carries `permissions`, `organizationRoles`, `organizationPermissions` and `permissionsOmitted`. Core exports `authorizePermissions`, `permissionRequirement`, `INSUFFICIENT_PERMISSION` and `PERMISSIONS_UNAVAILABLE`, and every package exports `hasPermission` and `hasAllPermissions`.
  
  Resource servers gain the same guard: `api.requirePermission` on Express and Fastify, `permissions` and `permissionOptions` requirements on Next.js, and `authorizePermissions` on the verifier. Provider tokens do not carry these claims until seamless-auth-oidc-provider#47, so it denies every provider token today. `permissions_omitted` there is a 403, not a live read.
- 662b6aa: Let a verify-only resource server require a user rather than a client credentials token (#260). The Express and Fastify `requireAuth` guards from `createResourceServer` take `{ allowClients: false }`, the Next.js `protect` and `authenticate` requirements take `allowClients: false`, and core's `authenticate(authorization, { allowClients: false })` does the same. A verified token whose user has `isClient` set is then refused with `403 {"error":"user_required"}` and no `WWW-Authenticate` header, the same shape as `insufficient_role`. A token that fails verification still gets `401` first. `allowClients` defaults to `true`, so existing routes are unchanged.
  
  The shared verify-only vectors gain `is_client` on each accepted token and a `user_required_requests` list. Both are additive, so the Go, Python and Rust copies keep passing until those adapters implement the option.

### Patch Changes

- 662b6aa: Stop forwarding a client-chosen IP when Express `trust proxy` trusts every address in a form other than `true` (#257). The adapter used to refuse only `trust proxy === true`, so a setting such as `"0.0.0.0/1, 128.0.0.0/1"` or a function that always returns `true` let a caller pick the `x-seamless-client-ip` the auth API uses for per-IP rate limits and audit records. The adapter now asks the compiled trust function about documentation addresses, as the Fastify adapter does, and in that case logs a warning and forwards no client IP. A hop count or a named proxy address or subnet forwards as before.
- 662b6aa: Run the origin check in the Express and Fastify `requireAuth` guards, as the Next.js guards and the Go, Python and Rust adapters already do (#256), and refuse a literal `null` `Origin` in every case.
  
  Requests now refused:
  
  - On a cookie session, Express and Fastify `requireAuth` (and so `requireRole` behind it) answer a state-changing request (anything but `GET`, `HEAD` and `OPTIONS`) with `403 {"error":"cross_site_request_blocked"}` when `Sec-Fetch-Site` is `cross-site` or the `Origin` is a literal `null`. A new `allowedOrigins` option, which takes the same list as the auth router, also requires a listed `Origin` for a `same-site` request or one with no `Sec-Fetch-Site`; an empty list is enforced. A bearer request is not checked, and the guards ask for no JSON content type.
  - `checkOrigin` refuses a literal `null` `Origin` whatever `Sec-Fetch-Site` and `allowedOrigins` say. It used to pass one sent with `Sec-Fetch-Site: same-origin`, `same-site` or `none`. This applies to the auth routes of every adapter and to the Next.js guards.
- 662b6aa: Stop replaying a completed bearer refresh rotation to later callers (#258). After a successful rotation, the adapter used to hand the new session to any caller presenting the same old refresh cookie or bearer refresh token for the next 5 seconds, without calling the auth API, so a stolen bearer refresh token replayed in that window got the new tokens and the auth API's reuse detection never saw it.
  
  Bearer transport now shares only a rotation still in flight. A bearer client that presents a refresh token after its rotation completed goes to the auth API, which treats it as a replay and answers `401 {"error":"refresh_token_reused"}`.
  
  Cookie transport keeps the 5 second window, because browser tabs share one refresh cookie and a second tab sending the old cookie just after the first tab's rotation is expected. Within 5 seconds of a successful rotation the old refresh cookie gets the same rotated session; after that it goes to the auth API as a replay. A failed rotation is never kept, and the window is keyed on a hash of the cookie.
- 662b6aa: Mark client credentials tokens on the resource server user (#260). A user verified by `createResourceServer` now carries `isClient`, `true` when `sub` equals `client_id` (a machine acting for itself, whose `id` is a client id rather than a user id) and `false` otherwise. Code that builds a `ResourceServerUser` by hand, such as a test double, needs the new field.
- 662b6aa: Close a form-post CSRF gap on the auth routes (#256). A body-less form `POST` from a sibling subdomain, or from a browser that sends no fetch metadata, could reach cookie-authenticated routes such as `/recovery-codes` when cookies were `SameSite=Lax` or `Strict`.
  
  Requests now refused:
  
  - The origin check runs whatever the `SameSite` setting. A state-changing request with `Sec-Fetch-Site: cross-site` answers `403 {"error":"cross_site_request_blocked"}` under `Lax` and `Strict` too, and `allowedOrigins` is enforced for `same-site` and metadata-free requests under every setting. An empty `allowedOrigins: []` counts as configured. This also applies to the Next.js `requireAuth` and `requireRole` guards.
  - A state-changing request to the auth routes must declare `Content-Type: application/json` or carry an `x-seamless-auth-transport` header (any value), even with no body, or it answers `415 {"error":"unsupported_media_type"}`. `POST /refresh`, `DELETE /logout` and `DELETE /logout/all` are exempt for now, because the current browser client sends them bare; they still get the origin check. A client of your own that sends a body-less `POST`, `PUT`, `PATCH` or `DELETE` with no content type must add one of the two.
  
  Fastify accepts an empty body under `Content-Type: application/json` on the plugin's routes, and Express no longer reads one as `{}`, so a body-less JSON request forwards no body on all three adapters.
  
  `checkContentType` is exported from `@seamless-auth/core`. `checkOrigin` ignores its `cookieSecure` and `cookieSameSite` inputs.
- Updated dependencies [626dcc6]
- Updated dependencies [029c659]
- Updated dependencies [b4224ef]
- Updated dependencies [662b6aa]
- Updated dependencies [b4224ef]
- Updated dependencies [662b6aa]
- Updated dependencies [5d33037]
- Updated dependencies [662b6aa]
- Updated dependencies [662b6aa]
- Updated dependencies [0c2169d]
- Updated dependencies [5d33037]
- Updated dependencies [662b6aa]
  - @seamless-auth/core@0.25.0

## 0.24.0

### Minor Changes

- bdf2160: Passthrough routes come from the auth API's adapter manifest, and guard and not-found responses match the Go, Python and Rust adapters.
  
  Breaking response changes:
  
  - `requireAuth` answers `401 {"error":"unauthenticated"}` for a missing, invalid or expired session and for an ephemeral token. It used to answer `"Failed to find authentication token required"` or `"Invalid or expired session"`.
  - `requireRole` answers `403 {"error":"insufficient_role"}` when no listed role is granted, including for a user with no roles. The body no longer carries `required` and `actual`, so a client never sees the user's roles. A request no guard authenticated gets `401 {"error":"unauthenticated"}`.
  - In Express, a path under the auth router that no route and no manifest entry matches answers `404 {"error":"not_found"}` instead of calling `next()`. Fastify and Next.js already did.
  - `POST /users/update` is no longer served. The auth API has no such route, so it only ever answered the API's 404.
  
  The static passthrough tables are gone. Organizations, step-up, TOTP, credentials, OAuth provider configuration, admin organizations, enrollment, review accounts, the auth event export and integrity check, and the coverage report are served from the manifest, like any other route the adapter has no handler for. In cookie transport their bodies no longer carry `token` or `refreshToken`. A dot segment in one of their path parameters answers `404 not_found` rather than `400 bad_request`, and no upstream call is made either way. A recovery session that enrolls an authenticator app is still rotated right away.
  
  OTP verification, magic link polling and verification, and organization switching also drop tokens from a cookie-transport body when the auth API's answer is not a complete session.
  
  `setSeamlessLogger` and the `SeamlessLogger` type are exported from `@seamless-auth/express`, `@seamless-auth/fastify` and `@seamless-auth/nextjs`, and every warning and error those packages log goes through it.

### Patch Changes

- 3096144: Calls to the auth API now behave the same as in the Go, Python and Rust adapters.
  
  - OTP generation and magic link requests use `POST`. The `GET` routes they called are deprecated in the auth API and missing from its adapter manifest.
  - Every call times out after 15 seconds (`timeoutMs` on `authFetch`). An auth API that cannot be reached or does not answer in time gets `502 {"error":"upstream_unavailable"}` instead of a hung request or `500 internal_error`.
  - The key set is fetched from `authServerUrl` with its path kept, so an auth API mounted under a prefix such as `https://example.com/auth-api` is verified against its own keys.
  - `/registration/register` verifies the registration token (issuer, audience, `typ` `ephemeral`, and a `sub` matching the body) before it sets the registration cookie or returns the token to a bearer client, and answers `502 {"error":"invalid_upstream_session"}` when it fails.
  
  Breaking for code that calls `registerHandler` from `@seamless-auth/core` directly: `RegisterOptions` now requires `audience` and accepts `authServerIssuer`, like `LoginOptions`. The express, fastify and nextjs adapters pass both already.
- Updated dependencies [bdf2160]
- Updated dependencies [82687e6]
- Updated dependencies [241a207]
- Updated dependencies [3096144]
  - @seamless-auth/core@0.24.0

## 0.23.0

### Minor Changes

- 6b8e205: `EmailMessage` carries an optional `headers` record, taken from `@seamless-auth/types` 0.34.0, so an override or a custom transport can send headers such as `List-Unsubscribe` and `List-Unsubscribe-Post`. Core passes an override's headers to the email transport untouched; `@seamless-auth/messaging-aws` sends them through SES v2 and validates the names and values.
  
  `SendEnrollmentInviteEmailInput` now comes from `@seamless-auth/types` rather than being declared in core, and the Express, Fastify and Next.js adapters export it alongside the other messaging types.
- 397d74d: Rotate a recovery session right after it enrolls a factor. In cookie transport, a 2xx from `POST /webAuthn/register/finish` or `POST /totp/enroll/verify` made with a recovery session (`recovery: true` on the access token) now refreshes the session and sets new access and refresh cookies on the same response, so `requireAuth` stops answering `enrollment_required` at once, as the Go, Python and Rust adapters already do. When a silent refresh earlier in the request already rotated the session, the refresh token it issued is the one used, so the auth API never sees a replay; the cookies from that silent refresh are replaced rather than sent twice. If the refresh fails the enrollment answer is unchanged. Bearer transport is unchanged. Core exports `refreshAfterRecoveryEnrollment` and `refreshSessionToken`.
- bec9b80: Add verify-only resource servers for APIs that receive the OpenID Provider's access tokens (RFC 9068). `createResourceServer({ issuer, audience })` needs no cookie secret, service secret or auth routes: it finds the provider's keys through discovery (or `jwksUri` / `jwks`), checks `iss`, `aud`, the `at+jwt` header and the token's claims, and refuses a sender-constrained (`cnf`) token unless a `confirm` hook accepts it.
  
  Express and Fastify get `requireAuth()`, `requireScope()`, `requireRole()` and `requireStepUp()` guards; Next.js gets `protect(handler, { scopes, roles, stepUp })` and `authenticate(request)`. `requireStepUp({ acrValues: ["phr"], maxAge: 300 })` answers with the RFC 9470 `insufficient_user_authentication` challenge. The verified user carries `clientId`, `scopes`, `sid`, `orgId`, `acr`, `amr` and `authTime`, and `request.user` is widened with those as optional fields. `GuardRejection` gains optional `headers`.
  
  Every Seamless adapter (these, Go, Python and Rust) answers the same signed vectors in `packages/core/tests/fixtures/verify-only` the same way.

### Patch Changes

- fc84583: Serve a proxied access route on the same request that silently refreshed the session. When a cookie-transport request carried only the refresh cookie, `ensureCookies` refreshed the session but `checkProxyIdentity` still looked for the access cookie on the incoming request and answered 401 `access session required`, so the first request after the access cookie expired failed and only the retry worked. A session refreshed earlier in the request now satisfies the `access` identity, for passthrough routes and manifest routes in Express, Fastify and Next.js. A refreshed session still never stands in for a pre-auth or registration cookie. The `user` that `ensureCookies` returns carries `refreshed: true` after a silent refresh.
- Updated dependencies [4d42ba4]
- Updated dependencies [6b8e205]
- Updated dependencies [8ab9756]
- Updated dependencies [e3b3949]
- Updated dependencies [fc84583]
- Updated dependencies [397d74d]
- Updated dependencies [f9605c5]
- Updated dependencies [bec9b80]
  - @seamless-auth/core@0.23.0

## 0.22.0

### Minor Changes

- 0e554e3: Check `Origin` against `allowedOrigins` even when `Sec-Fetch-Site` is present. A `same-site`
  request also covers sibling subdomains, so with `SameSite=None` cookies the header alone let any
  subdomain drive a state change. When `allowedOrigins` is configured, a state-changing `same-site`
  request must now carry an `Origin` on the list (a missing `Origin` is refused). `same-origin`
  requests always pass and `cross-site` requests are always refused.

  This tightens behavior for adopters who set `allowedOrigins`: list every origin that calls the
  adapter from a sibling subdomain. With `allowedOrigins` unset the default is unchanged, and a
  `same-site` request passes as before.

- 0e554e3: Refuse known placeholder secrets at startup. `assertSecretStrength` now refuses
  `dev-only-cookie-signing-key-replace-me`, `GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV`, and any value
  containing `replace-me`, which were long enough to pass the length check. Every adapter refuses one
  for `cookieSecret` or `serviceSecret` when it starts, unless it runs in its insecure local mode
  (`cookieSecure: false`). `assertSecretStrength` takes a new `{ allowPlaceholder }` option and
  `assertSecrets` reads `cookieSecure`; core also exports `isPlaceholderSecret` and
  `KNOWN_PLACEHOLDER_SECRETS`.

  `requireAuth` (and `authenticateRequest`) configured with `authServerUrl` and `audience` now also
  verifies the access token inside the cookie against the auth API's JWKS, and takes the session's
  roles from it, so a cookie forged with the cookie secret alone cannot carry claims of its own.
  Without that configuration the guard decodes the inner token as before.

- 5ebc6a2: Support for the auth server's v0.20 account recovery, built on `@seamless-auth/types` 0.31.0.

  - **Recovery sessions are refused by default.** An access token from account recovery or a recovery code carries `recovery: true` and can only enroll a new passkey or authenticator app. `requireAuth` (Express, Fastify) answers it with `403 { "error": "enrollment_required" }`, and the Next.js `getSeamlessSession` and `getSeamlessClaims` treat it as signed out, unless `allowRecoverySession: true` is passed. Set it only where the app drives that enrollment. After enrolling, a refresh issues a token without the claim.
  - **Account notices.** On routes the auth server's manifest marks `notices: true` (today `POST /recovery/verify`), an adapter with `messaging` names the notice kinds it can send in `x-seamless-auth-delivery-kinds` and delivers the `account_notice_email` / `account_notice_sms` items the server returns. These items are its "recovery opened" notice with a cancel link, which goes only to the owner and is never logged. If none goes out, the adapter cancels the request with that link's token and answers `503 recovery_notice_failed`, so recovery never runs without the owner being told. New `handlers.sendAccountNoticeEmail` / `sendAccountNoticeSms` and `overrides.accountNoticeEmail` / `accountNoticeSms`; the default sends the server's text as plain text.
  - An OTP sent for account recovery (`purpose: "account_recovery"`) is worded as a recovery code, and the purpose is passed to custom OTP handlers and overrides.
  - The bundled fallback manifest now includes the v0.20 routes, including the recovery, recovery code and staged policy routes.

### Patch Changes

- 0e554e3: Check the token type before trusting a token. `ensureCookies` now refuses an access cookie whose
  inner token is not an access token (`typ: "access"`), as `requireAuth` already did, so a signed
  pre-auth cookie copied into the access slot is answered 401. `verifyUpstreamSession` refuses a
  response whose token has the wrong `typ`: an access token for session flows, and an ephemeral
  token for `/login` and the manifest's pre-auth and registration routes (new optional
  `expectedType` argument). Core also exports `holdsAccessToken`.
- 0e554e3: Keep the API's framing and content-type headers on the console proxy. The proxy now forwards
  `Content-Security-Policy`, `X-Frame-Options` and `X-Content-Type-Options` from the API, and when
  the API sends neither of the last two it sets `X-Frame-Options: DENY` and
  `X-Content-Type-Options: nosniff` (unless the application already set them), so the admin console
  served on the app origin cannot be framed.
- 0e554e3: Do not follow redirects on upstream requests. `authFetch` now sends every auth API request with
  `redirect: "manual"` and answers a 3xx as a 502 with `{ "error": "upstream_redirect" }`, so a
  misconfigured proxy in front of the API can no longer get the service token and forwarded client
  headers resent to another origin. The adapter manifest fetch no longer follows redirects either,
  and falls back to the bundled copy instead.
- 0e554e3: Refuse empty, `.` and `..` route params on the hand-written passthroughs and core handlers with
  a 400 `bad_request`, as the manifest proxy already did. A decoded `%2e%2e` param previously stayed
  literal after encoding and moved the upstream path. Core exports `encodePathParam` and
  `InvalidPathParamError` for the shared rule.
- Updated dependencies [0e554e3]
- Updated dependencies [0e554e3]
- Updated dependencies [0e554e3]
- Updated dependencies [0e554e3]
- Updated dependencies [0e554e3]
- Updated dependencies [98bd4e6]
- Updated dependencies [5ebc6a2]
  - @seamless-auth/core@0.22.0

## 0.21.0

### Minor Changes

- 5b009f1: Support the magic link confirmation step.

  `GET /magic-link/verify/:token` now sends the opening browser's pre-auth session to the auth API
  when it has one: the token from the signed pre-auth cookie in cookie transport, or the client's
  `Authorization` header in bearer transport. The auth API uses it to recognise the device that asked
  for the link. A browser without one, or with a cookie that no longer verifies, is still answered and
  never gets a 401 from the adapter.

  When the auth API (0.19.0 and later) asks for confirmation, verify answers
  `409 { error: "confirmation_required", message, requestedFrom: { deviceClass, requestedAt } }`
  unchanged, and `POST /magic-link/verify/:token/confirm` approves the sign-in. The confirm route is
  served from the adapter manifest, and the bundled fallback manifest now lists it. It is a state
  change, so the cross-site request guard applies to it.

  `verifyMagicLinkHandler` takes an optional `authorization`, and core exports
  `magicLinkVerifyAuthorization` to build it. All three adapters now verify through the core handler,
  so a verify failure the auth API sends with an empty body is answered as
  `{ error: "upstream_error" }` instead of a bare status.

### Patch Changes

- Updated dependencies [5b009f1]
  - @seamless-auth/core@0.21.0

## 0.20.1

### Patch Changes

- 8ff942d: Publish declarations that resolve under `moduleResolution: "NodeNext"` and `"Node16"`. Relative imports in the shipped `.d.ts` files now carry explicit `.js` extensions. Consumers on NodeNext previously could not resolve them, so the exported functions typed as `any` (hidden by `skipLibCheck`). Runtime output is unchanged.
- f0d50f7: Ship the `Express.Request` augmentation. `req.user` (set by `requireAuth`) and `req.cookiePayload` (set by `createEnsureCookiesMiddleware`) now typecheck in a consumer that imports the package, without declaring the augmentation itself. It previously lived in an ambient `.d.ts` that tsc never copied into `dist`.
- dd5c0e5: The README examples read the service secret from `SEAMLESS_SERVICE_TOKEN` instead of `SERVICE_SECRET`. The auth server still reads `API_SERVICE_TOKEN`; both hold the same value. The adapters read no environment variables, so nothing changes at runtime.
- Updated dependencies [8ff942d]
  - @seamless-auth/core@0.20.1

## 0.20.0

### Minor Changes

- 7f2e490: Serve auth API routes from the adapter manifest (#201).

  The auth API publishes which token each route takes and which tokens its response issues or clears at `/.well-known/seamless-adapter.json`. Every adapter now serves any route listed there that it has no handler of its own for, so a new API route works without a new release of these packages. Routes with their own handlers behave as before.

  - Routes that had no passthrough now work: TOTP sign-in (`POST /totp/verify-login`), `POST /registration/phone` and `/registration/phone/verify`, `POST /admin/users/import`, and anything the API adds later.
  - `@seamless-auth/nextjs` returns a `PUT` handler, so the OAuth provider retirement routes are reachable. Export it from the catch-all route: `export const { GET, POST, PUT, PATCH, DELETE } = createSeamlessAuthHandler(...)`.
  - Fastify serves manifest routes whatever their path casing, as Express and Next.js already did.
  - Routes served from the manifest never return `token` or `refreshToken` to the browser in cookie transport.
  - `ensureCookies` takes optional `method` and `manifest`, and then loads the cookie the manifest names for the route.
  - Core exports `createAdapterManifestSource`, `matchManifestRoute`, `handleManifestRoute`, `parseAdapterManifest`, `buildManifestPath` and `ADAPTER_MANIFEST_PATH`.

  Each adapter fetches the manifest from the auth API on its first request, waiting up to five seconds, and keeps it for the life of the process. If the API does not serve one (versions before the manifest), it uses the copy bundled with the package and tries again a minute later. Tests that mock `fetch` will see this extra request; pass `fetchManifest: false` to use only the bundled copy.

### Patch Changes

- a16f216: Accept only a session cookie in `requireAuth` and the Next.js session helpers.

  Every adapter cookie is signed with the same secret, including the pre-auth cookie `POST /login` issues for any existing account from its email address alone, and the registration cookie. `authenticateCookie` checked only the signature and `sub`, so one of those cookies presented under the access cookie name passed `requireAuth` (Express and Fastify) and `getSeamlessSession`, `getSeamlessClaims` and `hasSeamlessSession` (Next.js) as that account, without a factor being proven. A refresh cookie passed the same way. Routes the adapter proxies to the auth API were not affected, because the API checks the token's type itself.

  `authenticateCookie` now also requires the cookie to carry an auth API access token (`typ: "access"`). Session cookies issued by earlier versions already carry one, so signed-in users are not signed out. Upgrade if any of your own routes rely on these guards.

- 5274afe: Keep ephemeral tokens out of cookie-transport response bodies (#202).

  The OTP send routes (`POST /otp/generate-email-otp`, `/otp/generate-phone-otp`, `/otp/generate-login-email-otp`, `/otp/generate-login-phone-otp`) returned the ephemeral token the auth API re-mints on every send, and `POST /registration/register` returned the registration token it had just stored in the cookie. Page scripts could read both, which the httpOnly cookie exists to prevent. Under cookie transport these bodies no longer carry `token` or `refreshToken`. Bearer transport is unchanged, because the client holds its own tokens there.

  `requestOtpHandler` takes an optional `transport`. Without it the token is dropped, so a caller serving bearer clients through this handler directly should pass `transport: "bearer"`.

- 330c0fc: Accept the session cookie on application routes outside the Fastify plugin (#207).

  The Fastify plugin registers `@fastify/cookie` inside its own encapsulated scope, so a route the application registers elsewhere had no `request.cookies`. `requireAuth` answered 401 to every cookie session there, although the README presents it for exactly those routes, and `getSeamlessUser` found no session either. Both now read the `Cookie` header themselves when no cookie plugin parsed it.

  `getSeamlessUser` in core also sends the access token from the verified cookie when the caller supplies no `authorization`. Before, a cookie session read outside the adapter's own routes, with no guard in front to load the cookie payload, reached the auth API with no token. This applies to the Express adapter as well.

- Updated dependencies [7f2e490]
- Updated dependencies [a16f216]
- Updated dependencies [5274afe]
- Updated dependencies [330c0fc]
- Updated dependencies [d285ffb]
  - @seamless-auth/core@0.20.0

## 0.19.1

### Patch Changes

- 0314dfa: Check a silently refreshed access token against `authServerIssuer`. The silent refresh in `ensureCookies` now verifies the token it returns, but it checked `iss` against `authServerUrl` even when `authServerIssuer` was set, so an app reaching the auth server at another URL (the local Docker stack from the host) answered 401 on every silent refresh and signed the user out. `EnsureCookiesOptions` and the Express `createEnsureCookiesMiddleware` take an optional `authServerIssuer`, and the adapters pass their configured one.
- ca8fa4a: Verify the access token a silent refresh returns before issuing cookies from it. `ensureCookies` refreshes an expired session on the auth routes and wrote the auth API's response straight into the access cookie, while every other flow that issues a session (login, OTP, OAuth, magic link, and the explicit `/refresh` route) first checks the token against the auth server's JWKS and confirms it names the same user as the body. The access cookie is signed with the application's own secret and its roles are trusted on every later request, so a refresh response that did not come from the auth server could become a trusted session. The silent refresh now runs the same check and answers 401, clearing the session cookies, when it fails. The session id is now read from the signed token's `sid` claim, as the other flows do.

  `EnsureCookiesOptions` and the Express `createEnsureCookiesMiddleware` take a new optional `accessTokenAudience`, the audience user access tokens are issued for. The adapters pass their configured `audience`. Code that calls `ensureCookies` or `createEnsureCookiesMiddleware` directly should pass it too; it defaults to `authServerUrl`.

- Updated dependencies [0314dfa]
- Updated dependencies [ca8fa4a]
  - @seamless-auth/core@0.19.1

## 0.19.0

### Minor Changes

- a004f89: Pass the auth API's audit and reporting routes through with the caller's access identity: `GET /admin/auth-events/integrity` (fells-code/seamless-auth-api#174), `GET /admin/auth-events/export` (fells-code/seamless-auth-api#173) and `GET /admin/reports/authentication-coverage` (fells-code/seamless-auth-api#178), each with its query.

  The export and the coverage report answer with a file (NDJSON, or CSV when `format=csv`), so proxied routes can now forward an upstream response unparsed. `proxyRequest` takes `raw: true` and returns `raw: { headers, body }`, holding the body stream and its `content-type`, `content-disposition` and `cache-control`. Each adapter streams it through as is, so the download keeps its type and filename rather than arriving wrapped in `{ message }`.

  `ResponseAdapter` gains a required `sendRaw(status, raw)`. A custom adapter that implements `ResponseAdapter` itself has to add it. The adapters in this repository already do.

  `@seamless-auth/types` is now `^0.27.0`.

- 79aad32: Add `authServerIssuer`, the expected `iss` of the tokens and signed responses the auth server returns. It defaults to `authServerUrl`, so nothing changes unless you set it. Set it when the auth server is reached at a different URL from the issuer it advertises: on the local Docker stack the auth server signs as `http://auth:5312`, while an app run on the host calls `http://localhost:5312`, and every sign-in failed with `Invalid signed response from Auth Server` (fells-code/seamless-cli#224). Requests and key set fetches still go to `authServerUrl`; only the `iss` check reads the new option.

  The auth API sets `aud` to its ISSUER as well, and `audience` stays required with no default, so with `authServerIssuer` set, set `audience` to the same value. For the Docker stack from the host that is `authServerUrl: "http://localhost:5312"`, `authServerIssuer: "http://auth:5312"`, `audience: "http://auth:5312"`. The option docs and READMEs now say this.

  It is accepted by `createSeamlessAuthServer`, `requireAuth` and `getSeamlessUser` in Express, the `seamlessAuth` plugin, `requireAuth` and `getSeamlessUser` in Fastify, and `createSeamlessAuthHandler` and `getSeamlessSession` in Next.js. In core, `verifySignedAuthResponse`, `verifyAccessToken` and `verifyUpstreamSession` take it as an optional last argument, and `getSeamlessUser`, `authenticateBearer`, `authenticateRequest` (under `bearer`), `issueSessionCookies`, `sessionResult` and the session-issuing handlers' options take it as a field (`AuthServerIssuerOption`).

  The startup warning for an unset or `dev-main` `jwksKid` now says what the value is: the `kid` header on the HS256 service tokens the adapter signs with `serviceSecret`, not the auth server's signing key. The READMEs describe `jwksKid` the same way.

- 629c428: - `GET /internal/metrics/dashboard` and `GET /internal/security/anomalies` now forward their query string, so the time range and paging the auth API accepts on them reach it (fells-code/seamless-auth-api#132). Before, both handlers were built without a query, and a range from the dashboard was silently dropped. `getDashboardMetricsHandler` and `getSecurityAnomaliesHandler` accept `query`.
  - Pass `GET /admin/review-accounts` (with its `days` query) through to the auth API with the caller's access identity (fells-code/seamless-auth-api#331).

### Patch Changes

- 9dbd345: Recover when the auth server starts signing with a new key under the same `kid`. The cached key set was only refetched for an unknown `kid`, so after such a change (a recreated local auth container regenerates its dev key this way) every signed auth response and Bearer token failed verification for up to 10 minutes, and sign-in answered 500 until the application restarted. A signature that does not match a cached key now refetches the key set once and verifies again, at most once per 30 second cooldown so a stream of bad signatures cannot hammer the JWKS endpoint. The verification failure log now includes the `jose` error code. Fixes #184.
- da7f33f: Support Node 22 and newer. The `engines` field now requires `>=22` instead of `>=24 <25`, and CI runs on Node 22, 24, and the latest release (fells-code/seamless-auth-api#339).
- Updated dependencies [a004f89]
- Updated dependencies [79aad32]
- Updated dependencies [9dbd345]
- Updated dependencies [da7f33f]
- Updated dependencies [629c428]
- Updated dependencies [4006a5b]
  - @seamless-auth/core@0.19.0

## 0.18.0

### Minor Changes

- b7d40bb: Pass `GET /admin/enrollment` (with its query) and `POST /admin/enrollment/invites` through to the auth API with the caller's access identity. They report passkey enrollment progress and send enrollment invites (fells-code/seamless-auth-api#338).

### Patch Changes

- 2c626a9: Stop silently refreshing a route that needs a pre-auth or registration cookie. When `/webAuthn/login/start`, `/webAuthn/login/finish` or another pre-auth or registration route was called without its cookie, `ensureCookies` spent the refresh token and wrote the resulting access token under that route's cookie name. The next attempt then forwarded an access token to a route the auth API gates on an ephemeral token, and passkey login answered 401 (`JWT typ mismatch`). Such a route now answers 401 without touching the refresh cookie, since a refresh can only produce an access token. Fixes #154.
- Updated dependencies [daaffbc]
- Updated dependencies [b7d40bb]
- Updated dependencies [2c626a9]
  - @seamless-auth/core@0.18.0

## 0.17.0

### Minor Changes

- 0e78e53: Pass `PUT` and `DELETE /admin/organizations/:organizationId/oauth-providers/:providerId/retirement` through to the auth API with the caller's access identity. They retire an OAuth provider for one organization during a migration cutover and restore it for a rollback (fells-code/seamless-auth-api#337). The Fastify proxy route table now accepts `PUT`.
- e0cab5c: Relicense from AGPL-3.0-only to the Apache License, Version 2.0 (fells-code/seamless-auth-api#335). The `LICENSE` file, the `license` field and the license header in source files now say Apache-2.0, and the AGPL summary in `LICENSE.md` is removed.

### Patch Changes

- Updated dependencies [e0cab5c]
  - @seamless-auth/core@0.17.0

## 0.16.1

### Patch Changes

- 652881e: Pass `DELETE /users/delete` through, so the SDK's `deleteUser()` reaches the auth API.

  The client SDK has always sent `DELETE /users/delete` to delete the signed-in user's own account,
  and the auth API has always served it, but neither adapter registered the route: the call answered
  the adapter's own 404 through `@seamless-auth/express` and the Fastify plugin alike. Nothing built
  on the SDK could delete an account, which both app stores require.

  Both adapters now forward it with the caller's credential. In cookie transport a successful
  deletion clears the access, refresh and pre-auth cookies the way `/logout` does, since the account
  they named no longer exists and the silent refresh would otherwise try to renew a session that is
  gone; a refused deletion leaves them alone. In bearer transport the auth API's body passes through
  and the client clears its own tokens, as it already does on that call. `deleteAccountHandler` is
  exported from `@seamless-auth/core` for adapters built on it.

- Updated dependencies [652881e]
  - @seamless-auth/core@0.16.1

## 0.16.0

### Minor Changes

- 36d530b: Accept the auth API's access token as a bearer credential in `requireAuth` and `getSeamlessUser`.

  Both guards read `req.cookies` and nothing else, so a native client, which has no cookie jar
  and holds the auth API's own tokens, was rejected on every request to an adopter's routes.
  `requireAuth` now takes an optional `authServerUrl` + `audience` pair; with both configured it
  also accepts `Authorization: Bearer <access token>`, verified against the auth API's JWKS
  (issuer, audience, expiry) and required to carry `typ: "access"`, so a sign-in flow's
  ephemeral token is refused even though the same key signs it. The cookie wins when both are
  present, and leaving the pair out keeps the guard cookie-only, which is what every earlier
  version did. Half of the pair is a setup error.

  `getSeamlessUser` resolves a bearer session too. The router options already carry
  `authServerUrl` and `audience`, so no new option is needed there: a request with no access
  cookie but a valid bearer token is verified the same way and forwarded to `GET /users/me` as
  the caller's identity, while a request with neither, or a token that fails verification,
  returns `null` without an upstream call.

  On the bearer path `req.user.email` and `req.user.phone` are unset, because the access token
  does not carry them; `getSeamlessUser` hydrates the profile.

  Core exports `verifyAccessToken`, `extractBearerToken`, `authenticateBearer`, and
  `authenticateRequest`. `getSeamlessUser` in core takes an optional `bearer: { authorization,
audience }`. The JWKS memo that `verifySignedAuthResponse` used moves to a shared module so both
  verifiers share one instance per auth server. Fastify gains direct tests for its guards, which
  until now were covered only through the plugin parity suite.

  Tracks fells-code/seamless-auth-server#147.

- 0222376: Serve a bearer transport on the auth routes for native clients, and add `POST /refresh`.

  Every proxied route assumed cookies: identity came from the cookie payload, session responses
  were stripped of their tokens and minted into cookies, and silent refresh ran on the refresh
  cookie. A native app has no cookie jar, so it could not sign in through the adapter at all, and
  going around it to the auth API directly would bypass message delivery, client IP forwarding,
  and the service token, and need the auth API exposed.

  A request that carries `x-seamless-auth-transport: bearer` now gets a bearer contract on the
  same routes. The client presents the token a route needs in `Authorization: Bearer` (the
  ephemeral token `/login` or `/registration/register` returned on pre-auth routes, the access
  token on access routes) and the adapter forwards it to the auth API as-is. Session-issuing
  responses come back whole, `token` and `refreshToken` included, with no `Set-Cookie`; the auth
  API's signature on the access token is still verified before the body goes out. `ensureCookies`
  is skipped. A route that needs an identity and gets no bearer token answers 401 with the same
  error it gives a missing cookie. The header rather than the presence of `Authorization` selects
  the transport, because the first request of a flow carries no token in either. Requests without
  the header are served exactly as before.

  `POST /refresh` is new in both adapters. In bearer transport it takes `Authorization: Bearer
<refreshToken>` and returns the rotated pair, passing the auth API's failure body through so a
  client can tell `refresh_token_reused` from a transient error. Concurrent rotations of the same
  token are collapsed into one upstream call, since the auth API treats a replayed refresh token as
  theft. In cookie transport it rotates the refresh cookie into fresh session cookies, for a client
  that wants an explicit refresh.

  Core: `AuthTransport`, `resolveAuthTransport`, `AUTH_TRANSPORT_HEADER`, `sessionResult` (what
  every session-issuing handler now returns through), a `transport` option on `loginHandler`,
  `registerHandler`, `finishLoginHandler`, the OTP verify handlers,
  `pollMagicLinkConfirmationHandler`, `switchOrganizationHandler` and `finishOAuthLoginHandler`,
  `transport` and `authorization` on `checkProxyIdentity`, `transport` on `applyResult`,
  `refreshBearerSession`, and `refreshHandler`. The parity suite drives a full bearer sign-in
  through both adapters.

  Closes fells-code/seamless-auth-server#163.

### Patch Changes

- Updated dependencies [36d530b]
- Updated dependencies [0222376]
  - @seamless-auth/core@0.16.0

## 0.15.0

### Minor Changes

- c961282: Forward the browser's user agent to the auth API, and pass `GET /internal/metrics/sign-ins`
  through.

  The auth API now records a device class on every audit row (fells-code/seamless-auth-api#306),
  folded from the request user agent. The adapter is the only client it sees, so until now every
  row carried the adapter's own user agent and the breakdown by device class read `unknown` for
  every sign-in. Both adapters now send the browser's `User-Agent` as
  `x-seamless-client-user-agent` alongside `x-seamless-client-ip`, on every proxied call. The API
  honours it under the same service-token rule as the address. It is trimmed and capped at 512
  characters; unlike the address it needs no trust decision, since it is self-reported by the
  browser either way.

  `authFetch` and every core handler take an optional `forwardedUserAgent`, and the adapters
  derive it with `buildForwardedUserAgent(req)`. A caller-built request with no headers is
  tolerated, as `getSeamlessUser` accepts one.

  The API's new `GET /internal/metrics/sign-ins` (sign-in outcomes per method, device class, mail
  provider and owner flag, with where attempts stop) is proxied on an access session the way the
  funnel route is, with the `from` and `to` window forwarded and pinned by the query forwarding
  tables. Core exports `getSignInMetricsHandler`.

- 0cd7783: Pass `GET /internal/metrics/funnel` through to the auth API.

  The auth API gained a funnel endpoint (time to registration, time to login, passkey
  adoption and time to first passkey, each with the count it was computed over) and
  the admin dashboard reads it through the adapter. Neither adapter forwarded it, so
  the dashboard's new Overview section would have answered with the adapter's own 404.

  Both adapters now proxy it on an access session the way the neighbouring
  `/internal/metrics/dashboard` route is proxied, and forward the `from` and `to`
  window, which is pinned by the query forwarding table so a route that drops its
  query cannot ship again. Core exports `getFunnelMetricsHandler` alongside the other
  internal metrics handlers.

### Patch Changes

- Updated dependencies [c961282]
- Updated dependencies [0cd7783]
  - @seamless-auth/core@0.15.0

## 0.14.0

### Minor Changes

- ef5989f: Pass `DELETE /admin/organizations/:organizationId` through to the auth API.

  The auth API gained an organization delete route, and neither adapter forwarded it,
  so a dashboard or backend calling through the adapter got a 404 from the adapter's
  own router rather than reaching the API at all. Both adapters now proxy it with the
  access identity, the same way the neighbouring organization routes are proxied.

  `GET /admin/organizations` needed no adapter change. Both adapters already forward
  the query string, so the `limit`, `offset` and `search` parameters the API added
  alongside the delete route reach it without one.

  Requires an auth API that serves the route. Calling it against an older API returns
  that API's 404, so the adapters can ship first and there is no lockstep requirement
  in either direction.

- 9e9afb2: Forward the query string on the two routes that dropped it.

  `GET /admin/users` and `GET /internal/auth-events/login-stats` were built without
  a query, so both adapters called the auth API with a bare path. Every other route
  that reads query parameters forwarded them, which is what made these two hard to
  notice: the endpoints answered `200` with the wrong page or the wrong window, and
  nothing reported an error.

  The visible effect was that the admin dashboard's user search and paging did
  nothing. It sent `?search=...&limit=10&offset=N`, the adapter forwarded
  `/admin/users`, and the API answered with its default first 50 users. The login
  statistics panel ignored its time range the same way, so the range control on the
  Security screen moved the other panels and not that one.

  `getUsersHandler` and `getLoginStatsHandler` in `@seamless-auth/core` now take an
  optional `query` like the other list handlers. The change is additive for anyone
  calling them directly, and both adapters pass the incoming query through.

  Adopters should expect requests to start reaching the API as sent. A caller that
  was relying on the dropped window will now get the page it actually asked for
  rather than the API's default, and a query the API rejects now surfaces as a
  `400` instead of being silently discarded.

  Both adapters are now held to one table of every query-carrying route, so a route
  added without forwarding its query fails a test rather than shipping quiet.

- 485f37b: Passkey enrollment now forwards the access session. This is a coordinated contract
  change with `seamless-auth-api`, which refuses a pre-auth token on these routes as of the
  matching release.

  `/webAuthn/register/start` and `/webAuthn/register/finish` read the registration cookie
  and sent the ephemeral token upstream. The auth API mints one of those for an account
  that already exists, from an email address alone, so anyone who knew an address could
  enroll a credential against the account and sign in as its owner. Both routes now read
  the access cookie and forward the access token. `/webAuthn/login/start` and
  `/webAuthn/login/finish` are unchanged and still take the pre-auth cookie, because
  authenticating is what they are for.

  No shipped flow loses a step. Registration proves an address with an email OTP, and
  verifying it issues a session, so the client holds an access cookie by the time it offers
  a passkey. An application that offered enrollment before verifying an address has to move
  that step after it.

  Upgrade this and the auth API together. There is no safe order between them: an older
  adapter sends the token the new API refuses, and this release sends one an older API
  refuses, so enrollment answers `401` until both sides land.

  `finishRegisterHandler` no longer issues session cookies. Enrolling a passkey is not a
  sign-in, and the caller now arrives holding a session, so minting a second one left the
  first live and unrevoked while counting against the API's concurrent session limit, which
  can evict the user's other devices. The route still answers `204`.

  `FinishRegisterOptions` drops `audience`, `cookieDomain`, `accessCookieName` and
  `refreshCookieName`, and `FinishRegisterResult` drops `setCookies`. Only the two adapters
  in this workspace passed them, and both are updated. Code calling
  `finishRegisterHandler` directly should pass `{ authServerUrl }` alone.

  This does not change the pre-auth routes' silent refresh, which still mints an access
  token into a cookie those routes cannot use. That is tracked separately.

### Patch Changes

- Updated dependencies [9e9afb2]
- Updated dependencies [485f37b]
  - @seamless-auth/core@0.14.0

## 0.13.0

### Minor Changes

- e24dd78: Stop repeating the session credentials in the body of the response that sets them as
  cookies.

  Five handlers that issue session cookies returned the upstream body unchanged, and that body
  carries the access token and the refresh token, because it is the same body
  `issueSessionCookies` reads them out of to build the cookies. So every completed sign-in
  answered with `Set-Cookie: httpOnly` and then handed the same two values to the caller as
  JSON.

  The `httpOnly` flag exists to keep those tokens out of reach of page scripts. A response body
  is not: it is readable by anything that can see the response, and it reaches places a cookie
  does not, including a devtools or HAR export shared while debugging, a service worker, a
  browser extension with request access, an APM tool that records payloads, and a proxy
  configured to log bodies. The refresh token is the durable session credential, so it is the
  half that matters.

  `finishRegisterHandler` already had this right, answering `204` with no body at all. The five
  that did not are `finishLoginHandler`, `verifyLoginOtpHandler`, `finishOAuthLoginHandler`,
  `pollMagicLinkConfirmationHandler` and `switchOrganizationHandler`.

  Only `token` and `refreshToken` are removed, by one exported helper rather than five copies,
  so the handlers cannot drift apart on it again. Everything callers actually read survives:
  `message`, `sub`, `email`, `roles`, `phone`, `organizationId`, `ttl`, `refreshTtl` and
  `returnTo`. The cookies are unchanged, so sessions work exactly as before.

  Nothing in `@seamless-auth/react` reads either field off a response, and its result types
  already declare them absent, with the comment that sessions are carried by cookies so
  adopters have no reason to handle raw tokens. An adopter reading `token` or `refreshToken`
  directly off one of these responses, against that guidance, no longer can.

- fb5c039: Forward a magic link destination to the auth API.

  `seamless-auth-api` now accepts an optional `redirectUri` on `GET /magic-link`,
  deciding where the emailed link lands. Until now the adapters called that route with
  no query, so the feature was reachable only by a backend calling the API directly. A
  browser or mobile client could not use it, which was most of the point: a tenant with
  both a web app and a mobile app needs each to receive a link that opens in the right
  place.

  `RequestMagicLinkInput` gains an optional `redirectUri`, and both adapters read it
  from the request body of their own `POST /magic-link` and pass it through. Omit it and
  nothing changes: the upstream URL is exactly what it was, so no adopter has to do
  anything.

  The adapters forward the value rather than checking it. The auth API validates it
  against the configured origins and answers `400` if it is not allowed, and an
  allowlist that lives in two places is one that eventually disagrees with itself. A
  value that is not a string is dropped rather than coerced, so it cannot turn into a
  query parameter meaning something the caller did not send.

  Requires an auth API that understands the parameter. Against an older one the
  parameter is ignored and the link keeps the tenant-wide destination, which is the
  behaviour adopters have today.

### Patch Changes

- Updated dependencies [3d64c6b]
- Updated dependencies [e24dd78]
- Updated dependencies [fb5c039]
  - @seamless-auth/core@0.13.0

## 0.12.1

### Patch Changes

- 62da4c2: Normalize a cookie lifetime arriving from upstream, so the two adapters cannot disagree about it.

  Registration failed on Fastify with `TypeError: option maxAge is invalid: 300`. The auth API returns
  `ttl` as the string `"300"` on its registration response. Handler results declare `ttl` as a number
  but fill it from a parsed JSON body, so nothing caught the mismatch.

  From there the adapters diverged. Express multiplies the value into milliseconds, which coerces the
  string to a number and hides the problem, so it has always worked. Fastify passes the value through
  to `cookie`, whose `Number.isInteger` check rejects a string and throws, failing the request.

  `applyCookies` now parses the lifetime once, before it reaches an adapter, and uses the parsed value
  for the `Max-Age`, the `Expires`, and the signed cookie's own expiry. Anything that is not a positive
  whole number of seconds throws with the offending value, rather than issuing a session cookie with a
  lifetime nobody can vouch for.

  The parity suite hand-wrote `ttl` as a number in every scenario, so it agreed on input the real
  upstream does not send. It now covers a string `ttl` through the registration route.

- Updated dependencies [62da4c2]
  - @seamless-auth/core@0.12.1

## 0.12.0

### Minor Changes

- 56438fc: Proxy the public system configuration at `GET /system-config/public`.

  Both adapters serve routes from an explicit list, so a new upstream route is not reachable until it
  is added here. This one returns the configured `loginMethods` to a signed-out caller, which is what
  lets the bundled sign-in screens offer the methods an instance actually has enabled instead of a
  hardcoded guess, and lets them tell whether declining a passkey during registration would leave a
  user with no way back in.

  `getPublicSystemConfigHandler` forwards no identity: no authorization header and no service token,
  matching how the upstream route is served and how `GET /oauth/providers` already behaves here. A
  signed-out browser is the expected caller, so attaching a session would only put a stale cookie in
  the path of the one call that client has to make.

  Requires the `GET /system-config/public` route on the auth API.

### Patch Changes

- Updated dependencies [56438fc]
  - @seamless-auth/core@0.12.0

## 0.11.0

### Minor Changes

- 8e03099: Split the handler result `error` field into `errorCode` and `errorBody`.

  BREAKING for direct consumers of the handler result types. Released as a minor because these packages are pre-1.0, where a minor is the breaking bump. The details are below.

  `error` meant two different things depending on which handler produced it. On 12 sites it held the auth API's whole failure body, forwarded to the caller unchanged. On 8 sites it held a short code that the adapter wrapped as `{ error }`. The declared types could not describe either honestly, and `FinishLoginResult` declared `error?: string` while assigning the whole body. Nothing in the type told an adapter which rendering applied, which is the first thing a second adapter has to get right.

  Failures are now reported through `ResultFailure`, exported from `@seamless-auth/core`:

  - `errorCode?: string` is a code this package chose. Adapters render it as `{ error, details }`.
  - `errorBody?: unknown` is the auth API's own failure body. Adapters forward it unchanged.

  BREAKING for code that reads `result.error` off a handler imported from `@seamless-auth/core/handlers/*`. Read `errorBody` for the auth-flow handlers (login, finishLogin, register, finishRegister, requestOtp, verifyLoginOtp, requestMagicLink, pollMagicLinkConfirmation, verifyMagicLink, switchOrganization, and the OAuth handlers) and `errorCode` for the rest (me, ensureCookies, admin, sessions, internalMetrics, systemConfig). The OAuth handlers return a union, so `"error" in result` becomes `"errorBody" in result`.

  The HTTP responses are unchanged, so no adopter application, SDK, or dashboard needs to change. This was verified rather than assumed: the adapter's failure responses were captured on both revisions across 6 upstream body shapes and 3 route kinds and compared, and all 18 are byte-identical. They were also run through `extractMessage` and `getOAuthErrorCode` from `seamless-auth-react`, with identical results, including the OAuth `code` that has to stay at the top level of the body.

  A new `failureWireFormat` test in `@seamless-auth/express` locks these shapes so later refactors cannot move them silently.

### Patch Changes

- f032a64: Move the remaining guard decisions into core, and fully specify a cookie's lifetime in the response contract.

  `checkOrigin`, `authenticateCookie`, and `authorizeRoles` join `checkProxyIdentity`: each takes the request facts a guard needs and returns a `GuardRejection` or nothing, so an adapter reads headers and cookies and writes a response but decides nothing. The Express origin guard, `requireAuth`, and `requireRole` now call them, which is a straight substitution with no behavior change.

  `SeamlessAuthUser` comes from `@seamless-auth/types`, which already defines it, rather than being declared again here. It is re-exported from `@seamless-auth/core` and `@seamless-auth/express` under the same name, so nothing changes for adopters. The re-export is type-only, so it is erased at compile time and neither `zod` nor the schema barrel enters the runtime module graph.

  `SetCookieCommand` and `ClearCookieCommand` now carry an `expires` alongside `maxAgeSeconds`. Previously the command specified only a max age, and two adapters could satisfy it while emitting different headers: Express sent both `Expires` and `Max-Age`, and a second adapter sent only `Max-Age`, which older clients treat as a session cookie. Specifying both means every adapter emits the same header for the same instruction. Clearing carries the epoch for the same reason.

  No change to what `@seamless-auth/express` sends. The `expires` it now receives explicitly is the value it was already deriving.

- 519a1b0: Give the auth API's contract values one home in `@seamless-auth/core`.

  The external-delivery header and the service-token identity were written out at each call site: the `x-seamless-auth-delivery-mode: "external"` header in three core handlers, the fixed issuer and audience in three places across the adapter, and the `dev-main` key id fallback in three more. Each is defined by `seamless-auth-api`, so changing one is coordinated cross-repo work, and finding every copy was part of the job.

  New exports: `AUTH_DELIVERY_MODE_HEADER`, `EXTERNAL_DELIVERY_MODE`, `EXTERNAL_DELIVERY_HEADERS`, `SERVICE_TOKEN_ISSUER`, `SERVICE_TOKEN_AUDIENCE`, `DEV_JWKS_KID`, `EXTERNAL_DELIVERY_TOKEN_SUBJECT`, and `buildExternalDeliveryAuthorization`, which mints the `Authorization` value for an external-delivery request.

  No behavior change. The minted tokens carry the same header and claims as before, confirmed by decoding them. A new test asserts each contract value literally, so a change to one breaks a named test rather than surfacing as an upstream rejection at runtime.

  The service-token issuer and audience are fixed by the API and are not the adopter's configured audience, which applies to user tokens. That is now stated where the constants are defined rather than in a comment at one of the call sites.

  Part of #72.

- 3c5c1c5: Move the response contract into `@seamless-auth/core`.

  Turning a handler result into an HTTP response was adapter knowledge: sign each session cookie, mirror the set attributes when clearing, clear before setting, write cookies before the body, send an upstream failure body untouched but wrap a code as `{ error, details }`. The Express adapter carried it, copied across nine handlers plus the cookie middleware, and every new adapter would have had to reproduce all of it correctly.

  Core now owns it. New exports:

  - `applyResult(result, adapter, opts)` applies a result to a response.
  - `applyCookies(result, adapter, opts)` applies only the cookie instructions, for middleware that continues the request instead of answering it.
  - `ResponseAdapter`, the three things an adapter must provide: `setCookie`, `clearCookie`, and `send`.
  - `signSessionCookie`, `resolveCookieSameSite`, and the `CookieSameSite`, `CookieSecurityOptions`, `SetCookieCommand`, `ClearCookieCommand`, `SessionCookie`, and `AppliableResult` types.

  Cookie signing moves to core with them, because the cookie format is core's: an adapter that signed differently would mint sessions this package cannot read back.

  The Express adapter drops 291 lines of source and 5.5KB of bundle, and `@seamless-auth/express` no longer carries its own cookie module. Nothing is removed from its public surface. `CookieSameSite` is now re-exported from core rather than declared locally, so `SeamlessAuthServerOptions` is unchanged for adopters.

  Responses are unchanged with one exception, noted below. Status, body, and every `Set-Cookie` header were captured on both revisions across eleven scenarios covering session set and clear, secure and insecure policy, a custom cookie domain, coded and passthrough failures, an empty failure body, and success bodies. All are byte-identical, including `HttpOnly`, `Secure`, `SameSite`, `Domain`, `Path`, and `Max-Age`.

  Empty responses are now consistent about their content type. A route whose upstream returned success with no body previously sent `Content-Type: application/json` with a zero-length body, because the handler called the framework's JSON method with `undefined`. It now sends no content type, matching the routes that already ended the response instead. `Content-Length: 0` is unchanged either way, and a client reading the body sees nothing in both cases, since parsing an empty body fails regardless of the content type. Anything asserting on the content type of an empty response needs updating.

  Part of #72.

- d17896b: Move the passthrough proxy into `@seamless-auth/core`, and fix repeated query parameters being joined.

  The 33 organizations, step-up, TOTP, users, and admin passthrough routes existed only inside the Express adapter, with no core equivalent, so a new adapter would have had to rebuild both the upstream call and the session gate that guards it. New exports:

  - `proxyRequest({ authServerUrl, path, method, authorization, serviceAuthorization, forwardedClientIp, query, body })` forwards a request and returns the upstream status and body unchanged.
  - `checkProxyIdentity({ subject, cookies, identity, ...cookieNames })` is the pure session gate, returning the rejection to send or `undefined` to proceed.
  - `buildQueryString` and `buildUpstreamUrl` replace three separate querystring builders that had drifted apart.

  **Fix:** a repeated query parameter reached the auth API joined into a single comma-separated value on the admin and internal-metrics routes. `GET /admin/auth-events?type=login&type=logout` was forwarded as `type=login,logout`, and the API's `AuthEventQuerySchema` accepts `type` as an array, so the joined value matched no event type and the filter silently returned the wrong set. Array parameters are now forwarded as repeated parameters on every route. Nested objects are dropped rather than stringified, so a query like `?filter[from]=x` can no longer reach the API as `filter=[object Object]`.

  The Express adapter drops 38 lines, `createServer.ts` drops from 705 to 667 lines, and the proxy handler is now a gate check, a call, and a response.

- 0b384e2: Take the messaging types from `@seamless-auth/core` instead of redeclaring them.

  `packages/express/src/messaging.ts` was byte-identical to `packages/core/src/authMessaging.ts`, so every messaging type was declared twice and the two copies could drift without anything failing. The express copy is deleted and the re-exports now point at core, matching the pattern already used for `SeamlessUser`, `hasScopedRole`, and `roleGrantsAccess`.

  No public surface change. `@seamless-auth/express` exports the same type names from its package root, and the deleted module was never reachable on its own because the package declares only a root export. The types the adapter and the core now share are one declaration rather than two structurally identical ones.

- 1d0c45c: Encode the provider id on the OAuth provider admin routes before forwarding it upstream.

  `PATCH` and `DELETE /system-config/oauth-providers/:id` interpolated `req.params.id` straight into the upstream URL. Every other proxied route param goes through `encodeURIComponent`, and these two were missed when that pass landed. A param carrying `?`, `#`, or an encoded `/` was decoded into the URL raw, so it could append or override upstream query parameters or reshape the upstream path.

  An id of `abc?admin=1` was forwarded as `/system-config/oauth-providers/abc?admin=1`, turning attacker-controlled input into an upstream query parameter. It is now forwarded as a single encoded path segment, which upstream rejects as an unknown id.

  The routes require an authenticated access session, so this is not reachable anonymously.

- 17c5487: Move auth message delivery into `@seamless-auth/core`.

  `deliverAuthMessage`, `applyExternalDelivery`, and `stripDelivery` lived in the Express adapter but had no framework coupling: their only imports were the messaging types, which already came from core. Every future adapter would have had to reimplement or copy them. They now sit beside the messaging contract in core and are exported from the package root, and the adapter imports them.

  `applyExternalDelivery`, `deliverAuthMessage`, and `stripDelivery` are new named exports of `@seamless-auth/core`. Nothing is removed from `@seamless-auth/express`: the three helpers were internal to it and were never exported.

  The warning logged when external delivery is requested but the auth API returns no delivery payload is now prefixed `[SeamlessAuth]` rather than `[SEAMLESS-AUTH-EXPRESS]`, matching the rest of core. The text is unchanged. Anything matching on that prefix in log processing needs updating.

  Part of #72.

- 583271a: Preserve the upstream error detail on the admin, session, internal-metrics, and system-config proxy routes.

  These handlers read the failure code out of the upstream body's `error` key and fell back to a constant (`admin_request_failed`, `session_request_failed`, `internal_request_failed`, `failed_to_fetch_roles`, `failed_to_fetch_config`, `failed_to_update_config`) whenever that key was missing. The auth API answers a validation failure with a Zod body shaped `{ name, message }` and no `error` key, so every validation failure collapsed to the constant. A `PATCH /admin/users/:id` rejected for its `phone` field came back as `{"error":"admin_request_failed"}`, with nothing naming the field, and the detail was not recoverable from the API's request logs either.

  The handler results and the Express responses now carry the upstream detail. `error` is the upstream `error` string when present, otherwise the upstream `message` string, and only then the constant fallback for an empty or non-JSON-object body. A new optional `details` field carries the parsed upstream body whenever it holds more than the derived `error` string, so a Zod body reaches the caller intact.

  This is additive: a response that already carried an upstream `error` code is unchanged and gains no `details` key. Callers that switch on the constant fallback for validation failures should read `details` (or the now-descriptive `error`) instead.

- Updated dependencies [f032a64]
- Updated dependencies [c52b5d1]
- Updated dependencies [519a1b0]
- Updated dependencies [3c5c1c5]
- Updated dependencies [d17896b]
- Updated dependencies [9735f83]
- Updated dependencies [9e04625]
- Updated dependencies [82fc15a]
- Updated dependencies [d7d408d]
- Updated dependencies [744418b]
- Updated dependencies [17c5487]
- Updated dependencies [583271a]
- Updated dependencies [a5e3070]
- Updated dependencies [8e03099]
  - @seamless-auth/core@0.11.0

## 0.10.0

### Minor Changes

- fa1c736: Remove the admin bootstrap invite flow from the adapter.

  The Seamless Auth API dropped the flow, so `POST /internal/bootstrap/admin-invite` no longer exists upstream and the API never emits a `bootstrap_invite_email` delivery. Everything the adapter carried for it was unreachable: the proxy route returned whatever the upstream 404 produced, and the delivery branch could not be selected. The first admin is now granted through the API's `OWNER_EMAIL` instead.

  BREAKING: `bootstrapAdminInviteHandler` (`@seamless-auth/core/handlers/bootstrapAdminInvite`) and the `SendBootstrapInviteEmailInput` type are gone, `AuthMessagingHandlers.sendBootstrapInviteEmail` and `AuthMessageOverrides.bootstrapInviteEmail` are removed, and `bootstrap_invite_email` is no longer a member of `AuthDeliveryInstruction`. Adopters passing a `sendBootstrapInviteEmail` handler or a `bootstrapInviteEmail` override should drop it; `handlers` is a `Partial`, so nothing else needs to change. Callers of the `/internal/bootstrap/admin-invite` route get a 404 from the adapter now rather than from the upstream API.

  The `bootstrapToken` entries in the core redaction patterns stay. They are a log-scrubbing denylist, and keeping a stale term only makes scrubbing more conservative.

### Patch Changes

- Updated dependencies [fa1c736]
  - @seamless-auth/core@0.10.0

## 0.9.0

### Minor Changes

- de96f29: Breaking: remove the duplicate `sub` field from `SeamlessAuthUser`.

  `requireAuth` populated both `id` and `sub` on `req.user` from the same access token `sub` claim.
  Only `id` remains, which is also the identifier exposed by `getSeamlessUser`, so both user sources
  now agree on one field name.

  Adopters must replace `req.user.sub` with `req.user.id`. Any defensive `user.sub ?? user.id`
  coalescing can be reduced to `user.id`. The `sub` claim inside JWT payloads is unchanged.

  `getSeamlessUser` also gains a real return type. It previously returned `any` by default, which is
  what made that coalescing look necessary. It now returns the exported `SeamlessUser` interface
  (`id`, `email`, `phone`, `roles`, plus optional `lastLogin` and `activeOrganizationId`), matching
  the auth API's `GET /users/me` response. The generic parameter is unchanged for callers that pass
  their own type.

- 9bc928d: Fix two security issues in the Express adapter.

  Cookie clearing now mirrors the cookie set path. `clearSessionCookie` and
  `clearAllCookies` previously emitted a clearing header with no `Secure` or
  `SameSite`, which browsers reject in a cross-site response. In the default
  cross-site deployment that meant logout returned 204 and revoked the session
  upstream while the signed cookie survived in the browser and stayed valid for
  every route guarded by `requireAuth` until its own TTL expired.

  BREAKING: `GET /auth/logout` and `GET /auth/magic-link` are removed. Both were
  state-changing routes reachable as simple cross-site requests, so an `<img src>`
  on any page could revoke all of a user's sessions or trigger magic-link emails.
  Use `DELETE /auth/logout/all` in place of `GET /auth/logout`, and the new
  `POST /auth/magic-link` in place of `GET /auth/magic-link`.

- 9d25cca: Add a router-level CSRF guard that rejects cross-site state-changing requests when the adapter issues `SameSite=None` cookies.

  The guard enforces `Sec-Fetch-Site` by default with no configuration: a non-safe request (anything other than GET, HEAD, or OPTIONS) is rejected with 403 when `Sec-Fetch-Site` is `cross-site`. Page JavaScript cannot forge that header and same-origin SPA calls send `same-origin` or `same-site`, so legitimate traffic passes untouched. When `Sec-Fetch-Site` is absent (older browsers), the request `Origin` is matched against the new opt-in `allowedOrigins` option; if `allowedOrigins` is unset the request passes, so nobody regresses. Server-to-server callers that send neither header pass, and a literal `null` origin is treated as cross-site. The guard only activates when the effective `sameSite` is `none`.

- 827b4ed: Serve the OTP generate routes over POST instead of GET.

  `GET /auth/otp/generate-phone-otp`, `-email-otp`, and their `-login-` variants were state-changing routes (each sends an SMS or email) reachable as a simple cross-site request, so an `<img src>` on any page could trigger unbounded OTP messages to a signed-in user. This is the same vector already closed for `/auth/magic-link`.

  BREAKING: the four `GET /auth/otp/generate-*` routes are removed and replaced with POST. Pair this with `@seamless-auth/react` 0.5.0 or later, which requests them over POST. An older SDK that still issues GET will get a 404.

- d3e9274: Post-release follow-up cleanups from the pre-release audit.

  - Bound the refresh-result cache in core. Entries were keyed by the rotating refresh cookie and never revisited, so the map grew without limit and retained tokens for the process lifetime. It now sweeps expired entries (throttled) and caps total size.
  - Memoize the JWKS key set per auth-server URL in `verifySignedAuthResponse`. It was rebuilt on every call, so jose's key cache and refetch cooldown never engaged and every verification made an extra request to `/.well-known/jwks.json`.
  - `SeamlessAuthUser.email` is now optional and `phone` is `string | null`, matching the cookie payload and the upstream `/users/me` shape. This is a type-level change: consumers that treated `phone` as a non-null `string` will need to handle `null`.
  - Export `redactSensitiveText` from core and use it to mask tokens and secrets before the Express router logs an unhandled error.
  - Reorder the `/magic-link/check` cookie requirement so it is no longer shadowed by `/magic-link`, throw a clear error when a route parameter is missing instead of forwarding the literal string `"undefined"`, correct the `Missing cookieSecret` message that named a removed environment variable, and drop a redundant terminal `.end()` after `res.json(...)`.

- 072d65a: **Breaking:** remove the `issuer` option from `SeamlessAuthServerOptions`. Delete the `issuer` line from your `createSeamlessAuthServer(...)` call; no other change is needed.

  The option was required but write-only. Since the silent-refresh path moved to the fixed M2M contract constants (`iss: seamless-portal-api`, `aud: seamless-auth`), the adopter-supplied value reached nothing, so removing it changes no runtime behavior. `audience` is unaffected and stays required: it is enforced when verifying signed auth-server responses.

  The adapter README also documents a deployment constraint that produced an opaque failure: `authServerUrl` must exactly match the auth server's `ISSUER` environment variable, because signed responses are verified with `iss === authServerUrl`. Pointing the adapter at an internal address while the auth server issues its public URL fails every login with only a generic verification error.

- d1bbc6d: Require Express 5.

  BREAKING: the `express` and `@types/express` peer ranges are now `>=5.0.0`, up from `>=4.18.0` and `>=4.17.0`. Adopters still on Express 4 need to upgrade their application before taking this release.

  Under Express 4 a rejected handler promise was never routed anywhere, so an upstream failure (a network error reaching the auth server, for example) left the request hanging until the client timed out. Express 5 forwards rejected handler promises to error middleware, which makes those failures terminate properly.

  The router now also registers its own error middleware. The Express built-in handler answers with an HTML stack trace, including absolute server paths, whenever `NODE_ENV` is not `production`. Route errors now return `500` with a JSON `{ "error": "internal_error" }` body and are logged server side instead.

- 2627da4: Send a genuine machine-to-machine service token on proxied routes, and derive the forwarded client IP from a trusted hop.

  `authFetch` no longer falls back to `authorization` when no `serviceAuthorization` is given, so the browser user's access token is never placed in the `x-seamless-service-token` header. The user's identity now travels in `Authorization` only. `serviceAuthorization` is accepted by every core handler that already accepted `forwardedClientIp`.

  The Express adapter mints a real HS256 service token for proxied routes, signed with the configured `serviceSecret` and carrying the fixed `iss`/`aud` the auth server requires. The auth server only honors `x-seamless-client-ip` when a valid service token accompanies it, so client IP forwarding previously no-opped: IP-keyed rate limiters and audit records attributed proxied requests to the adapter's egress IP instead of the end user's. Tokens are reused for 45 seconds rather than signed per request.

  The forwarded client IP is now validated as a real IP address, and is dropped when Express `trust proxy` is set to blanket `true`, since `req.ip` is then taken from a client-supplied `X-Forwarded-For`. Set `trust proxy` to an explicit hop count or subnet. A new `resolveClientIp` option lets adopters derive the address themselves when their topology needs it.

### Patch Changes

- 3342a66: Correct the adapter usage docs. The README Quick Start now passes every required option (`authServerUrl`, `cookieSecret`, `serviceSecret`, `audience`) and calls `requireAuth({ cookieSecret })`, so the copy-paste example runs. The Environment Variables table, which listed variables the adapter never reads (including unrelated database settings), is replaced with a configuration section stating that all settings are passed as options. The `requireAuth` JSDoc no longer claims the guard performs token refresh or documents a positional signature it does not accept, and its duplicated options interface is removed.
- 9bae2bf: Register `/users/update`, `/users/credentials`, `/sessions`, and `/admin/credential-count` in the core cookie requirements table. Without these entries the ensureCookies middleware never populated `req.cookiePayload`, so `/users/update` and `/users/credentials` returned 401 and `/sessions` and `/admin/credential-count` failed to forward the access token upstream.
- 9f12585: Drive cookie `Secure` and `SameSite` from explicit adapter options instead of ambient `NODE_ENV`.

  Session cookies previously only got `Secure` and `SameSite=None` when `process.env.NODE_ENV === "production"`, so a production deploy that forgot to set `NODE_ENV` shipped session cookies over plaintext HTTP with a weaker CSRF posture.

  `createSeamlessAuthServer` and `createEnsureCookiesMiddleware` now accept:

  - `cookieSecure?: boolean`, defaulting to `true`
  - `cookieSameSite?: "lax" | "none" | "strict"`, defaulting to `none` when secure and `lax` otherwise

  Cookies are now secure by default in every environment. Set `cookieSecure: false` for local HTTP development. If you relied on the old behavior to develop over plain HTTP without setting `NODE_ENV=production`, add `cookieSecure: false` to your local configuration.

- 0672bd8: Move secret strength validation into the core and apply it to every entry point that accepts a secret.

  The 32 character minimum on `cookieSecret` and `serviceSecret` previously only guarded
  `createSeamlessAuthServer` and `createEnsureCookiesMiddleware` in the Express adapter, so an adopter
  calling a core function or `requireAuth` directly got no protection.

  `@seamless-auth/core` now owns the check and exports `MIN_SECRET_LENGTH`, `assertSecretStrength`,
  and `assertSecrets`. It runs in `ensureCookies`, `refreshAccessToken`, `getSeamlessUser`, and
  `createServiceToken`. The Express adapter re-uses the core implementation and adds it to
  `requireAuth`, which previously only checked that `cookieSecret` was present.

  `verifyCookieJwt` and `verifyRefreshCookie` are deliberately unchanged. They are low-level
  primitives with a documented "return `null` on failure" contract, and every code path in these
  packages that reaches them validates the secret first.

  Adopters passing a secret shorter than 32 characters to any of these functions will now get a thrown
  error naming the option. Generate replacements with a CSPRNG, for example `openssl rand -base64 48`.

- cb84eb4: Encode user-derived path segments before interpolating them into upstream auth server URLs.

  Admin handlers, session handlers, and the Express `/magic-link/verify/:token` route interpolated route params directly into the upstream URL. A param carrying an encoded `?`, `#`, `;`, or `%2F` was decoded into the URL raw, so it could append or override upstream query params or reshape the upstream path.

  Every user-derived segment now goes through `encodeURIComponent`, matching the organization and OAuth routes. A param that previously reshaped the upstream request is now confined to a single path segment, which upstream rejects as an unknown id.

- 656288a: Stop rewriting client errors to 500 in the router error middleware. `express.json()` is mounted on the same router, so body-parser failures land in the catch-all. Those errors carry their own status (400 for `entity.parse.failed`, 413 for `entity.too.large`), and the middleware discarded it: a malformed JSON body answered `500 {"error":"internal_error"}` instead of 400. The middleware now honors a 4xx status from `status` or `statusCode` and answers with a generic body (`bad_request`, or `payload_too_large` for 413). Genuine 5xx failures are unchanged and still answer `500 {"error":"internal_error"}`.

  Client errors are also no longer written to `console.error`. Every malformed request produced an error-level log line, so an unauthenticated caller could generate unbounded error log volume. Only 5xx failures log now.

  The error object is still never serialized to the client. That matters here because `entity.parse.failed` errors carry a `body` property holding the raw payload, so echoing the parser error would reflect request content back.

- 69ad64a: Fix `DELETE /users/credentials` proxying to the auth API as a `POST`. The adapter now forwards the request as a `DELETE`, matching the API's `deleteCredential` contract (the previous default hit `updateCredential` instead).
- 4748a6b: Forward the service token from `getSeamlessUser`, so the client IP it sends is honored again.

  `GetSeamlessUserOptions` did not declare `serviceAuthorization` and the core `authFetch` call never passed it. The Express adapter still computed the service token and passed it, but an `as GetSeamlessUserOptions` cast on the option literal discarded it without a type error. Every `getSeamlessUser` call therefore sent `x-seamless-client-ip` with no accompanying service token, and the auth server ignores the forwarded IP unless a valid service token rides with it. Rate limiting, lockout, and anomaly detection attributed those requests to the adapter's egress IP instead of the end user's. This restores the behavior added in 0.7.0.

  `GetSeamlessUserOptions.authorization` is now optional, which matches what the adapter already passed: it resolves the user's access token from `req.cookiePayload` or `req.user`, both of which are unset when `getSeamlessUser` is called outside the auth router or the `requireAuth` guard. The required type was only satisfied by the same cast that hid the dropped service token.

- e9bd7a1: Fix assorted correctness bugs:

  - Magic link polling no longer returns a body with its 204 response. Express strips bodies on 204, so the message was never delivered. The 204 status is unchanged.
  - `getSeamlessUser` no longer throws when the auth server returns a 200 with an empty body. It resolves to null instead.
  - `/internal/auth-events/grouped` now forwards query params to the auth server, matching the summary and timeseries routes. Grouping and filter params were previously ignored.
  - The bootstrap admin invite handler now surfaces string-shaped upstream errors instead of falling back to `bootstrap_failed`, and no longer throws when the request has no parsed body.

- 6ea09c9: Export `createSeamlessAuthServer` by name. The symbol was imported into the package entry point and used only for the default export, so `import { createSeamlessAuthServer } from "@seamless-auth/express"` resolved to `undefined` and threw `TypeError: createSeamlessAuthServer is not a function`. That is the form used by the README Quick Start, every other README example, and the Express template scaffold, so the documented setup path did not run. The default export is unchanged and still works.

  The adapter README also documented a `getSeamlessUser` signature that no longer exists. It showed `getSeamlessUser(req, authServerUrl, cookieName?)`, while the real signature takes the same options object as `createSeamlessAuthServer`. Following the documented call reached the core secret check and threw on a missing `cookieSecret`.

  Both packages now carry a smoke test that imports every documented symbol by name from the built `dist`, so a named export that goes missing fails the suite instead of shipping.

- 3296263: Proxy the new OAuth provider admin routes to the auth API: `GET`/`POST /system-config/oauth-providers` and `PATCH`/`DELETE /system-config/oauth-providers/:id`, all gated on the access identity. Register `/system-config/oauth-providers` in the core cookie requirements table so the ensureCookies middleware populates `req.cookiePayload` for both the collection and the id-scoped routes; without it the proxy never attaches the access token and the routes fail closed.
- c53ab04: Correct published package metadata. Both packages now declare `engines.node` matching the Node 24 repo baseline, point `repository.url` at the repo root with a `directory` field, and declare a `bugs` URL. The express package gains the `homepage` field the core package already had.
- 44f98d0: Close two path-encoding containment gaps.

  The Express console proxy relied on `new URL` normalizing `..` segments to keep requests inside the mounted subtree, but WHATWG `URL` does not decode `%2f` or `%5c`, so `/console/..%2fadmin/users` passed the prefix check and was forwarded upstream verbatim where a decoding upstream could escape the console subtree. The proxy now rejects any subpath containing an encoded path separator with a 400.

  The core `verifyMagicLinkHandler` interpolated its token into the upstream path without `encodeURIComponent`, unlike every sibling handler. A caller wiring it to a route param could send a traversal- or query-shaped token that reshaped the upstream request while carrying the caller's service authorization. The token is now encoded to a single path segment.

- 49e31f9: Pre-release documentation and metadata corrections. The `requireRole` JSDoc example no longer calls `requireAuth()` with no arguments (which does not compile and throws), its malformed code fence is closed, and it now shares a constructed guard. The README Quick Start startup log matches its listen port, the `createSeamlessAuthServer` options block lists the `resolveClientIp` option, and the end-to-end flow references the real `webAuthn/login/finish` route. Both packages now declare `keywords` for npm discoverability.
- 7e65ca5: Fix the silent-refresh service token so it carries the M2M contract issuer and audience (`iss: seamless-portal-api`, `aud: seamless-auth`) instead of the adopter-configured issuer and the auth server URL. The auth API validates the forwarded service token with a fixed issuer and audience, so the previous values caused the token to be rejected and the real client IP to be dropped on refresh, breaking IP-based rate limiting and anomaly detection.
- 682c9f8: Remove the redundant `as any` / option-object casts across the Express adapter so the compiler checks each option literal against its handler interface. These casts were the construct that previously let a mistyped option (`serviceAuthorization`) be silently dropped. No public API change. One internal cleanup with a visible edge case: the internal metrics handlers now reduce an array-valued query parameter to its first value rather than letting it reach the upstream comma-joined, which the scalar handler contract never supported.
- 0a65ef6: Validate secret strength at startup, warn on the dev JWKS key id, and stop logging the cookie payload.

  `cookieSecret` and `serviceSecret` were only checked for presence, so a short secret could be brute
  forced offline and used to forge cookie sessions and service tokens. Both are now required to be at
  least 32 characters. `createSeamlessAuthServer` and `createEnsureCookiesMiddleware` throw with a
  clear message when a secret is missing or too short.

  This is a behavior change at startup: a deployment running with a weak secret will now fail fast
  instead of starting. Generate replacements with a CSPRNG, for example `openssl rand -base64 48`.

  `jwksKid` still defaults to `dev-main`, but the adapter now logs a warning when the default is used
  so an unconfigured key id is visible in production logs.

  `createSeamlessAuthServer` no longer passes `req.cookiePayload` to `console.warn` when a request is
  missing its session subject. The payload could contain `token`, `sub`, and `roles`.

- c7f6a98: Bind the configured `audience` when verifying signed auth responses. `verifySignedAuthResponse` now enforces the `aud` claim in `jwtVerify`, and the login, finishLogin, finishRegister, OAuth, OTP, magic-link, and switch-organization handlers thread `SeamlessAuthServerOptions.audience` through to it. Previously only the issuer was checked, so on a multi-relying-party auth server a token minted by the same issuer for a different application would pass verification and be accepted as this app's session.
- 2b71440: Warn when external delivery is requested but the auth server returns no delivery payload. The four auth-message routes (OTP email, OTP SMS, magic-link email, bootstrap invite email) previously fell through to a plain success response in that case, so a `serviceSecret` that does not match the auth server's `API_SERVICE_TOKEN` produced a successful-looking response with no message sent and nothing logged. The delivery branch shared by those routes is now a single `applyExternalDelivery` helper that logs a warning on a missing payload. Response bodies and status codes are unchanged. The messaging section of the README now documents `serviceSecret` as a prerequisite for auth-message delivery.
- Updated dependencies [de96f29]
- Updated dependencies [9bae2bf]
- Updated dependencies [0672bd8]
- Updated dependencies [cb84eb4]
- Updated dependencies [4748a6b]
- Updated dependencies [c2746aa]
- Updated dependencies [e9bd7a1]
- Updated dependencies [3296263]
- Updated dependencies [c53ab04]
- Updated dependencies [44f98d0]
- Updated dependencies [d3e9274]
- Updated dependencies [49e31f9]
- Updated dependencies [2627da4]
- Updated dependencies [c7f6a98]
  - @seamless-auth/core@0.9.0

## 0.8.0

### Minor Changes

- d769c0d: Add `createSeamlessConsoleProxy` to serve the Seamless admin dashboard SPA at `/console` on the same origin as the adapter's `/auth/*` endpoints. The companion Router reverse-proxies `GET`/`HEAD` requests to the auth API's `/console`, forwards the upstream status and cache headers, guards against path traversal outside the console subtree, and never forwards the incoming session cookie or Authorization header upstream.

## 0.7.1

### Patch Changes

- ce6a577: Fix requireAuth dropping the access token from req.user. The middleware now
  attaches the inner access token as req.user.token, so getSeamlessUser and
  buildServiceAuthorization can forward it as the bearer credential when calling
  the auth server. Previously trusted server adapters received a "Missing bearer"
  error and every authenticated route returned 401.

## 0.7.0

### Minor Changes

- 2b1a07a: Expose TOTP routes through the adapter. `@seamless-auth/express` now mounts
  `GET /auth/totp/status`, `POST /auth/totp/enroll/start`,
  `POST /auth/totp/enroll/verify`, `POST /auth/totp/disable`, and
  `POST /auth/totp/verify-mfa`, proxying the caller's access session upstream like
  the step-up routes. This lets frontends drive TOTP enrollment, management, and
  TOTP-based step-up verification, which previously had no adapter surface.

  `@seamless-auth/core` adds the matching access-cookie requirements for those
  paths and now matches cookie requirements case-insensitively. Express route
  matching is case-insensitive by default, so a client path whose casing differed
  from the mounted route (for example `/webauthn/...` vs `/webAuthn/...`)
  previously failed the case-sensitive requirement lookup, silently skipped cookie
  loading, and broke the request downstream. The lookup is now normalized.

  TOTP as a login second factor is intentionally not included: the auth API does
  not currently gate login on TOTP, so `/totp/verify-login` has no trigger yet.

### Patch Changes

- ab85a16: Don't crash on non-JSON upstream responses. `authFetch` now parses response bodies
  defensively, so a plain-text error (e.g. a rate-limited `429 Too many requests`) or an
  empty body (`204`) no longer throws in handlers that read the body before checking the
  status — which previously surfaced as an unhandled rejection that took down the adapter
  process. Non-JSON bodies are returned as `{ message: <text> }`; empty bodies as
  `undefined`. Fixes #41.
- 07c9837: Issue a session on OTP-based registration. Registration now starts with just an
  email, and verifying the registration email OTP completes sign-up and returns a
  session. The adapter previously proxied `/otp/verify-email-otp` and
  `/otp/verify-phone-otp` without setting cookies, so browser users finished
  registration unauthenticated. A new `verifyRegistrationOtpHandler` (core) plus a
  `verifyRegistrationOtp` express handler now set the session cookies on these
  routes (tolerating a phone-first step that returns no session yet), mirroring the
  login OTP verify handlers.
- 26ba2e3: fix: updates core implementation to supply the authorization value during polling for magic links
- 70cf1c2: Fixes for deleting users as an admin, and internal auth events summary route token handling
- Updated dependencies [ab85a16]
- Updated dependencies [07c9837]
- Updated dependencies [26ba2e3]
- Updated dependencies [2b1a07a]
- Updated dependencies [70cf1c2]
  - @seamless-auth/core@0.7.0

## 0.6.0

### Patch Changes

- e52ff77: Don't crash on non-JSON upstream responses. `authFetch` now parses response bodies
  defensively, so a plain-text error (e.g. a rate-limited `429 Too many requests`) or an
  empty body (`204`) no longer throws in handlers that read the body before checking the
  status — which previously surfaced as an unhandled rejection that took down the adapter
  process. Non-JSON bodies are returned as `{ message: <text> }`; empty bodies as
  `undefined`. Fixes #41.
- 3cf132e: Issue a session on OTP-based registration. Registration now starts with just an
  email, and verifying the registration email OTP completes sign-up and returns a
  session. The adapter previously proxied `/otp/verify-email-otp` and
  `/otp/verify-phone-otp` without setting cookies, so browser users finished
  registration unauthenticated. A new `verifyRegistrationOtpHandler` (core) plus a
  `verifyRegistrationOtp` express handler now set the session cookies on these
  routes (tolerating a phone-first step that returns no session yet), mirroring the
  login OTP verify handlers.
- 39f7aad: fix: updates core implementation to supply the authorization value during polling for magic links
- 46f4f02: Fixes for deleting users as an admin, and internal auth events summary route token handling
- Updated dependencies [e52ff77]
- Updated dependencies [3cf132e]
- Updated dependencies [39f7aad]
- Updated dependencies [46f4f02]
  - @seamless-auth/core@0.6.0

## 0.5.4

### Patch Changes

- b4a1491: fix: updates core implementation to supply the authorization value during polling for magic links
- f3206ea: Fixes for deleting users as an admin, and internal auth events summary route token handling
- Updated dependencies [b4a1491]
- Updated dependencies [f3206ea]
  - @seamless-auth/core@0.5.4

## 0.5.3

### Patch Changes

- 3d979b1: Fixes for deleting users as an admin, and internal auth events summary route token handling
- Updated dependencies [3d979b1]
  - @seamless-auth/core@0.5.3

## 0.5.2

### Patch Changes

- ac96299: Operational tidy work and extension of the logout functions for future use
- Updated dependencies [ac96299]
  - @seamless-auth/core@0.5.2

## 0.5.1

### Patch Changes

- e39adc8: Move package development and release management to a pnpm workspace backed by
  Changesets. The Express adapter now resolves core through a local workspace link
  in development while publishing a normal semver dependency for adopters.
- Updated dependencies [e39adc8]
  - @seamless-auth/core@0.5.1
