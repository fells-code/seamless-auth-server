// Runs the same requests through the Next.js route handler and the Express
// adapter against the same mocked auth API and compares what comes back. The
// scenarios are the Fastify parity suite's, so all three adapters are held to
// one contract.
import { jest } from "@jest/globals";
import { parse as parseCookieHeader } from "cookie";
import express from "express";
import jwt from "jsonwebtoken";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import request from "supertest";

const {
  createSeamlessAuthHandler,
  createSeamlessConsoleProxy,
  requireAuth: nextRequireAuth,
  requireRole: nextRequireRole,
} = await import("../dist/index.js");
const {
  default: createSeamlessAuthServer,
  createSeamlessConsoleProxy: createExpressConsoleProxy,
  requireAuth: expressRequireAuth,
  requireRole: expressRequireRole,
} = await import("../../express/dist/index.js");

// Unsigned: the adapter only reads the inner token's type, the auth API verifies it.
const ACCESS_TOKEN = `e30.${Buffer.from(JSON.stringify({ typ: "access" })).toString("base64url")}.sig`;

const COOKIE_SECRET = "cookie-secret-cookie-secret-cookie-secret";
const SERVICE_SECRET = "service-secret-service-secret-service-secret";

const OPTIONS = {
  fetchManifest: false,
  authServerUrl: "https://auth.example.com",
  cookieSecret: COOKIE_SECRET,
  serviceSecret: SERVICE_SECRET,
  audience: "https://auth.example.com",
  jwksKid: "test-main",
};

const { privateKey, publicKey } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), alg: "RS256", kid: "k1", use: "sig" };

async function accessToken(claims, key = privateKey) {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer(OPTIONS.authServerUrl)
    .setAudience(OPTIONS.audience)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(key);
}

const REFRESHED_ACCESS_TOKEN = await accessToken({
  sub: "user-123",
  typ: "access",
  sid: "s-2",
  roles: ["admin"],
});

// What the auth API answers a registration with: an ephemeral token the adapter
// verifies before it sets the registration cookie.
const REGISTRATION_TOKEN = await accessToken({ sub: "user-123", typ: "ephemeral" });

// Serves the key set alongside the response, for routes that verify the token.
function withJwks(response) {
  return jest.fn(async (url) =>
    String(url).endsWith("/.well-known/jwks.json")
      ? upstream(200, { keys: [jwk] })
      : response,
  );
}

function upstream(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

function signed(payload, ttl = "300s") {
  return jwt.sign(payload, COOKIE_SECRET, {
    algorithm: "HS256",
    expiresIn: ttl,
  });
}

const accessCookie = () =>
  `seamless-access=${signed({ sub: "user-123", roles: ["admin"], sessionId: "s-1", token: ACCESS_TOKEN })}`;
const preAuthCookie = () =>
  `seamless-ephemeral=${signed({ sub: "user-123", token: "pre-auth" })}`;

function buildExpress(options = {}) {
  const app = express();
  app.use("/auth", createSeamlessAuthServer({ ...OPTIONS, ...options }));
  return app;
}

// Cookie values are signed JWTs carrying iat/exp, so they differ per run. Keep
// the name and the attributes, which are what policy depends on.
function normalizeCookies(raw) {
  return (raw ?? [])
    .map((value) => {
      const [pair, ...attrs] = value.split("; ");
      const name = pair.slice(0, pair.indexOf("="));
      const body = pair.slice(pair.indexOf("=") + 1);
      return [
        `${name}=${body === "" ? "<cleared>" : "<signed>"}`,
        ...attrs
          .map((a) => (a.startsWith("Expires=") ? "Expires=<t>" : a))
          .sort(),
      ].join("; ");
    })
    .sort();
}

function parseBody(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// What the browser client sends: a state-changing request declares JSON even
// with no body, which forces a CORS preflight (#256).
function clientHeaders(method, headers) {
  const declared = Object.keys(headers ?? {}).some(
    (name) => name.toLowerCase() === "content-type",
  );
  return method.toLowerCase() === "get" || declared
    ? (headers ?? {})
    : { "content-type": "application/json", ...(headers ?? {}) };
}

async function viaNext({ method, path, cookie, headers, payload, options }) {
  const handlers = createSeamlessAuthHandler({ ...OPTIONS, ...options });
  const verb = method.toUpperCase();
  const requestHeaders = {
    ...clientHeaders(method, headers),
    ...(cookie ? { cookie } : {}),
  };

  const res = await handlers[verb](
    new Request(`http://localhost/auth${path}`, {
      method: verb,
      headers: requestHeaders,
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    }),
  );

  return {
    status: res.status,
    body: parseBody(await res.text()),
    cookies: normalizeCookies(res.headers.getSetCookie()),
  };
}

async function viaExpress({ method, path, cookie, headers, payload, options }) {
  let req = request(buildExpress(options))[method](`/auth${path}`);
  req = req.set(clientHeaders(method, headers));
  if (cookie) req = req.set("Cookie", cookie);
  if (payload !== undefined) req = req.send(payload);

  const res = await req;

  return {
    status: res.status,
    body: parseBody(res.text),
    cookies: normalizeCookies(res.headers["set-cookie"]),
  };
}

// The auth API for a silent refresh: rotates the session, publishes the key
// set the rotated token is verified against, and answers the route itself.
function refreshUpstream(refreshBody) {
  return jest.fn(async (url) => {
    const href = String(url);
    if (href.endsWith("/.well-known/jwks.json")) {
      return upstream(200, { keys: [jwk] });
    }
    if (href.endsWith("/refresh")) return upstream(200, refreshBody);
    return upstream(200, { user: { id: "u1" } });
  });
}

async function bothAdapters(scenario, upstreamResponse) {
  global.fetch = withJwks(upstreamResponse);
  const next = await viaNext(scenario);

  global.fetch = withJwks(upstreamResponse);
  const expressResult = await viaExpress(scenario);

  return { next, express: expressResult };
}

describe("next.js and express adapters agree", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const REFRESH_OK = {
    sub: "user-123",
    token: REFRESHED_ACCESS_TOKEN,
    refreshToken: "new-refresh",
    roles: ["admin"],
    email: "user@example.com",
    phone: null,
    ttl: 300,
    refreshTtl: 3600,
  };

  it.each([
    [
      "login failure forwards the upstream body",
      { method: "post", path: "/login", payload: { identifier: "a@b.c" } },
      upstream(400, { error: "account_locked" }),
    ],
    [
      "login failure keeps an OAuth sibling code",
      { method: "post", path: "/login", payload: { identifier: "a@b.c" } },
      upstream(400, {
        error: "oauth_profile_error",
        message: "Email not verified",
        code: "oauth_email_not_verified",
      }),
    ],
    [
      "login failure with a validation body",
      { method: "post", path: "/login", payload: { identifier: "a@b.c" } },
      upstream(400, { name: "ZodError", message: "bad" }),
    ],
    [
      "admin proxy normalizes a coded failure",
      {
        method: "patch",
        path: "/admin/users/user-1",
        cookie: accessCookie(),
        payload: { phone: "" },
      },
      upstream(400, { name: "ZodError", message: "bad" }),
    ],
    [
      "admin list success",
      { method: "get", path: "/admin/users", cookie: accessCookie() },
      upstream(200, { users: [] }),
    ],
    [
      "sessions list success",
      { method: "get", path: "/sessions", cookie: accessCookie() },
      upstream(200, { sessions: [] }),
    ],
    [
      "metrics dashboard success",
      {
        method: "get",
        path: "/internal/metrics/dashboard",
        cookie: accessCookie(),
      },
      upstream(200, { totals: {} }),
    ],
    [
      "metrics funnel success",
      {
        method: "get",
        path: "/internal/metrics/funnel?from=2026-01-01&to=2026-02-01",
        cookie: accessCookie(),
      },
      upstream(200, { passkeyAdoption: { users: 5, withPasskey: 3 } }),
    ],
    [
      "metrics funnel without the required session",
      { method: "get", path: "/internal/metrics/funnel" },
      upstream(200, {}),
    ],
    [
      "metrics sign-ins success",
      {
        method: "get",
        path: "/internal/metrics/sign-ins?from=2026-01-01&to=2026-02-01",
        cookie: accessCookie(),
      },
      upstream(200, { signIns: { success: 371, failed: 21 }, breakdown: [] }),
    ],
    [
      "metrics sign-ins without the required session",
      { method: "get", path: "/internal/metrics/sign-ins" },
      upstream(200, {}),
    ],
    [
      "system config roles success",
      { method: "get", path: "/system-config/roles", cookie: accessCookie() },
      upstream(200, { roles: ["admin"] }),
    ],
    [
      "passthrough proxy success",
      { method: "get", path: "/organizations", cookie: accessCookie() },
      upstream(200, { organizations: [] }),
    ],
    [
      "passthrough proxy forwards a 4xx",
      { method: "get", path: "/organizations", cookie: accessCookie() },
      upstream(403, { error: "forbidden" }),
    ],
    [
      "admin review accounts forwards the report",
      {
        method: "get",
        path: "/admin/review-accounts",
        cookie: accessCookie(),
      },
      upstream(200, {
        enabled: true,
        emails: ["review@example.com"],
        codeConfigured: true,
        recentSignIns: {
          days: 30,
          count: 2,
          failedVerifications: 0,
          lastSignInAt: null,
        },
      }),
    ],
    [
      "admin audit integrity forwards the report",
      {
        method: "get",
        path: "/admin/auth-events/integrity",
        cookie: accessCookie(),
      },
      upstream(200, { verified: true, rowsChecked: 3, firstFailure: null }),
    ],
    [
      "admin enrollment invite forwards the body",
      {
        method: "post",
        path: "/admin/enrollment/invites",
        cookie: accessCookie(),
        payload: { organizationId: "org-1" },
      },
      upstream(200, { sent: 1, skipped: 0, results: [] }),
    ],
    [
      "admin organization delete success",
      {
        method: "delete",
        path: "/admin/organizations/org-1",
        cookie: accessCookie(),
      },
      upstream(200, { message: "Success" }),
    ],
    [
      "admin organization delete forwards a 404",
      {
        method: "delete",
        path: "/admin/organizations/org-1",
        cookie: accessCookie(),
      },
      upstream(404, { error: "Organization not found" }),
    ],
    [
      "proxy without the required session",
      { method: "get", path: "/organizations" },
      upstream(200, {}),
    ],
    [
      "proxy with the wrong session kind",
      {
        method: "post",
        path: "/webAuthn/login/start",
        cookie: accessCookie(),
        payload: {},
      },
      upstream(200, {}),
    ],
    [
      "me with no user clears the preauth cookie",
      { method: "get", path: "/users/me", cookie: accessCookie() },
      upstream(200, {}),
    ],
    [
      "logout clears every session cookie",
      { method: "delete", path: "/logout", cookie: accessCookie() },
      upstream(200, {}),
    ],
    [
      "logout all clears every session cookie",
      { method: "delete", path: "/logout/all", cookie: accessCookie() },
      upstream(200, {}),
    ],
    [
      "logout with a tampered access cookie still clears every session cookie",
      { method: "delete", path: "/logout", cookie: "seamless-access=not-a-signed-cookie" },
      upstream(200, {}),
    ],
    [
      "me passes an upstream outage through instead of a 401",
      { method: "get", path: "/users/me", cookie: accessCookie() },
      upstream(503, { error: "unavailable" }),
    ],
    [
      "me passes upstream rate limiting through instead of a 401",
      { method: "get", path: "/users/me", cookie: accessCookie() },
      upstream(429, { error: "rate_limited" }),
    ],
    [
      "deleting the account clears every session cookie",
      { method: "delete", path: "/users/delete", cookie: accessCookie() },
      upstream(200, { message: "User deleted" }),
    ],
    [
      "oauth providers list",
      { method: "get", path: "/oauth/providers" },
      upstream(200, { providers: [] }),
    ],
    [
      "public system config with no cookie",
      { method: "get", path: "/system-config/public" },
      upstream(200, { loginMethods: ["passkey", "magic_link"] }),
    ],
    [
      "public system config passes an upstream failure through",
      { method: "get", path: "/system-config/public" },
      upstream(503, { error: "upstream_unavailable" }),
    ],
    [
      "passkey enrollment start on an access session",
      {
        method: "get",
        path: "/webAuthn/register/start",
        cookie: accessCookie(),
      },
      upstream(200, { challenge: "challenge" }),
    ],
    // The auth API answers a successful enrollment with 204. Each adapter
    // attaches a body to it, which Express drops and a Response would refuse.
    [
      "passkey enrollment finish when upstream answers 204",
      {
        method: "post",
        path: "/webAuthn/register/finish",
        cookie: accessCookie(),
        payload: { attestation: {} },
      },
      upstream(204, null),
    ],
    // Enrollment moved off the pre-auth cookie because the auth API mints
    // one for an account that already exists from an email address alone.
    // Both adapters have to refuse it, or the one that does not hands the
    // account over.
    [
      "passkey enrollment start refuses a pre-auth session",
      {
        method: "get",
        path: "/webAuthn/register/start",
        cookie: preAuthCookie(),
      },
      upstream(200, { challenge: "challenge" }),
    ],
  ])("%s", async (_label, scenario, upstreamResponse) => {
    const { next, express: expressResult } = await bothAdapters(
      scenario,
      upstreamResponse,
    );

    expect(next.status).toBe(expressResult.status);
    expect(next.body).toEqual(expressResult.body);
    expect(next.cookies).toEqual(expressResult.cookies);
  });

  // The parity case above proves the two adapters agree on this, not what they
  // agree on, so it passed just as happily when both answered 400. The status
  // itself is the contract a consumer reads to tell "sign in again" from "that
  // request was not understood", so it is pinned here by value.
  it.each([
    [
      "an access-gated route with no session",
      { method: "get", path: "/organizations" },
    ],
    [
      "a pre-auth gated route with no session",
      { method: "post", path: "/webAuthn/login/start", payload: {} },
    ],
    [
      "an enrollment route with no session",
      { method: "get", path: "/webAuthn/register/start" },
    ],
    [
      "an enrollment route holding only a pre-auth session",
      {
        method: "get",
        path: "/webAuthn/register/start",
        cookie: preAuthCookie(),
      },
    ],
  ])(
    "answers 401 on %s, and asks upstream nothing",
    async (_label, scenario) => {
      const upstreamResponse = upstream(200, {});

      global.fetch = jest.fn(async () => upstreamResponse);
      const nextResult = await viaNext(scenario);
      const nextCalls = global.fetch.mock.calls.length;

      global.fetch = jest.fn(async () => upstreamResponse);
      const expressResult = await viaExpress(scenario);

      expect(nextResult.status).toBe(401);
      expect(expressResult.status).toBe(401);
      expect(nextCalls).toBe(0);
      expect(global.fetch.mock.calls.length).toBe(0);
    },
  );

  // The sign-in screens call this with no session at all. Forwarding an identity
  // would be pointless on a route upstream serves publicly, and it would put a
  // stale cookie in the path of the one call a signed-out client has to make.
  // Asserted with a valid cookie present so a future refactor cannot quietly
  // start attaching one.
  // Every adapter cookie is signed with the same secret, so a pre-auth token
  // copied into the access cookie verifies as a cookie. Its type does not.
  it("refuses an access cookie that carries a pre-auth token", async () => {
    const ephemeral = `e30.${Buffer.from(JSON.stringify({ typ: "ephemeral" })).toString("base64url")}.sig`;
    const scenario = {
      method: "get",
      path: "/users/me",
      cookie: `seamless-access=${signed({ sub: "user-123", roles: ["admin"], token: ephemeral })}`,
    };
    const { next, express: expressResult } = await bothAdapters(
      scenario,
      upstream(200, { user: { id: "user-123" } }),
    );

    for (const result of [next, expressResult]) {
      expect(result.status).toBe(401);
    }
    expect(global.fetch).not.toHaveBeenCalled();
    expect(next).toEqual(expressResult);
  });

  it("answers an unknown path with a JSON 404", async () => {
    const { next, express: expressResult } = await bothAdapters(
      { method: "get", path: "/not-a-route" },
      upstream(200, {}),
    );

    expect(next.status).toBe(404);
    expect(next.body).toEqual({ error: "not_found" });
    expect(expressResult).toEqual(next);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  // These were hand-registered passthroughs that returned the upstream body as-is.
  it("keeps tokens out of a former passthrough route's cookie-transport body", async () => {
    const { next, express: expressResult } = await bothAdapters(
      { method: "get", path: "/organizations", cookie: accessCookie() },
      upstream(200, { organizations: [], token: "leaked", refreshToken: "leaked" }),
    );

    expect(next.status).toBe(200);
    expect(next.body).toEqual({ organizations: [] });
    expect(expressResult).toEqual(next);
  });

  it("answers an upstream redirect as a 502 rather than following it", async () => {
    const scenario = {
      method: "post",
      path: "/users/credentials",
      cookie: accessCookie(),
      payload: { credentialId: "c1" },
    };
    const { next, express: expressResult } = await bothAdapters(
      scenario,
      new Response(null, {
        status: 302,
        headers: { location: "https://elsewhere.example.com/users/credentials" },
      }),
    );

    for (const result of [next, expressResult]) {
      expect(result.status).toBe(502);
      expect(result.body).toEqual({ error: "upstream_redirect" });
    }
    expect(global.fetch).toHaveBeenCalledTimes(1);
    expect(global.fetch.mock.calls[0][1].redirect).toBe("manual");
    expect(next).toEqual(expressResult);
  });

  it("sends no identity upstream for the public system config", async () => {
    // One explicit user agent for both, so a default one side sends and the
    // other does not cannot show up as a header only one adapter forwards.
    const scenario = {
      method: "get",
      path: "/system-config/public",
      cookie: accessCookie(),
      headers: { "user-agent": "Mozilla/5.0 (parity)" },
    };
    const upstreamResponse = upstream(200, { loginMethods: ["passkey"] });

    const headersFor = async (runner) => {
      global.fetch = jest.fn(async () => upstreamResponse);
      await runner(scenario);

      const [, init] = global.fetch.mock.calls[0];

      return Object.fromEntries(
        Object.entries(init?.headers ?? {}).map(([key, value]) => [
          key.toLowerCase(),
          value,
        ]),
      );
    };

    const nextHeaders = await headersFor(viaNext);
    const expressHeaders = await headersFor(viaExpress);

    for (const headers of [nextHeaders, expressHeaders]) {
      expect(headers.authorization).toBeUndefined();
      expect(headers["x-seamless-service-token"]).toBeUndefined();
    }

    // Not a full header comparison: Express forwards the test socket's
    // loopback address, and a route handler forwards no address unless
    // resolveClientIp is configured.
    const withoutClientIp = (headers) =>
      Object.keys(headers)
        .filter((key) => key !== "x-seamless-client-ip")
        .sort();
    expect(withoutClientIp(nextHeaders)).toEqual(
      withoutClientIp(expressHeaders),
    );
  });

  // The auth API records the user agent on every audit row and folds it into a
  // device class, so both adapters have to hand it the browser's rather than
  // their own.
  it("forwards the browser user agent to upstream from both adapters", async () => {
    const browser =
      "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";
    const scenario = {
      method: "post",
      path: "/login",
      headers: { "user-agent": browser },
      payload: { identifier: "user@example.com" },
    };
    const upstreamResponse = upstream(200, {
      token: "ephemeral",
      sub: "user-1",
      ttl: 300,
      loginMethods: ["passkey"],
    });

    const headerFor = async (runner) => {
      global.fetch = jest.fn(async () => upstreamResponse);
      await runner(scenario);

      const [, init] = global.fetch.mock.calls[0];

      return init?.headers?.["x-seamless-client-user-agent"];
    };

    expect(await headerFor(viaNext)).toBe(browser);
    expect(await headerFor(viaExpress)).toBe(browser);
  });

  // The auth API's registration response sends `ttl` as the string "300". Every
  // scenario in this file hand-writes a number, so the suite agreed on input the
  // real upstream does not send: Express coerced the string by multiplying into
  // milliseconds, Fastify handed it to `cookie` and got a TypeError, and
  // registration failed on Fastify only.
  it("issues identical session cookies when upstream sends ttl as a string", async () => {
    const scenario = {
      method: "post",
      path: "/registration/register",
      payload: { email: "user@example.com" },
    };
    const upstreamResponse = upstream(200, {
      message: "Registration started",
      sub: "user-123",
      token: REGISTRATION_TOKEN,
      ttl: "300",
    });

    const { next, express: expressResult } = await bothAdapters(
      scenario,
      upstreamResponse,
    );

    expect(next.status).toBe(200);
    expect(next.status).toBe(expressResult.status);
    expect(next.cookies).toEqual(expressResult.cookies);
    expect(next.cookies.length).toBeGreaterThan(0);
  });

  it.each([
    ["default policy", {}],
    ["insecure dev", { cookieSecure: false }],
    ["custom domain", { cookieDomain: "acme.test" }],
    ["strict same-site", { cookieSameSite: "strict" }],
  ])("issues identical session cookies (%s)", async (_label, options) => {
    const scenario = {
      method: "get",
      path: "/users/me",
      cookie: `seamless-refresh=${signed({ sub: "user-123", refreshToken: "opaque" }, "3600s")}`,
      options,
    };

    global.fetch = refreshUpstream(REFRESH_OK);
    const next = await viaNext(scenario);

    global.fetch = refreshUpstream(REFRESH_OK);
    const expressResult = await viaExpress(scenario);

    expect(next.status).toBe(200);
    expect(next.cookies).toEqual(expressResult.cookies);
    expect(next.cookies).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/^seamless-access=<signed>/),
        expect.stringMatching(/^seamless-refresh=<signed>/),
      ]),
    );
    expect(next.status).toBe(expressResult.status);
  });

  it.each([
    ["/totp/status", "/totp/status"],
    ["/organizations", "/organizations"],
    ["/system-config/oauth-providers", "/system-config/oauth-providers"],
  ])(
    "serves proxied access route %s on the request that silently refreshed",
    async (path, upstreamPath) => {
      const scenario = {
        method: "get",
        path,
        cookie: `seamless-refresh=${signed({ sub: "user-123", refreshToken: "opaque" }, "3600s")}`,
      };

      const routeAuthorization = () => {
        const call = global.fetch.mock.calls.find(([url]) =>
          new URL(String(url)).pathname.endsWith(upstreamPath),
        );
        return new Headers(call?.[1]?.headers).get("authorization");
      };

      global.fetch = refreshUpstream(REFRESH_OK);
      const next = await viaNext(scenario);
      const nextAuthorization = routeAuthorization();

      global.fetch = refreshUpstream(REFRESH_OK);
      const expressResult = await viaExpress(scenario);
      const expressAuthorization = routeAuthorization();

      expect(next.status).toBe(200);
      expect(expressResult.status).toBe(200);
      expect(nextAuthorization).toBe(`Bearer ${REFRESHED_ACCESS_TOKEN}`);
      expect(expressAuthorization).toBe(nextAuthorization);
      expect(next.cookies).toEqual(expressResult.cookies);
    },
  );

  // Every other flow verifies the token the auth API returns before minting a
  // session from it. The silent refresh must too: the access cookie is signed
  // with the adopter's own secret, and its roles are trusted on every later
  // request without asking the auth API again.
  it.each([
    [
      "signed by a key the auth server does not publish",
      async () =>
        accessToken(
          { sub: "user-123", typ: "access", roles: ["admin"] },
          (await generateKeyPair("RS256")).privateKey,
        ),
    ],
    ["not a JWT at all", async () => "forged-access"],
    [
      "for a different subject than the body",
      async () => accessToken({ sub: "someone-else", typ: "access" }),
    ],
  ])("refuses a silent refresh whose token is %s", async (label, forge) => {
    const scenario = {
      method: "get",
      path: "/users/me",
      cookie: `seamless-refresh=${signed({ sub: "user-123", refreshToken: `forged-${label}` }, "3600s")}`,
    };
    const forged = { ...REFRESH_OK, token: await forge(), roles: ["admin"] };
    const spy = jest.spyOn(console, "error").mockImplementation(() => {});

    try {
      global.fetch = refreshUpstream(forged);
      const next = await viaNext(scenario);
      const nextCalls = global.fetch.mock.calls.map(([url]) => String(url));

      global.fetch = refreshUpstream(forged);
      const expressResult = await viaExpress(scenario);

      // A rotated session that fails verification is not the auth API refusing
      // the token, so the cookies stay.
      expect(next.status).toBe(502);
      expect(next.body).toEqual({ error: "upstream_unavailable" });
      expect(next.cookies).toEqual([]);
      expect(next.status).toBe(expressResult.status);
      expect(next.body).toEqual(expressResult.body);
      expect(next.cookies).toEqual(expressResult.cookies);
      expect(nextCalls.some((url) => url.endsWith("/users/me"))).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  it("sends the same upstream URL for a repeated query parameter", async () => {
    const urls = [];
    global.fetch = jest.fn(async (url) => {
      urls.push(String(url));
      return upstream(200, { events: [] });
    });

    const scenario = {
      method: "get",
      path: "/admin/auth-events?type=login&type=logout&limit=5",
      cookie: accessCookie(),
    };

    await viaNext(scenario);
    await viaExpress(scenario);

    expect(urls[0]).toBe(urls[1]);
    expect(urls[0]).toContain("type=login&type=logout");
  });

  it("keeps an injected route param in one upstream path segment", async () => {
    const urls = [];
    global.fetch = jest.fn(async (url) => {
      urls.push(String(url));
      return upstream(200, {});
    });

    const scenario = {
      method: "patch",
      path: `/system-config/oauth-providers/${encodeURIComponent("abc?admin=1")}`,
      cookie: accessCookie(),
      payload: {},
    };

    await viaNext(scenario);

    expect(urls[0]).toBe(
      "https://auth.example.com/system-config/oauth-providers/abc%3Fadmin%3D1",
    );
  });

  it.each([
    ["same-site", "https://evil.example.com", 403],
    ["same-site", undefined, 403],
    ["same-site", "https://app.example.com", 200],
    ["same-origin", "https://other.example.com", 200],
    ["cross-site", "https://app.example.com", 403],
  ])(
    "with allowedOrigins, Sec-Fetch-Site %s from %s answers %i on both",
    async (site, origin, status) => {
      const scenario = {
        method: "post",
        path: "/users/credentials",
        cookie: accessCookie(),
        payload: { credentialId: "c1" },
        headers: { "sec-fetch-site": site, ...(origin ? { origin } : {}) },
        options: { allowedOrigins: ["https://app.example.com"] },
      };
      const { next, express: expressResult } = await bothAdapters(
        scenario,
        upstream(200, {}),
      );

      expect(next.status).toBe(status);
      expect(expressResult.status).toBe(status);
    },
  );

  it("blocks a cross-site state change the same way", async () => {
    global.fetch = jest.fn(async () => upstream(200, {}));

    const res = await viaNext({
      method: "post",
      path: "/login",
      headers: { "sec-fetch-site": "cross-site" },
      payload: { identifier: "a@b.c" },
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: "cross_site_request_blocked" });
  });
});

// A browser sends the magic link destination in the body; the auth API wants it as a
// query parameter on a GET. Asserted on both adapters because each reads its own
// request body, so only the forwarding underneath them is shared.
describe("both adapters forward a magic link destination", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
  });

  async function upstreamUrl(run, payload) {
    let requested;

    global.fetch = jest.fn(async (url) => {
      requested = String(url);
      return upstream(200, { message: "sent" });
    });

    await run({
      method: "post",
      path: "/magic-link",
      cookie: preAuthCookie(),
      payload,
    });

    return requested;
  }

  it("sends a requested target as a query parameter", async () => {
    const payload = { redirectUri: "https://app.example.com/magic" };

    const viaN = await upstreamUrl(viaNext, payload);
    const viaE = await upstreamUrl(viaExpress, payload);

    expect(viaN).toBe(viaE);
    expect(new URL(viaN).searchParams.get("redirectUri")).toBe(
      "https://app.example.com/magic",
    );
  });

  it("asks for the tenant default when no target is given", async () => {
    const viaN = await upstreamUrl(viaNext, {});
    const viaE = await upstreamUrl(viaExpress, {});

    expect(viaN).toBe(viaE);
    expect(viaN).toBe("https://auth.example.com/magic-link");
  });
});

describe("both adapters refuse a placeholder secret at startup", () => {
  it.each([
    ["cookieSecret", "dev-only-cookie-signing-key-replace-me"],
    ["serviceSecret", "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV"],
  ])("%s", (name, value) => {
    expect(() => createSeamlessAuthHandler({ ...OPTIONS, [name]: value })).toThrow(
      /published placeholder/,
    );
    expect(() => buildExpress({ [name]: value })).toThrow(/published placeholder/);
  });

  it("accepts one in insecure local mode", () => {
    const local = { cookieSecure: false, cookieSecret: "dev-only-cookie-signing-key-replace-me" };

    expect(() => createSeamlessAuthHandler({ ...OPTIONS, ...local })).not.toThrow();
    expect(() => buildExpress(local)).not.toThrow();
  });
});

describe("both adapters check the auth server settings at startup", () => {
  const originalEnv = process.env.NODE_ENV;

  afterEach(() => {
    process.env.NODE_ENV = originalEnv;
  });

  it.each([
    ["an empty audience", { audience: "" }, /Missing audience/],
    [
      "a plain http auth server in production",
      { authServerUrl: "http://auth.example.com" },
      /authServerUrl must be https/,
    ],
    ["insecure mode in production", { cookieSecure: false }, /cookieSecure: false is refused/],
  ])("refuses %s", (_name, overrides, error) => {
    process.env.NODE_ENV = "production";
    expect(() => createSeamlessAuthHandler({ ...OPTIONS, ...overrides })).toThrow(error);
    expect(() => buildExpress(overrides)).toThrow(error);
  });
});

// Verify forwards the pre-auth credential of the browser that opens the link so
// the auth API can recognise the device that asked for it. A missing or bad one
// never turns into a 401: the link itself is the credential.
describe("both adapters carry the opener's credential on magic link verify", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
  });

  const CONFIRMATION_REQUIRED = {
    error: "confirmation_required",
    message: "Confirm this sign-in on the device that requested it.",
    requestedFrom: { deviceClass: "macos", requestedAt: "2026-10-16T12:00:00.000Z" },
  };

  async function verifyThrough(run, scenario, response = upstream(200, { message: "Success" })) {
    let call;

    global.fetch = jest.fn(async (url, init) => {
      call = { url: String(url), init };
      return response;
    });

    const result = await run({ method: "get", path: "/magic-link/verify/tok-1", ...scenario });

    return { result, call };
  }

  async function both(scenario, response) {
    return [
      await verifyThrough(viaNext, scenario, response),
      await verifyThrough(viaExpress, scenario, response),
    ];
  }

  it("sends the pre-auth cookie's token as a bearer credential", async () => {
    for (const { result, call } of await both({
      cookie: preAuthCookie(),
      headers: { "user-agent": "Mozilla/5.0 (Macintosh)" },
    })) {
      expect(result.status).toBe(200);
      expect(result.body).toEqual({ message: "Success" });
      expect(call.url).toBe("https://auth.example.com/magic-link/verify/tok-1");
      expect(call.init.headers.Authorization).toBe("Bearer pre-auth");
      expect(call.init.headers["x-seamless-service-token"]).toMatch(/^Bearer /);
      expect(call.init.headers["x-seamless-client-user-agent"]).toBe(
        "Mozilla/5.0 (Macintosh)",
      );
    }
  });

  it.each([
    ["no cookie", undefined],
    ["a cookie signed with another secret", `seamless-ephemeral=${jwt.sign({ sub: "u", token: "forged" }, "another-secret-another-secret-another", { algorithm: "HS256" })}`],
    ["a cookie that is not a JWT", "seamless-ephemeral=garbage"],
    ["a cookie with no token", `seamless-ephemeral=${signed({ sub: "user-123" })}`],
  ])("sends no credential and still verifies with %s", async (_label, cookie) => {
    for (const { result, call } of await both({ cookie })) {
      expect(result.status).toBe(200);
      expect(call.init.headers.Authorization).toBeUndefined();
      expect(call.init.headers["x-seamless-service-token"]).toMatch(/^Bearer /);
    }
  });

  it("forwards the client's bearer token in bearer transport", async () => {
    for (const { result, call } of await both({
      headers: {
        "x-seamless-auth-transport": "bearer",
        authorization: "Bearer ephemeral-xyz",
      },
    })) {
      expect(result.status).toBe(200);
      expect(call.init.headers.Authorization).toBe("Bearer ephemeral-xyz");
    }
  });

  it("sends no credential in bearer transport when the client sent none", async () => {
    for (const { result, call } of await both({
      headers: { "x-seamless-auth-transport": "bearer" },
    })) {
      expect(result.status).toBe(200);
      expect(call.init.headers.Authorization).toBeUndefined();
    }
  });

  it("passes a confirmation request through with where it came from", async () => {
    const [other, viaE] = await both(
      { cookie: preAuthCookie() },
      upstream(409, CONFIRMATION_REQUIRED),
    );

    expect(other.result.status).toBe(409);
    expect(other.result.body).toEqual(CONFIRMATION_REQUIRED);
    expect(other.result).toEqual(viaE.result);
  });

  it("serves the confirm step from the manifest without a credential", async () => {
    for (const run of [viaNext, viaExpress]) {
      let call;
      global.fetch = jest.fn(async (url, init) => {
        call = { url: String(url), init };
        return upstream(200, { message: "Success" });
      });

      const result = await run({
        method: "post",
        path: "/magic-link/verify/tok-1/confirm",
        cookie: preAuthCookie(),
        headers: { "sec-fetch-site": "same-origin" },
      });

      expect(result.status).toBe(200);
      expect(result.body).toEqual({ message: "Success" });
      expect(call.url).toBe("https://auth.example.com/magic-link/verify/tok-1/confirm");
      expect(call.init.method).toBe("POST");
      expect(call.init.headers.Authorization).toBeUndefined();
    }
  });

  it("passes a spent link's confirm failure through", async () => {
    for (const run of [viaNext, viaExpress]) {
      global.fetch = jest.fn(async () =>
        upstream(400, { error: "Invalid or expired link" }),
      );

      const result = await run({
        method: "post",
        path: "/magic-link/verify/tok-1/confirm",
      });

      expect(result.status).toBe(400);
      expect(result.body).toEqual({ error: "Invalid or expired link" });
    }
  });

  it("refuses a cross-site confirm", async () => {
    for (const run of [viaNext, viaExpress]) {
      global.fetch = jest.fn(async () => upstream(200, { message: "Success" }));

      const result = await run({
        method: "post",
        path: "/magic-link/verify/tok-1/confirm",
        headers: { "sec-fetch-site": "cross-site" },
      });

      expect(result.status).toBe(403);
      expect(result.body).toEqual({ error: "cross_site_request_blocked" });
      expect(global.fetch).not.toHaveBeenCalled();
    }
  });
});

function consoleUpstream(status, body, headers = {}) {
  return new Response(body, { status, headers });
}

const SECURITY_HEADERS = ["content-security-policy", "x-frame-options", "x-content-type-options"];

function pickHeaders(read) {
  return Object.fromEntries(
    SECURITY_HEADERS.map((name) => [name, read(name)]).filter(([, v]) => v !== undefined),
  );
}

function fetchedUrls() {
  return global.fetch.mock.calls.map(([url]) => url.toString());
}

// Next.js answers 405 itself for a method the route does not export, before
// the handler runs, so only GET and HEAD are dispatched to one.
async function viaNextConsole({ method, path }) {
  const handlers = createSeamlessConsoleProxy({
    authServerUrl: OPTIONS.authServerUrl,
  });
  const handler = handlers[method.toUpperCase()];
  const res = await handler(
    new Request(`http://localhost${path}`, { method: method.toUpperCase() }),
  );

  return {
    status: res.status,
    body: parseBody(await res.text()),
    contentType: res.headers.get("content-type") ?? undefined,
    cacheControl: res.headers.get("cache-control") ?? undefined,
    security: pickHeaders((name) => res.headers.get(name) ?? undefined),
  };
}

async function viaExpressConsole({ method, path }) {
  const app = express();
  app.use(
    "/console",
    createExpressConsoleProxy({ authServerUrl: OPTIONS.authServerUrl }),
  );

  const res = await request(app)[method](path);

  return {
    status: res.status,
    body: parseBody(res.text),
    contentType: res.headers["content-type"],
    cacheControl: res.headers["cache-control"],
    security: pickHeaders((name) => res.headers[name]),
  };
}

async function bothConsoleAdapters(scenario, respondUpstream) {
  global.fetch = jest.fn(respondUpstream);
  const next = { ...(await viaNextConsole(scenario)), urls: fetchedUrls() };

  global.fetch = jest.fn(respondUpstream);
  const expressResult = {
    ...(await viaExpressConsole(scenario)),
    urls: fetchedUrls(),
  };

  return { next, express: expressResult };
}

describe("next.js and express console proxies agree", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const ASSET = () =>
    consoleUpstream(200, "console.js()", {
      "content-type": "application/javascript",
      "cache-control": "public, max-age=31536000, immutable",
    });
  const SHELL = () =>
    consoleUpstream(200, "<!doctype html><div id=root>", {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    });
  const NOT_FOUND = () =>
    consoleUpstream(404, "Not found", { "content-type": "text/plain" });
  const UNREACHABLE = () => {
    throw new Error("network down");
  };

  it.each([
    [
      "asset request forwards the body and the caching headers",
      { method: "get", path: "/console/assets/x.js" },
      ASSET,
    ],
    [
      "deep client route gets the SPA shell",
      { method: "get", path: "/console/settings" },
      SHELL,
    ],
    [
      "the console root gets the SPA shell",
      { method: "get", path: "/console" },
      SHELL,
    ],
    [
      "query string is forwarded upstream",
      { method: "get", path: "/console/settings?tab=keys&tab=orgs" },
      SHELL,
    ],
    [
      "upstream 404 stays a 404",
      { method: "get", path: "/console/missing.js" },
      NOT_FOUND,
    ],
    [
      "encoded-slash traversal is refused",
      { method: "get", path: "/console/..%2fadmin/users" },
      ASSET,
    ],
    [
      "encoded-backslash traversal is refused",
      { method: "get", path: "/console/..%5cadmin" },
      ASSET,
    ],
    [
      "an unreachable upstream is a 502",
      { method: "get", path: "/console/assets/x.js" },
      UNREACHABLE,
    ],
  ])("%s", async (_label, scenario, respondUpstream) => {
    const { next, express: expressResult } = await bothConsoleAdapters(
      scenario,
      async () => respondUpstream(),
    );

    expect(next.status).toBe(expressResult.status);
    expect(next.body).toEqual(expressResult.body);
    expect(next.contentType).toBe(expressResult.contentType);
    expect(next.cacheControl).toBe(expressResult.cacheControl);
    expect(next.urls).toEqual(expressResult.urls);
  });

  it.each([
    [
      "keeps the API's framing and sniffing headers",
      {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-frame-options": "SAMEORIGIN",
        "x-content-type-options": "nosniff",
      },
      {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-frame-options": "SAMEORIGIN",
        "x-content-type-options": "nosniff",
      },
    ],
    [
      "refuses framing and sniffing when the API sends neither header",
      {},
      { "x-frame-options": "DENY", "x-content-type-options": "nosniff" },
    ],
  ])("%s", async (_label, upstreamHeaders, expected) => {
    const { next, express: expressResult } = await bothConsoleAdapters(
      { method: "get", path: "/console/settings" },
      async () =>
        consoleUpstream(200, "<!doctype html>", {
          "content-type": "text/html; charset=utf-8",
          ...upstreamHeaders,
        }),
    );

    expect(next.security).toEqual(expected);
    expect(expressResult.security).toEqual(expected);
  });

  it.each([
    [
      "a redirect is not followed",
      () =>
        consoleUpstream(302, null, { location: "https://elsewhere.example.com/" }),
      502,
    ],
    [
      "a body over the size cap is refused",
      () =>
        consoleUpstream(200, "x".repeat(10 * 1024 * 1024 + 1), {
          "content-type": "application/javascript",
        }),
      502,
    ],
    ["a 304 passes through", () => consoleUpstream(304, null, { etag: '"abc"' }), 304],
  ])("%s", async (_label, respondUpstream, status) => {
    const { next, express: expressResult } = await bothConsoleAdapters(
      { method: "get", path: "/console/assets/x.js" },
      async () => respondUpstream(),
    );

    expect(next.status).toBe(status);
    expect(expressResult.status).toBe(status);
    expect(global.fetch.mock.calls[0][1].redirect).toBe("manual");
  });

  // Express and the URL parser normalize dot-segments at different points, so
  // the status each answers with differs. What has to hold on both is that
  // nothing outside the console subtree is ever requested upstream.
  it.each([
    ["/console/../auth/admin/users"],
    ["/console/%2e%2e/auth/admin/users"],
    ["/console/assets/../../auth/admin/users"],
  ])("never proxies outside the console subtree (%s)", async (path) => {
    const { next, express: expressResult } = await bothConsoleAdapters(
      { method: "get", path },
      async () => NOT_FOUND(),
    );

    for (const url of [...next.urls, ...expressResult.urls]) {
      expect(url.startsWith("https://auth.example.com/console")).toBe(true);
    }

    expect(next.status).toBeGreaterThanOrEqual(400);
    expect(expressResult.status).toBeGreaterThanOrEqual(400);
  });
});

async function viaNextRaw({ method, path, cookie }) {
  const handlers = createSeamlessAuthHandler(OPTIONS);
  const verb = method.toUpperCase();
  const res = await handlers[verb](
    new Request(`http://localhost/auth${path}`, {
      method: verb,
      headers: cookie ? { cookie } : {},
    }),
  );
  return {
    status: res.status,
    text: await res.text(),
    contentType: res.headers.get("content-type"),
    disposition: res.headers.get("content-disposition") ?? undefined,
    cacheControl: res.headers.get("cache-control") ?? undefined,
    nosniff: res.headers.get("x-content-type-options") ?? undefined,
  };
}

async function viaExpressRaw({ method, path, cookie }) {
  let req = request(buildExpress())[method](`/auth${path}`).buffer(true);
  req = req.parse((res, done) => {
    let text = "";
    res.setEncoding("utf8");
    res.on("data", (chunk) => (text += chunk));
    res.on("end", () => done(null, text));
  });
  if (cookie) req = req.set("Cookie", cookie);
  const res = await req;
  return {
    status: res.status,
    text: res.body,
    contentType: res.headers["content-type"],
    disposition: res.headers["content-disposition"],
    cacheControl: res.headers["cache-control"],
    nosniff: res.headers["x-content-type-options"],
  };
}

// Downloads are forwarded as bytes with the headers that make them a file. A JSON
// round trip would wrap the body in { message } and drop the attachment header.
describe("next.js and express forward downloads unparsed", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const NDJSON = '{"seq":1,"hash":"a"}\n{"type":"manifest","count":1}\n';
  const CSV = 'Section,Field,Value\r\nCoverage,"Users, active",3\r\n';

  function download(status, text, headers) {
    return () => new Response(text, { status, headers });
  }

  async function rawVia(adapter, scenario, respond) {
    global.fetch = jest.fn(async () => respond());
    return adapter(scenario);
  }

  it.each([
    [
      "NDJSON audit export",
      "/admin/auth-events/export?from=2026-01-01T00:00:00Z",
      download(200, NDJSON, {
        "content-type": "application/x-ndjson; charset=utf-8",
        "content-disposition": 'attachment; filename="auth-events.ndjson"',
        "cache-control": "no-store",
      }),
      "application/x-ndjson",
      NDJSON,
    ],
    [
      "CSV coverage report",
      "/admin/reports/authentication-coverage?format=csv",
      download(200, CSV, {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="coverage.csv"',
      }),
      "text/csv",
      CSV,
    ],
    [
      "download of a type that is not on the allow-list",
      "/admin/auth-events/export",
      download(200, "<p>x</p>", {
        "content-type": "text/html; charset=utf-8",
        "content-disposition": "inline",
        "cache-control": "public, max-age=3600",
      }),
      "application/octet-stream",
      "<p>x</p>",
    ],
    [
      "JSON error from a download route",
      "/admin/auth-events/export",
      download(403, '{"error":"step_up_required"}', {
        "content-type": "application/json; charset=utf-8",
      }),
      "application/json",
      '{"error":"step_up_required"}',
    ],
  ])("%s", async (_name, path, respond, contentType, text) => {
    const scenario = { method: "get", path, cookie: accessCookie() };

    const other = await rawVia(viaNextRaw, scenario, respond);
    const expressResult = await rawVia(viaExpressRaw, scenario, respond);

    for (const result of [other, expressResult]) {
      expect(result.text).toBe(text);
      expect(result.contentType).toContain(contentType);
      expect(result.cacheControl).toBe("no-store");
      expect(result.nosniff).toBe("nosniff");
    }
    expect(other.status).toBe(expressResult.status);
    expect(other.disposition).toBe(expressResult.disposition);
    const [upstreamUrl] = global.fetch.mock.calls[0];
    expect(upstreamUrl).toMatch(
      new RegExp(`^https://auth\\.example\\.com${path.split("?")[0]}`),
    );
  });
});

// A handler built without the query forwards a bare path and answers 200 for the
// default window, which nothing else would notice.
describe("next.js forwards the range on ranged internal metrics", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  it.each([
    ["/internal/metrics/dashboard", "from=2026-01-01&to=2026-02-01"],
    [
      "/internal/security/anomalies",
      "from=2026-01-01&to=2026-02-01&limit=50&offset=100",
    ],
  ])("GET %s", async (path, query) => {
    global.fetch = jest.fn(async () => upstream(200, {}));

    await viaNext({
      method: "get",
      path: `${path}?${query}`,
      cookie: accessCookie(),
    });

    const [url] = global.fetch.mock.calls[0];
    const forwarded = new URL(url).searchParams;
    for (const [name, value] of new URLSearchParams(query)) {
      expect(forwarded.get(name)).toBe(value);
    }
  });
});

describe("next and express agree on routes served from the manifest", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  function routedUpstream(routes) {
    return jest.fn(async (url, init) => {
      const { pathname } = new URL(String(url));
      if (pathname === "/.well-known/jwks.json") return upstream(200, { keys: [jwk] });
      const respond = routes[`${init?.method ?? "GET"} ${pathname}`];
      return respond ? respond() : upstream(404, { error: "not_found" });
    });
  }

  async function both(scenario, routes) {
    global.fetch = routedUpstream(routes);
    const next = await viaNext(scenario);

    global.fetch = routedUpstream(routes);
    const expressResult = await viaExpress(scenario);

    return { next, express: expressResult };
  }

  it("signs in with TOTP and sets the same session cookies", async () => {
    const token = await accessToken({ sub: "user-123", typ: "access", sid: "s-9" });
    const { next, express: expressResult } = await both(
      {
        method: "post",
        path: "/totp/verify-login",
        cookie: preAuthCookie(),
        payload: { code: "123456" },
      },
      {
        "POST /totp/verify-login": () =>
          upstream(200, {
            message: "Success",
            sub: "user-123",
            token,
            refreshToken: "refresh-9",
            ttl: 300,
            refreshTtl: 3600,
          }),
      },
    );

    expect(next.status).toBe(200);
    expect(next.body).toEqual({
      message: "Success",
      sub: "user-123",
      ttl: 300,
      refreshTtl: 3600,
    });
    expect(next).toEqual(expressResult);
    expect(next.cookies).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/^seamless-access=<signed>/),
        expect.stringMatching(/^seamless-refresh=<signed>/),
      ]),
    );
  });

  // The route handler exported no PUT before the manifest, so this route was
  // unreachable through Next.js.
  it("serves a PUT route", async () => {
    const path =
      "/admin/organizations/org-1/oauth-providers/google/retirement";
    const { next, express: expressResult } = await both(
      {
        method: "put",
        path,
        cookie: accessCookie(),
        payload: { retireAt: "2026-12-01T00:00:00Z" },
      },
      { [`PUT ${path}`]: () => upstream(200, { retired: true }) },
    );

    expect(next).toEqual({ status: 200, body: { retired: true }, cookies: [] });
    expect(next).toEqual(expressResult);
  });

  it("answers 404 for a path the manifest does not list", async () => {
    const { next, express: expressResult } = await both(
      { method: "get", path: "/no-such-route" },
      {},
    );

    expect(next.status).toBe(404);
    expect(expressResult.status).toBe(404);
  });

  it("follows a route only the live manifest knows", async () => {
    const { next, express: expressResult } = await both(
      {
        method: "get",
        path: "/brand-new",
        cookie: accessCookie(),
        options: { fetchManifest: true },
      },
      {
        "GET /.well-known/seamless-adapter.json": () =>
          Response.json({
            schemaVersion: 1,
            apiVersion: "9.9.9",
            session: {},
            routes: [{ method: "GET", path: "/brand-new", credential: "access" }],
          }),
        "GET /brand-new": () => upstream(200, { fresh: true }),
      },
    );

    expect(next).toEqual({ status: 200, body: { fresh: true }, cookies: [] });
    expect(next).toEqual(expressResult);
  });
});

// The cookies carry every token, so none may reach the browser in a body (#202).
describe("no adapter returns an ephemeral token in a cookie-transport body", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  it.each([
    "/otp/generate-email-otp",
    "/otp/generate-phone-otp",
    "/otp/generate-login-email-otp",
    "/otp/generate-login-phone-otp",
  ])("%s", async (path) => {
    const scenario = { method: "post", path, cookie: preAuthCookie(), payload: {} };
    const sent = upstream(200, { message: "success", token: "re-minted" });

    global.fetch = jest.fn(async () => sent);
    const next = await viaNext(scenario);
    global.fetch = jest.fn(async () => sent);
    const expressResult = await viaExpress(scenario);

    expect(next.status).toBe(200);
    expect(next.body).toEqual({ message: "success" });
    expect(expressResult.body).toEqual(next.body);
  });

  it("/registration/register", async () => {
    const scenario = {
      method: "post",
      path: "/registration/register",
      payload: { email: "user@example.com" },
    };
    const registered = upstream(200, {
      message: "Success",
      sub: "user-123",
      token: REGISTRATION_TOKEN,
      ttl: 300,
    });

    global.fetch = withJwks(registered);
    const next = await viaNext(scenario);
    global.fetch = withJwks(registered);
    const expressResult = await viaExpress(scenario);

    expect(next.status).toBe(200);
    expect(next.body).toEqual({ message: "Success", sub: "user-123", ttl: 300 });
    expect(expressResult.body).toEqual(next.body);
    expect(next.cookies).toEqual(expressResult.cookies);
    expect(next.cookies).toEqual([expect.stringMatching(/^seamless-ephemeral=<signed>/)]);
  });

  it("still returns the token to a bearer client", async () => {
    const scenario = {
      method: "post",
      path: "/otp/generate-login-email-otp",
      headers: {
        "x-seamless-auth-transport": "bearer",
        authorization: "Bearer client-pre-auth",
      },
      payload: {},
    };
    const sent = upstream(200, { message: "success", token: "re-minted" });

    global.fetch = jest.fn(async () => sent);
    const next = await viaNext(scenario);
    global.fetch = jest.fn(async () => sent);
    const expressResult = await viaExpress(scenario);

    expect(next.body).toEqual({ message: "success", token: "re-minted" });
    expect(expressResult.body).toEqual(next.body);
  });
});

// The OpenID Provider admin routes are served from the manifest, not registered
// by hand, so the bundled fallback has to carry them (#241).
describe("next and express serve the OpenID Provider admin routes", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const APP = "/admin/applications/app%201";
  const ROUTES = [
    ["get", "/admin/applications", undefined],
    ["post", "/admin/applications", { name: "Docs", clientType: "public" }],
    ["get", APP, undefined],
    ["patch", APP, { name: "Renamed" }],
    ["delete", APP, undefined],
    ["post", `${APP}/secret`, undefined],
    ["put", `${APP}/keys`, { jwks: { keys: [] } }],
    ["get", `${APP}/resources`, undefined],
    ["put", `${APP}/resources`, { resources: [] }],
    ["get", "/admin/resources", undefined],
    ["post", "/admin/resources", { identifier: "https://api.example.com" }],
    ["get", "/admin/resources/res-1", undefined],
    ["patch", "/admin/resources/res-1", { name: "Orders" }],
    ["delete", "/admin/resources/res-1", undefined],
  ];

  function recordingUpstream(status, body) {
    return jest.fn(async (url) =>
      String(url).endsWith("/.well-known/jwks.json")
        ? upstream(200, { keys: [jwk] })
        : upstream(status, body),
    );
  }

  async function both(scenario, status, body) {
    global.fetch = recordingUpstream(status, body);
    const viaAdapter = await viaNext(scenario);
    const adapterCalls = global.fetch.mock.calls;

    global.fetch = recordingUpstream(status, body);
    const viaExpressResult = await viaExpress(scenario);

    return {
      viaAdapter,
      viaExpressResult,
      calls: [adapterCalls, global.fetch.mock.calls],
    };
  }

  it.each(ROUTES)(
    "%s %s reaches the auth API with the access token",
    async (method, path, payload) => {
      const result = await both(
        { method, path, cookie: accessCookie(), payload },
        200,
        { ok: true },
      );

      expect(result.viaAdapter).toEqual({ status: 200, body: { ok: true }, cookies: [] });
      expect(result.viaAdapter).toEqual(result.viaExpressResult);

      for (const calls of result.calls) {
        const [url, init] = calls.find(([href]) =>
          new URL(String(href)).pathname.startsWith("/admin/"),
        );
        expect(new URL(String(url)).pathname).toBe(path);
        expect(init.method).toBe(method.toUpperCase());
        expect(init.headers.Authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
        if (payload === undefined) {
          expect(init.body).toBeUndefined();
        } else {
          expect(JSON.parse(init.body)).toEqual(payload);
        }
      }
    },
  );

  it("passes a step-up refusal through unchanged", async () => {
    const refusal = {
      error: "step_up_required",
      message: "Recent step-up authentication is required",
    };
    const result = await both(
      {
        method: "post",
        path: "/admin/applications",
        cookie: accessCookie(),
        payload: { name: "Docs" },
      },
      403,
      refusal,
    );

    expect(result.viaAdapter).toEqual({ status: 403, body: refusal, cookies: [] });
    expect(result.viaAdapter).toEqual(result.viaExpressResult);
  });

  it("refuses an admin route without an access cookie", async () => {
    const result = await both(
      { method: "get", path: "/admin/applications" },
      200,
      { ok: true },
    );

    expect(result.viaAdapter.status).toBe(401);
    expect(result.viaAdapter).toEqual(result.viaExpressResult);
    for (const calls of result.calls) {
      expect(
        calls.some(([href]) => String(href).includes("/admin/")),
      ).toBe(false);
    }
  });
});

// An OAuth provider configured from its issuer can have its discovery document
// read again on demand. The route is served from the bundled manifest.
describe("next and express serve the OAuth provider discovery refresh", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const PATH = "/system-config/oauth-providers/okta%20prod/discovery";

  function recordingUpstream(status, body) {
    return jest.fn(async (url) =>
      String(url).endsWith("/.well-known/jwks.json")
        ? upstream(200, { keys: [jwk] })
        : upstream(status, body),
    );
  }

  async function both(scenario, status, body) {
    global.fetch = recordingUpstream(status, body);
    const viaAdapter = await viaNext(scenario);
    const adapterCalls = global.fetch.mock.calls;

    global.fetch = recordingUpstream(status, body);
    const viaExpressResult = await viaExpress(scenario);

    return {
      viaAdapter,
      viaExpressResult,
      calls: [adapterCalls, global.fetch.mock.calls],
    };
  }

  const routeCall = (calls) =>
    calls.find(([href]) => new URL(String(href)).pathname === PATH);

  it("reaches the auth API with the access token and no body", async () => {
    const provider = {
      id: "okta prod",
      issuer: "https://idp.example.com",
      authorizationUrl: "https://idp.example.com/authorize",
    };
    const result = await both(
      { method: "post", path: PATH, cookie: accessCookie() },
      200,
      provider,
    );

    expect(result.viaAdapter).toEqual({ status: 200, body: provider, cookies: [] });
    expect(result.viaAdapter).toEqual(result.viaExpressResult);

    for (const calls of result.calls) {
      const [, init] = routeCall(calls);
      expect(init.method).toBe("POST");
      expect(init.headers.Authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
      expect(init.body).toBeUndefined();
    }
  });

  it.each([
    [403, { error: "step_up_required", message: "Recent step-up authentication is required" }],
    [404, { error: "OAuth provider not found" }],
    [502, { error: "Could not read the issuer's discovery document" }],
  ])("passes a %s through unchanged", async (status, body) => {
    const result = await both(
      { method: "post", path: PATH, cookie: accessCookie() },
      status,
      body,
    );

    expect(result.viaAdapter).toEqual({ status, body, cookies: [] });
    expect(result.viaAdapter).toEqual(result.viaExpressResult);
  });

  it("refuses it without an access cookie", async () => {
    const result = await both({ method: "post", path: PATH }, 200, {});

    expect(result.viaAdapter.status).toBe(401);
    expect(result.viaAdapter).toEqual(result.viaExpressResult);
    for (const calls of result.calls) {
      expect(routeCall(calls)).toBeUndefined();
    }
  });
});

// A recovery session that enrolls a factor is rotated at once, so its new access
// cookie drops the recovery claim (#235). Refresh tokens are unique per run, as
// in a real rotation chain, so each run's refresh call is its own.
describe("next and express rotate a recovery session after enrollment", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  let run = 0;
  const RECOVERY_TOKEN = `e30.${Buffer.from(JSON.stringify({ typ: "access", recovery: true })).toString("base64url")}.sig`;

  const recoveryCookie = () =>
    `seamless-access=${signed({ sub: "user-123", sessionId: "s-1", token: RECOVERY_TOKEN })}`;
  const refreshCookie = (token) =>
    `seamless-refresh=${signed({ sub: "user-123", refreshToken: token }, "3600s")}`;

  function session(token, refreshToken) {
    return {
      sub: "user-123",
      token,
      refreshToken,
      roles: [],
      ttl: 300,
      refreshTtl: 3600,
    };
  }

  // Answers /refresh by the refresh token presented, so a test can tell which one
  // the adapter rotated.
  function enrollmentUpstream(refreshes, routeStatus = 200) {
    return jest.fn(async (url, init) => {
      const href = String(url);
      if (href.endsWith("/.well-known/jwks.json")) {
        return upstream(200, { keys: [jwk] });
      }
      if (href.endsWith("/refresh")) {
        const presented = init.headers.Authorization.replace("Bearer ", "");
        const answer = refreshes[presented];
        return answer ? upstream(200, answer) : upstream(401, { error: "refresh_token_reused" });
      }
      return upstream(routeStatus, routeStatus < 300 ? { message: "ok" } : { error: "bad_code" });
    });
  }

  function refreshedWith(calls) {
    return calls
      .filter(([url]) => String(url).endsWith("/refresh"))
      .map(([, init]) => init.headers.Authorization.replace("Bearer ", ""));
  }

  async function through(adapter, build) {
    run += 1;
    const { scenario, refreshes, routeStatus } = await build(`r${run}`);
    global.fetch = enrollmentUpstream(refreshes, routeStatus);
    const result = await adapter(scenario);
    return { result, refreshed: refreshedWith(global.fetch.mock.calls) };
  }

  async function both(build) {
    return {
      viaAdapter: await through(viaNext, build),
      viaExpressResult: await through(viaExpress, build),
    };
  }

  it.each([
    ["/webAuthn/register/finish", { response: {} }],
    ["/totp/enroll/verify", { code: "123456" }],
  ])("sets fresh session cookies after %s", async (path, payload) => {
    const { viaAdapter, viaExpressResult } = await both(async (id) => ({
      scenario: {
        method: "post",
        path,
        cookie: `${recoveryCookie()}; ${refreshCookie(`${id}-1`)}`,
        payload,
      },
      refreshes: {
        [`${id}-1`]: session(REFRESHED_ACCESS_TOKEN, `${id}-2`),
      },
    }));

    for (const { result, refreshed } of [viaAdapter, viaExpressResult]) {
      expect(result.status).toBeLessThan(300);
      expect(result.cookies).toEqual(
        expect.arrayContaining([
          expect.stringMatching(/^seamless-access=<signed>/),
          expect.stringMatching(/^seamless-refresh=<signed>/),
        ]),
      );
      expect(refreshed).toHaveLength(1);
    }
    expect(viaAdapter.result).toEqual(viaExpressResult.result);
  });

  it("rotates the token a silent refresh just issued, and sets each cookie once", async () => {
    const recovering = await accessToken({
      sub: "user-123",
      typ: "access",
      sid: "s-1",
      recovery: true,
    });

    const { viaAdapter, viaExpressResult } = await both(async (id) => ({
      scenario: {
        method: "post",
        path: "/webAuthn/register/finish",
        cookie: refreshCookie(`${id}-1`),
        payload: { response: {} },
      },
      refreshes: {
        [`${id}-1`]: session(recovering, `${id}-2`),
        [`${id}-2`]: session(REFRESHED_ACCESS_TOKEN, `${id}-3`),
      },
    }));

    for (const [{ result, refreshed }, id] of [
      [viaAdapter, `r${run - 1}`],
      [viaExpressResult, `r${run}`],
    ]) {
      expect(refreshed).toEqual([`${id}-1`, `${id}-2`]);
      expect(result.cookies.filter((c) => c.startsWith("seamless-access="))).toHaveLength(1);
      expect(result.cookies.filter((c) => c.startsWith("seamless-refresh="))).toHaveLength(1);
    }
    expect(viaAdapter.result).toEqual(viaExpressResult.result);
  });

  it("leaves the enrollment answer alone when the refresh fails", async () => {
    const { viaAdapter, viaExpressResult } = await both(async (id) => ({
      scenario: {
        method: "post",
        path: "/totp/enroll/verify",
        cookie: `${recoveryCookie()}; ${refreshCookie(`${id}-1`)}`,
        payload: { code: "123456" },
      },
      refreshes: {},
    }));

    expect(viaAdapter.result).toEqual({ status: 200, body: { message: "ok" }, cookies: [] });
    expect(viaAdapter.result).toEqual(viaExpressResult.result);
  });

  it.each([
    [
      "the enrollment failed",
      { cookie: (id) => `${recoveryCookie()}; ${refreshCookie(`${id}-1`)}`, routeStatus: 400 },
    ],
    [
      "the session is not a recovery session",
      { cookie: (id) => `${accessCookie()}; ${refreshCookie(`${id}-1`)}`, routeStatus: 200 },
    ],
  ])("does not refresh when %s", async (_label, { cookie, routeStatus }) => {
    const { viaAdapter, viaExpressResult } = await both(async (id) => ({
      scenario: {
        method: "post",
        path: "/totp/enroll/verify",
        cookie: cookie(id),
        payload: { code: "123456" },
      },
      refreshes: { [`${id}-1`]: session(REFRESHED_ACCESS_TOKEN, `${id}-2`) },
      routeStatus,
    }));

    for (const { result, refreshed } of [viaAdapter, viaExpressResult]) {
      expect(refreshed).toEqual([]);
      expect(result.cookies).toEqual([]);
    }
    expect(viaAdapter.result).toEqual(viaExpressResult.result);
  });

  it("leaves bearer transport to the client", async () => {
    const { viaAdapter, viaExpressResult } = await both(async () => ({
      scenario: {
        method: "post",
        path: "/totp/enroll/verify",
        headers: {
          "x-seamless-auth-transport": "bearer",
          authorization: `Bearer ${RECOVERY_TOKEN}`,
        },
        payload: { code: "123456" },
      },
      refreshes: {},
    }));

    for (const { result, refreshed } of [viaAdapter, viaExpressResult]) {
      expect(refreshed).toEqual([]);
      expect(result.cookies).toEqual([]);
    }
    expect(viaAdapter.result).toEqual(viaExpressResult.result);
  });
});

const GUARD_SESSION_CLAIMS = {
  sub: "user-123",
  typ: "access",
  sid: "s-1",
  roles: ["admin"],
  org_id: "org-9",
};

const GUARD_TOKENS = {
  session: await accessToken(GUARD_SESSION_CLAIMS),
  reader: await accessToken({ ...GUARD_SESSION_CLAIMS, roles: ["reports:read"] }),
  noRoles: await accessToken({ ...GUARD_SESSION_CLAIMS, roles: [], org_id: undefined }),
  recovery: await accessToken({ ...GUARD_SESSION_CLAIMS, recovery: true }),
  ephemeral: await accessToken({ sub: "user-123", typ: "ephemeral" }),
};

// The first-party guards on an adopter's own routes. Status, the user handed to
// the route and the decision to refresh (never) match Express. Error bodies are
// the codes the Go, Python and Rust adapters answer with; Express moves to them
// in #263, so for now only its status is compared on a refusal.
describe("next.js and express route guards agree", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const tokens = GUARD_TOKENS;

  const GUARD_OPTIONS = {
    authServerUrl: OPTIONS.authServerUrl,
    audience: OPTIONS.audience,
    cookieSecret: COOKIE_SECRET,
  };

  const cookieFor = (token, extra = {}) =>
    `seamless-access=${signed({ sub: "user-123", roles: ["admin"], email: "user@example.com", token, ...extra })}`;

  // The same signed cookie through both adapters, so iat/exp agree.
  const cookies = {
    session: cookieFor(tokens.session),
    forgedRoles: cookieFor(tokens.noRoles, { roles: ["admin"], org_id: "forged" }),
    recovery: cookieFor(tokens.recovery),
    preAuth: `seamless-access=${signed({ sub: "user-123", token: "pre-auth" })}`,
    ephemeral: cookieFor(tokens.ephemeral),
    expired: `seamless-access=${signed({ sub: "user-123", token: tokens.session }, "-10s")}`,
    refresh: `seamless-refresh=${signed({ sub: "user-123", refreshToken: "opaque" }, "3600s")}`,
    garbage: "seamless-access=not-a-jwt",
  };

  function guardFetch() {
    return jest.fn(async (url) => {
      if (String(url).endsWith("/.well-known/jwks.json")) {
        return upstream(200, { keys: [jwk] });
      }
      return upstream(200, REFRESH_OK);
    });
  }

  async function viaNextGuard({ roles, method = "GET", cookie, headers, options }) {
    const route = (_request, _context, user) => Response.json({ user });
    const opts = { ...GUARD_OPTIONS, ...options };
    const guarded = roles
      ? nextRequireRole(roles, route, opts)
      : nextRequireAuth(route, opts);
    const res = await guarded(
      new Request("http://localhost/api/thing", {
        method,
        headers: { ...(headers ?? {}), ...(cookie ? { cookie } : {}) },
      }),
      { params: Promise.resolve({}) },
    );
    return {
      status: res.status,
      body: parseBody(await res.text()),
      cookies: normalizeCookies(res.headers.getSetCookie()),
    };
  }

  async function viaExpressGuard({ roles, method = "GET", cookie, headers, options }) {
    const app = express();
    // What cookie-parser does, which an adopter mounts in front of requireAuth.
    app.use((req, _res, next) => {
      req.cookies = parseCookieHeader(req.headers.cookie ?? "");
      next();
    });
    const chain = [
      expressRequireAuth({ ...GUARD_OPTIONS, ...options }),
      ...(roles ? [expressRequireRole(roles)] : []),
    ];
    app.all("/api/thing", ...chain, (req, res) => res.json({ user: req.user }));
    let req = request(app)[method.toLowerCase()]("/api/thing");
    if (headers) req = req.set(headers);
    if (cookie) req = req.set("Cookie", cookie);
    const res = await req;
    return {
      status: res.status,
      body: parseBody(res.text),
      cookies: normalizeCookies(res.headers["set-cookie"]),
    };
  }

  async function bothGuards(scenario) {
    global.fetch = guardFetch();
    const next = await viaNextGuard(scenario);
    const nextUrls = global.fetch.mock.calls.map(([url]) => String(url));

    global.fetch = guardFetch();
    const expressResult = await viaExpressGuard(scenario);
    const expressUrls = global.fetch.mock.calls.map(([url]) => String(url));

    // Only ever the key set: neither guard refreshes or calls the auth API.
    for (const urls of [nextUrls, expressUrls]) {
      expect(urls.every((url) => url.endsWith("/.well-known/jwks.json"))).toBe(true);
    }
    expect(next.cookies).toEqual([]);
    expect(expressResult.cookies).toEqual([]);

    return { next, express: expressResult };
  }

  const bearer = (token) => ({ authorization: `Bearer ${token}` });

  it.each([
    ["a cookie session", { cookie: cookies.session }],
    ["a bearer session", { headers: bearer(tokens.session) }],
    ["a cookie session with a role", { cookie: cookies.session, roles: "admin" }],
    ["a bearer session with a role", { headers: bearer(tokens.session), roles: ["support", "admin"] }],
    ["a scoped role granted by a broader one", { cookie: cookies.session, roles: "admin:read" }],
    ["a read role granted by its write role", { headers: bearer(tokens.reader), roles: "reports:read" }],
    ["a recovery session where it is allowed", { cookie: cookies.recovery, options: { allowRecoverySession: true } }],
    ["a cookie preferred over a bearer token", { cookie: cookies.session, headers: bearer(tokens.ephemeral) }],
  ])("passes %s with the same user", async (_, scenario) => {
    const { next, express: expressResult } = await bothGuards(scenario);

    expect(next.status).toBe(200);
    expect(next).toEqual(expressResult);
    expect(next.body.user).toMatchObject({ id: "user-123", organizationId: "org-9" });
  });

  it("takes roles and the organization from the verified token, not the cookie", async () => {
    const { next, express: expressResult } = await bothGuards({ cookie: cookies.forgedRoles });

    expect(next).toEqual(expressResult);
    expect(next.body.user.roles).toEqual([]);
    expect(next.body.user).not.toHaveProperty("organizationId");
  });

  it.each([
    ["no credential", {}, 401, "unauthenticated"],
    ["a malformed cookie", { cookie: cookies.garbage }, 401, "unauthenticated"],
    ["an expired cookie, even with a refresh cookie", { cookie: `${cookies.expired}; ${cookies.refresh}` }, 401, "unauthenticated"],
    ["a pre-auth cookie presented as the session", { cookie: cookies.preAuth }, 401, "unauthenticated"],
    ["a cookie holding an ephemeral token", { cookie: cookies.ephemeral }, 401, "unauthenticated"],
    ["an ephemeral bearer token", { headers: bearer(tokens.ephemeral) }, 401, "unauthenticated"],
    ["a bearer token with another scheme", { headers: { authorization: `Basic ${tokens.session}` } }, 401, "unauthenticated"],
    ["a recovery cookie session", { cookie: cookies.recovery }, 403, "enrollment_required"],
    ["a recovery bearer session", { headers: bearer(tokens.recovery) }, 403, "enrollment_required"],
    ["a recovery session behind a role guard", { cookie: cookies.recovery, roles: "admin" }, 403, "enrollment_required"],
    ["a session without the role", { headers: bearer(tokens.reader), roles: "admin" }, 403, "insufficient_role"],
    ["a session with no roles", { cookie: cookies.forgedRoles, roles: "admin" }, 403, "insufficient_role"],
    ["no credential behind a role guard", { roles: "admin" }, 401, "unauthenticated"],
  ])("refuses %s with the same status", async (_, scenario, status, error) => {
    jest.spyOn(console, "warn").mockImplementation(() => {});
    const { next, express: expressResult } = await bothGuards(scenario);

    expect(next.status).toBe(status);
    expect(expressResult.status).toBe(status);
    expect(next.body).toEqual({ error });
    expect(expressResult.body).toEqual(next.body);
  });

  it("blocks a cross-site state change on a cookie session but not on a bearer one", async () => {
    global.fetch = guardFetch();
    const options = { cookieSameSite: "none" };
    const crossSite = { "sec-fetch-site": "cross-site" };

    const cookieResult = await viaNextGuard({
      method: "POST",
      cookie: cookies.session,
      headers: crossSite,
      options,
    });
    const bearerResult = await viaNextGuard({
      method: "POST",
      headers: { ...crossSite, ...bearer(tokens.session) },
      options,
    });
    const safeRead = await viaNextGuard({
      cookie: cookies.session,
      headers: crossSite,
      options,
    });

    expect(cookieResult).toMatchObject({
      status: 403,
      body: { error: "cross_site_request_blocked" },
    });
    expect(bearerResult.status).toBe(200);
    expect(safeRead.status).toBe(200);
  });

  it.each([[[]], [""], [["admin", " "]]])(
    "refuses a role guard configured with no role (%j) at setup",
    (roles) => {
      expect(() =>
        nextRequireRole(roles, () => new Response(), GUARD_OPTIONS),
      ).toThrow(/at least one/);
    },
  );

  it("refuses to build a guard that cannot verify access tokens", () => {
    expect(() =>
      nextRequireAuth(() => new Response(), { cookieSecret: COOKIE_SECRET }),
    ).toThrow(/authServerUrl and audience/);
    expect(() =>
      nextRequireAuth(() => new Response(), { ...GUARD_OPTIONS, cookieSecret: "short" }),
    ).toThrow(/cookieSecret/);
  });

  it("hands the route its context", async () => {
    global.fetch = guardFetch();
    const guarded = nextRequireAuth(
      (_request, context) => Response.json(context),
      GUARD_OPTIONS,
    );
    const res = await guarded(
      new Request("http://localhost/api/thing", { headers: bearer(tokens.session) }),
      { params: { id: "t-1" } },
    );

    expect(await res.json()).toEqual({ params: { id: "t-1" } });
  });
});

// The API hands each invite back for the adopter's own messaging to send (#183).
describe("next and express deliver enrollment invites through adopter messaging", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  const invite = (to) => ({
    kind: "enrollment_invite_email",
    to,
    signInUrl: "https://app.example.com/login",
  });

  const EXTERNAL_RESPONSE = {
    sent: 3,
    skipped: 1,
    remaining: 4,
    results: [
      { userId: "u-1", status: "sent", delivery: invite("one@example.com") },
      { userId: "u-2", status: "skipped", reason: "already_enrolled" },
      { userId: "u-3", status: "sent", delivery: invite("three@example.com") },
      { userId: "u-4", status: "sent", delivery: invite("four@example.com") },
    ],
  };

  function invitesUpstream(body) {
    return jest.fn(async (url) =>
      String(url).endsWith("/.well-known/jwks.json")
        ? upstream(200, { keys: [jwk] })
        : upstream(200, body),
    );
  }

  async function run(via, { body = EXTERNAL_RESPONSE, send, messaging = true } = {}) {
    global.fetch = invitesUpstream(body);
    const sendEnrollmentInviteEmail = jest.fn(send ?? (async () => {}));
    const result = await via({
      method: "post",
      path: "/admin/enrollment/invites",
      cookie: accessCookie(),
      payload: { organizationId: "org-1" },
      options: messaging ? { messaging: { handlers: { sendEnrollmentInviteEmail } } } : {},
    });
    const [, init] = global.fetch.mock.calls.find(([url]) =>
      String(url).endsWith("/admin/enrollment/invites"),
    );
    return { result, init, sendEnrollmentInviteEmail };
  }

  async function both(scenario) {
    const other = await run(viaNext, scenario);
    const expressRun = await run(viaExpress, scenario);
    return { other, express: expressRun };
  }

  it("asks for external delivery with the delivery service token", async () => {
    const runs = await both();

    for (const { init } of [runs.other, runs.express]) {
      expect(init.headers["x-seamless-auth-delivery-mode"]).toBe("external");
      expect(init.headers.Authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
      const serviceToken = jwt.decode(
        init.headers["x-seamless-service-token"].replace(/^Bearer /, ""),
      );
      expect(serviceToken.sub).toBe("seamless-auth-external-delivery");
    }
  });

  it("sends each invite and keeps addresses and links out of the response", async () => {
    const runs = await both();

    for (const { result, sendEnrollmentInviteEmail } of [runs.other, runs.express]) {
      expect(sendEnrollmentInviteEmail.mock.calls.map(([input]) => input)).toEqual([
        { to: "one@example.com", signInUrl: "https://app.example.com/login" },
        { to: "three@example.com", signInUrl: "https://app.example.com/login" },
        { to: "four@example.com", signInUrl: "https://app.example.com/login" },
      ]);
      expect(result).toEqual({
        status: 200,
        body: {
          sent: 3,
          skipped: 1,
          remaining: 4,
          results: [
            { userId: "u-1", status: "sent" },
            { userId: "u-2", status: "skipped", reason: "already_enrolled" },
            { userId: "u-3", status: "sent" },
            { userId: "u-4", status: "sent" },
          ],
        },
        cookies: [],
      });
    }
    expect(runs.other.result).toEqual(runs.express.result);
  });

  it("reports an invite that could not be sent and sends the rest", async () => {
    const runs = await both({
      send: async ({ to }) => {
        if (to === "three@example.com") throw new Error("smtp down");
      },
    });

    for (const { result, sendEnrollmentInviteEmail } of [runs.other, runs.express]) {
      expect(sendEnrollmentInviteEmail).toHaveBeenCalledTimes(3);
      expect(result.status).toBe(200);
      expect(result.body).toEqual({
        sent: 2,
        skipped: 2,
        remaining: 4,
        results: [
          { userId: "u-1", status: "sent" },
          { userId: "u-2", status: "skipped", reason: "already_enrolled" },
          { userId: "u-3", status: "skipped", reason: "delivery_failed" },
          { userId: "u-4", status: "sent" },
        ],
      });
    }
    expect(runs.other.result).toEqual(runs.express.result);
  });

  it("leaves delivery to the auth API without messaging", async () => {
    const body = {
      sent: 1,
      skipped: 0,
      results: [{ userId: "u-1", status: "sent" }],
    };
    const runs = await both({ body, messaging: false });

    for (const { result, init } of [runs.other, runs.express]) {
      expect(init.headers["x-seamless-auth-delivery-mode"]).toBeUndefined();
      expect(result).toEqual({ status: 200, body, cookies: [] });
    }
  });
});

// A refresh that fails ends the session only when the auth API refused the
// token or the refresh cookie cannot be read. After a network failure or any
// other answer the token may still be good, or rotated with the answer lost, so
// the cookies stay for the next attempt (seamless-auth-go#22).
describe("next and express keep the session through a refresh that fails transiently", () => {
  const originalFetch = global.fetch;
  let errorSpy;
  beforeEach(() => {
    errorSpy = jest.spyOn(console, "error").mockImplementation(() => {});
  });
  afterEach(() => {
    global.fetch = originalFetch;
    errorSpy.mockRestore();
  });

  let run = 0;
  const refreshCookie = (secret = COOKIE_SECRET) => {
    run += 1;
    const value = jwt.sign(
      { sub: "user-123", refreshToken: `transient-${run}` },
      secret,
      { algorithm: "HS256", expiresIn: "3600s" },
    );
    return `seamless-refresh=${value}`;
  };

  function failingUpstream(answer) {
    return jest.fn(async (url) => {
      const href = String(url);
      if (href.endsWith("/.well-known/jwks.json")) return upstream(200, { keys: [jwk] });
      if (href.endsWith("/refresh")) return answer();
      return upstream(200, { user: { id: "u1" } });
    });
  }

  async function both(scenario, answer) {
    global.fetch = failingUpstream(answer);
    const other = await viaNext({ ...scenario, cookie: scenario.cookie() });
    const otherCalls = global.fetch.mock.calls.map(([url]) => new URL(String(url)).pathname);

    global.fetch = failingUpstream(answer);
    const expressResult = await viaExpress({ ...scenario, cookie: scenario.cookie() });
    const expressCalls = global.fetch.mock.calls.map(([url]) => new URL(String(url)).pathname);

    return { other, express: expressResult, otherCalls, expressCalls };
  }

  const names = (cookies) => cookies.map((cookie) => cookie.split("; ")[0]);

  const SILENT = { method: "get", path: "/users/me", cookie: () => refreshCookie() };
  const ROUTE = { method: "post", path: "/refresh", cookie: () => refreshCookie() };

  const forgedSession = async () =>
    upstream(200, {
      sub: "user-123",
      token: await accessToken(
        { sub: "user-123", typ: "access" },
        (await generateKeyPair("RS256")).privateKey,
      ),
      refreshToken: "rotated",
      ttl: 300,
      refreshTtl: 3600,
    });

  const KEPT = [
    [
      "the auth API cannot be reached",
      () => Promise.reject(new TypeError("fetch failed")),
      502,
      { error: "upstream_unavailable" },
    ],
    ["the auth API answers 503", () => upstream(503, { error: "maintenance" }), 503, { error: "maintenance" }],
    ["the auth API answers 500", () => upstream(500, { error: "internal" }), 500, { error: "internal" }],
    ["the auth API answers 429", () => upstream(429, { error: "rate_limited" }), 429, { error: "rate_limited" }],
    ["the rotated session fails verification", forgedSession, 502, { error: "upstream_unavailable" }],
    ["the auth API answers 200 without a session", () => upstream(200, { message: "ok" }), 502, { error: "upstream_unavailable" }],
  ];

  describe.each([
    ["a silent refresh", SILENT],
    ["POST /refresh", ROUTE],
  ])("%s", (_flow, scenario) => {
    it.each(KEPT)("keeps the cookies when %s", async (_label, answer, status, body) => {
      const result = await both(scenario, answer);

      expect(result.other).toEqual({ status, body, cookies: [] });
      expect(result.express).toEqual(result.other);
      expect(result.otherCalls).not.toContain("/users/me");
    });
  });

  it("clears the session when the auth API refuses a silent refresh", async () => {
    const result = await both(SILENT, () => upstream(401, { error: "refresh_token_reused" }));

    expect(result.other.status).toBe(401);
    expect(result.other.body).toEqual({ error: "Refresh failed" });
    expect(names(result.other.cookies)).toEqual(
      expect.arrayContaining(["seamless-access=<cleared>", "seamless-refresh=<cleared>"]),
    );
    expect(result.express).toEqual(result.other);
  });

  it("clears the session when the auth API refuses POST /refresh", async () => {
    const result = await both(ROUTE, () => upstream(401, { error: "refresh_token_reused" }));

    expect(result.other.status).toBe(401);
    expect(result.other.body).toEqual({ error: "invalid_refresh_token" });
    expect(names(result.other.cookies)).toEqual([
      "seamless-access=<cleared>",
      "seamless-refresh=<cleared>",
    ]);
    expect(result.express).toEqual(result.other);
  });

  it.each([
    ["a silent refresh", { ...SILENT, cookie: () => refreshCookie("another-secret-another-secret-another") }],
    ["POST /refresh", { ...ROUTE, cookie: () => refreshCookie("another-secret-another-secret-another") }],
  ])("clears the session when %s holds an unreadable refresh cookie", async (_label, scenario) => {
    const result = await both(scenario, () => upstream(200, {}));

    expect(result.other.status).toBe(401);
    expect(names(result.other.cookies)).toEqual(
      expect.arrayContaining(["seamless-access=<cleared>", "seamless-refresh=<cleared>"]),
    );
    expect(result.otherCalls).not.toContain("/refresh");
    expect(result.express).toEqual(result.other);
  });
});

// Nothing passes a request's abort signal to the upstream call, so a caller
// that goes away cannot cancel a rotation other callers share
// (seamless-auth-go#22).
describe("next.js shares a rotation whose first caller went away", () => {
  const originalFetch = global.fetch;
  afterEach(() => {
    global.fetch = originalFetch;
  });

  it("hands the rotated session to the callers still waiting", async () => {
    let releaseRefresh;
    const refreshAnswered = new Promise((resolve) => {
      releaseRefresh = resolve;
    });
    let refreshStarted;
    const started = new Promise((resolve) => {
      refreshStarted = resolve;
    });
    const refreshSignals = [];

    global.fetch = jest.fn(async (url, init) => {
      const href = String(url);
      if (href.endsWith("/.well-known/jwks.json")) return upstream(200, { keys: [jwk] });
      if (href.endsWith("/refresh")) {
        refreshSignals.push(init?.signal);
        refreshStarted();
        await refreshAnswered;
        return upstream(200, {
          sub: "user-123",
          token: REFRESHED_ACCESS_TOKEN,
          refreshToken: "after-abort",
          roles: ["admin"],
          ttl: 300,
          refreshTtl: 3600,
        });
      }
      return upstream(200, { user: { id: "u1" } });
    });

    const handlers = createSeamlessAuthHandler(OPTIONS);
    const cookie = `seamless-refresh=${signed({ sub: "user-123", refreshToken: "shared-abort" }, "3600s")}`;
    const leaving = new AbortController();
    const call = (signal) =>
      handlers.GET(
        new Request("http://localhost/auth/users/me", {
          headers: { cookie },
          ...(signal ? { signal } : {}),
        }),
      );

    const first = call(leaving.signal);
    await started;
    const second = call();
    leaving.abort();
    releaseRefresh();

    const [firstRes, secondRes] = await Promise.all([first, second]);

    expect(refreshSignals).toHaveLength(1);
    expect(refreshSignals[0]?.aborted).toBe(false);
    expect(secondRes.status).toBe(200);
    expect(firstRes.status).toBe(200);
    expect(
      secondRes.headers.getSetCookie().some((c) => c.startsWith("seamless-refresh=") && !c.startsWith("seamless-refresh=;")),
    ).toBe(true);
  });
});
