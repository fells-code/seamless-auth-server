// Behavior the route handler owns because it has no framework underneath:
// mounting, routing, body parsing, client address forwarding, and error
// rendering. Behavior shared with the other adapters is in the parity suites.
import { jest } from "@jest/globals";
import jwt from "jsonwebtoken";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const { createSeamlessAuthHandler } = await import("../dist/index.js");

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

const REFRESH_OK = {
  sub: "user-123",
  token: await new SignJWT({ sub: "user-123", typ: "access" })
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer(OPTIONS.authServerUrl)
    .setAudience(OPTIONS.audience)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey),
  refreshToken: "new-refresh",
  roles: [],
  ttl: 300,
  refreshTtl: 3600,
};

function upstream(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

const signed = (payload, ttl = "300s") =>
  jwt.sign(payload, COOKIE_SECRET, { algorithm: "HS256", expiresIn: ttl });

const accessCookie = () =>
  `seamless-access=${signed({ sub: "user-123", token: ACCESS_TOKEN })}`;
const refreshCookie = () =>
  `seamless-refresh=${signed({ sub: "user-123", refreshToken: "opaque" }, "3600s")}`;

function call(path, { method = "GET", headers = {}, body, options } = {}) {
  const handlers = createSeamlessAuthHandler({ ...OPTIONS, ...options });
  return handlers[method](
    new Request(`http://localhost${path}`, {
      method,
      headers,
      body,
      ...(body instanceof ReadableStream ? { duplex: "half" } : {}),
    }),
  );
}

describe("createSeamlessAuthHandler", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    global.fetch = jest.fn(async () => upstream(200, { providers: [] }));
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it("refuses to start with a weak secret", () => {
    expect(() =>
      createSeamlessAuthHandler({ ...OPTIONS, cookieSecret: "short" }),
    ).toThrow();
  });

  describe("routing", () => {
    it("serves routes relative to /auth by default", async () => {
      const res = await call("/auth/oauth/providers");

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ providers: [] });
      expect(global.fetch.mock.calls[0][0]).toBe(
        "https://auth.example.com/oauth/providers",
      );
    });

    it("serves routes relative to a custom basePath", async () => {
      const res = await call("/api/session/oauth/providers", {
        options: { basePath: "/api/session/" },
      });

      expect(res.status).toBe(200);
    });

    it("answers 404 for an unknown route, asking upstream nothing", async () => {
      const res = await call("/auth/not-a-route");

      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: "not_found" });
      expect(global.fetch).not.toHaveBeenCalled();
    });

    it("answers 404 for a known path under the wrong method", async () => {
      const res = await call("/auth/oauth/providers", {
        method: "DELETE",
        headers: { "content-type": "application/json" },
      });

      expect(res.status).toBe(404);
    });

    it("matches the WebAuthn routes case-insensitively, as Express does", async () => {
      const res = await call("/auth/webAuthn/register/start", {
        headers: { cookie: accessCookie() },
      });

      expect(res.status).toBe(200);
      expect(global.fetch.mock.calls[0][0]).toBe(
        "https://auth.example.com/webauthn/register/start",
      );
    });

    it("ignores a trailing slash", async () => {
      const res = await call("/auth/oauth/providers/");

      expect(res.status).toBe(200);
    });

    it("decodes a route param and keeps it in one upstream segment", async () => {
      await call(`/auth/admin/users/${encodeURIComponent("a/b?c")}`, {
        headers: { cookie: accessCookie() },
      });

      expect(global.fetch.mock.calls[0][0]).toBe(
        "https://auth.example.com/admin/users/a%2Fb%3Fc",
      );
    });

    it("marks every response as uncacheable", async () => {
      const res = await call("/auth/oauth/providers");

      expect(res.headers.get("cache-control")).toBe("no-store");
    });
  });

  describe("request bodies", () => {
    const post = (body, headers = {}) =>
      call("/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body,
      });

    it("answers 400 for malformed JSON, asking upstream nothing", async () => {
      const res = await post("{not json");

      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: "bad_request" });
      expect(global.fetch).not.toHaveBeenCalled();
    });

    it("answers 400 for a bare JSON primitive, as Express's strict parser does", async () => {
      const res = await post('"a@b.c"');

      expect(res.status).toBe(400);
    });

    it("answers 413 for a body over 100kb", async () => {
      const res = await post(
        JSON.stringify({ identifier: "x".repeat(101 * 1024) }),
      );

      expect(res.status).toBe(413);
      expect(await res.json()).toEqual({ error: "payload_too_large" });
    });

    it("answers 413 for a chunked body over 100kb that declares no length", async () => {
      const big = new TextEncoder().encode(
        JSON.stringify({ identifier: "x".repeat(101 * 1024) }),
      );
      const res = await call("/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(big);
            controller.close();
          },
        }),
      });

      expect(res.status).toBe(413);
      expect(global.fetch).not.toHaveBeenCalled();
    });

    // The transport header gets it past the content-type gate (#256), so this
    // reaches the body parser.
    it("ignores a body that is not JSON", async () => {
      global.fetch = jest.fn(async () => upstream(400, { error: "invalid" }));

      await call("/auth/login", {
        method: "POST",
        headers: {
          "content-type": "text/plain",
          "x-seamless-auth-transport": "cookie",
        },
        body: "identifier=a@b.c",
      });

      expect(global.fetch.mock.calls[0][1].body).toBeUndefined();
    });
  });

  describe("client address", () => {
    const forwardedIp = () =>
      global.fetch.mock.calls[0][1].headers["x-seamless-client-ip"];

    it("forwards none by default, whatever X-Forwarded-For says", async () => {
      await call("/auth/system-config/public", {
        headers: { "x-forwarded-for": "203.0.113.9" },
      });

      expect(forwardedIp()).toBeUndefined();
    });

    it("forwards what resolveClientIp returns", async () => {
      await call("/auth/system-config/public", {
        headers: { "x-real-ip": "203.0.113.9" },
        options: {
          resolveClientIp: (request) =>
            request.headers.get("x-real-ip") ?? undefined,
        },
      });

      expect(forwardedIp()).toBe("203.0.113.9");
    });

    it("drops a resolved value that is not an IP address", async () => {
      await call("/auth/system-config/public", {
        options: { resolveClientIp: () => "not-an-ip" },
      });

      expect(forwardedIp()).toBeUndefined();
    });

    describe("trustedProxies", () => {
      async function resolvedFrom(forwardedFor, trustedProxies, extra = {}) {
        global.fetch = jest.fn(async () => upstream(200, { providers: [] }));
        await call("/auth/system-config/public", {
          headers:
            forwardedFor === undefined
              ? {}
              : { "x-forwarded-for": forwardedFor },
          options: { trustedProxies, ...extra },
        });
        return forwardedIp();
      }

      it.each([
        ["the hop left of a trusted proxy", "203.0.113.9, 10.0.0.2", ["10.0.0.0/8"], "203.0.113.9"],
        ["past every trusted hop", "203.0.113.9, 10.1.2.3, 10.0.0.2", ["10.0.0.0/8"], "203.0.113.9"],
        ["the rightmost untrusted hop, not a forged leftmost one", "198.51.100.1, 203.0.113.9, 10.0.0.2", ["10.0.0.0/8"], "203.0.113.9"],
        ["the rightmost hop when it is untrusted", "203.0.113.9, 198.51.100.7", ["10.0.0.0/8"], "198.51.100.7"],
        ["the leftmost hop when every hop is trusted", "10.0.0.5, 10.0.0.2", ["10.0.0.0/8"], "10.0.0.5"],
        ["an exact address entry", "203.0.113.9, 192.0.2.10", ["192.0.2.10"], "203.0.113.9"],
        ["IPv6 ranges", "2001:db8::1, fd00::2", ["fd00::/8"], "2001:db8::1"],
        ["an IPv4-mapped trusted hop", "203.0.113.9, ::ffff:10.0.0.2", ["10.0.0.0/8"], "203.0.113.9"],
        ["an IPv4-mapped client, unmapped", "::ffff:203.0.113.9, 10.0.0.2", ["10.0.0.0/8"], "203.0.113.9"],
      ])("forwards %s", async (_, header, proxies, expected) => {
        expect(await resolvedFrom(header, proxies)).toBe(expected);
      });

      it.each([
        ["no header", undefined],
        ["an empty header", ""],
        ["a first untrusted hop that is not an address", "203.0.113.9, garbage, 10.0.0.2"],
      ])("forwards none for %s", async (_, header) => {
        expect(await resolvedFrom(header, ["10.0.0.0/8"])).toBeUndefined();
      });

      it("treats an empty list as not configured", async () => {
        expect(await resolvedFrom("203.0.113.9", [])).toBeUndefined();
      });

      it("yields to resolveClientIp when both are set", async () => {
        expect(
          await resolvedFrom("203.0.113.9, 10.0.0.2", ["10.0.0.0/8"], {
            resolveClientIp: () => "192.0.2.44",
          }),
        ).toBe("192.0.2.44");
      });

      it.each(["10.0.0.0/33", "not-an-ip", "10.0.0.0/8/1", "fd00::/129", "10.0.0.0/x"])(
        "refuses %s at setup",
        (entry) => {
          expect(() =>
            createSeamlessAuthHandler({ ...OPTIONS, trustedProxies: [entry] }),
          ).toThrow(/trustedProxies/);
        },
      );
    });
  });

  it("sends no body on a 204, where a Response would refuse one", async () => {
    global.fetch = jest.fn(async () => upstream(204, null));

    const res = await call("/auth/webAuthn/register/finish", {
      method: "POST",
      headers: { cookie: accessCookie(), "content-type": "application/json" },
      body: JSON.stringify({ attestation: {} }),
    });

    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
  });

  describe("errors", () => {
    // A response whose body cannot be read, which no route expects.
    const unreadable = (message) => ({
      ok: true,
      status: 200,
      text: async () => {
        throw new Error(message);
      },
    });

    it("answers 500 without leaking the failure", async () => {
      const spy = jest.spyOn(console, "error").mockImplementation(() => {});
      global.fetch = jest.fn(async () =>
        unreadable("upstream exploded at /srv/secret/path"),
      );

      const res = await call("/auth/oauth/providers");

      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "internal_error" });
      spy.mockRestore();
    });

    it("answers 502 upstream_unavailable when the API cannot be reached", async () => {
      const spy = jest.spyOn(console, "error").mockImplementation(() => {});
      global.fetch = jest.fn(async () => {
        throw new Error("connect ECONNREFUSED");
      });

      const res = await call("/auth/oauth/providers");

      expect(res.status).toBe(502);
      expect(await res.json()).toEqual({ error: "upstream_unavailable" });
      spy.mockRestore();
    });

    // ensureCookies rotates the refresh token before the route runs. If the
    // route then fails and the rotated cookies are dropped, the browser keeps a
    // spent refresh token and its next refresh revokes the session.
    it("still delivers cookies a silent refresh rotated when the route fails", async () => {
      const spy = jest.spyOn(console, "error").mockImplementation(() => {});
      global.fetch = jest.fn(async (url) => {
        if (String(url).endsWith("/refresh")) return upstream(200, REFRESH_OK);
        if (String(url).endsWith("/.well-known/jwks.json")) {
          return upstream(200, { keys: [jwk] });
        }
        return unreadable("upstream down");
      });

      const res = await call("/auth/users/me", {
        headers: { cookie: refreshCookie() },
      });

      expect(res.status).toBe(500);
      const names = res.headers
        .getSetCookie()
        .map((cookie) => cookie.slice(0, cookie.indexOf("=")));
      expect(names).toEqual(
        expect.arrayContaining(["seamless-access", "seamless-refresh"]),
      );
      spy.mockRestore();
    });
  });
});
