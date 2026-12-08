import { jest } from "@jest/globals";

const {
  default: createSeamlessAuthServer,
  createEnsureCookiesMiddleware,
  requireAuth,
} = await import("../dist/index.js");

const STRONG_COOKIE_SECRET = "cookie-secret-cookie-secret-cookie-secret";
const STRONG_SERVICE_SECRET = "service-secret-service-secret-service-secret";

function serverOptions(overrides = {}) {
  return {
    authServerUrl: "https://auth.example.com",
    cookieSecret: STRONG_COOKIE_SECRET,
    serviceSecret: STRONG_SERVICE_SECRET,
    audience: "https://auth.example.com",
    jwksKid: "2024-09-main",
    ...overrides,
  };
}

function middlewareOptions(overrides = {}) {
  return {
    authServerUrl: "https://auth.example.com",
    accessCookieName: "seamless-access",
    registrationCookieName: "seamless-ephemeral",
    refreshCookieName: "seamless-refresh",
    preAuthCookieName: "seamless-ephemeral",
    cookieSecret: STRONG_COOKIE_SECRET,
    serviceSecret: STRONG_SERVICE_SECRET,
    issuer: "https://api.example.com",
    audience: "https://auth.example.com",
    keyId: "2024-09-main",
    ...overrides,
  };
}

describe("secret strength validation", () => {
  it.each([
    ["cookieSecret", "dev-only-cookie-signing-key-replace-me"],
    ["serviceSecret", "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV"],
  ])("refuses a placeholder %s at startup", (name, value) => {
    expect(() => createSeamlessAuthServer(serverOptions({ [name]: value }))).toThrow(
      new RegExp(`${name} is a published placeholder value`),
    );
    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions({ [name]: value })),
    ).toThrow(/published placeholder/);
  });

  it("accepts a placeholder with cookieSecure: false, for local HTTP development", () => {
    const local = {
      cookieSecure: false,
      cookieSecret: "dev-only-cookie-signing-key-replace-me",
      serviceSecret: "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV",
    };

    expect(() => createSeamlessAuthServer(serverOptions(local))).not.toThrow();
    expect(() => createEnsureCookiesMiddleware(middlewareOptions(local))).not.toThrow();
    expect(() => requireAuth({ cookieSecret: local.cookieSecret, ...GUARD_AUTH })).not.toThrow();
  });

  it("accepts secrets at or above the minimum length", () => {
    expect(() => createSeamlessAuthServer(serverOptions())).not.toThrow();
    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions()),
    ).not.toThrow();
  });

  it("throws on a too-short cookieSecret", () => {
    expect(() =>
      createSeamlessAuthServer(serverOptions({ cookieSecret: "short" })),
    ).toThrow(/cookieSecret must be at least 32 characters/);
  });

  it("throws on a too-short serviceSecret", () => {
    expect(() =>
      createSeamlessAuthServer(serverOptions({ serviceSecret: "short" })),
    ).toThrow(/serviceSecret must be at least 32 characters/);
  });

  it("rejects a secret one character below the minimum", () => {
    expect(() =>
      createSeamlessAuthServer(serverOptions({ cookieSecret: "a".repeat(31) })),
    ).toThrow(/at least 32 characters/);

    expect(() =>
      createSeamlessAuthServer(serverOptions({ cookieSecret: "a".repeat(32) })),
    ).not.toThrow();
  });

  it("still reports missing secrets", () => {
    expect(() =>
      createSeamlessAuthServer(serverOptions({ cookieSecret: undefined })),
    ).toThrow(/Missing cookieSecret/);

    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions({ serviceSecret: "" })),
    ).toThrow(/Missing serviceSecret/);
  });

  it("throws for a too-short secret passed to the ensureCookies middleware", () => {
    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions({ cookieSecret: "weak" })),
    ).toThrow(/cookieSecret must be at least 32 characters/);
  });
});

const GUARD_AUTH = {
  authServerUrl: "https://auth.example.com",
  audience: "https://auth.example.com",
};

describe("requireAuth secret strength", () => {
  it("accepts a strong cookieSecret", () => {
    expect(() =>
      requireAuth({ cookieSecret: STRONG_COOKIE_SECRET, ...GUARD_AUTH }),
    ).not.toThrow();
  });

  it("throws on a too-short cookieSecret", () => {
    expect(() => requireAuth({ cookieSecret: "short", ...GUARD_AUTH })).toThrow(
      /requireAuth: cookieSecret must be at least 32 characters/,
    );
  });

  it("still reports a missing cookieSecret", () => {
    expect(() => requireAuth({ ...GUARD_AUTH })).toThrow(
      /Missing requireAuth: cookieSecret/,
    );
  });
});

describe("jwksKid default", () => {
  let warnSpy;

  beforeEach(() => {
    warnSpy = jest.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    warnSpy.mockRestore();
  });

  it("warns when jwksKid is omitted", () => {
    createSeamlessAuthServer(serverOptions({ jwksKid: undefined }));

    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringContaining("jwksKid is not set"),
    );
  });

  it("warns when jwksKid is the dev default", () => {
    createSeamlessAuthServer(serverOptions({ jwksKid: "dev-main" }));

    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringContaining('jwksKid is "dev-main", a placeholder'),
    );
  });

  it("does not warn when jwksKid is set explicitly", () => {
    createSeamlessAuthServer(serverOptions({ jwksKid: "2024-09-main" }));

    expect(warnSpy).not.toHaveBeenCalled();
  });
});

describe("auth server settings outside the router", () => {
  const originalEnv = process.env.NODE_ENV;

  afterEach(() => {
    process.env.NODE_ENV = originalEnv;
  });

  it("refuses a plain http auth server in production in the guard and the cookie middleware", () => {
    process.env.NODE_ENV = "production";
    const insecure = { authServerUrl: "http://auth.internal" };

    expect(() =>
      requireAuth({ cookieSecret: STRONG_COOKIE_SECRET, ...GUARD_AUTH, ...insecure }),
    ).toThrow(/authServerUrl must be https/);
    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions(insecure)),
    ).toThrow(/authServerUrl must be https/);
  });

  it("refuses insecure mode in production in the cookie middleware", () => {
    process.env.NODE_ENV = "production";

    expect(() =>
      createEnsureCookiesMiddleware(middlewareOptions({ cookieSecure: false })),
    ).toThrow(/cookieSecure: false is refused/);
  });
});
