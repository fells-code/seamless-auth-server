import { jest } from "@jest/globals";
import {
  MIN_SECRET_LENGTH,
  assertAdapterConfig,
  assertAuthServerConfig,
  assertSecretStrength,
  assertSecrets,
  createServiceToken,
  ensureCookies,
  getSeamlessUser,
  refreshAccessToken,
  setSeamlessLogger,
} from "../dist/index.js";

const STRONG_COOKIE_SECRET = "cookie-secret-cookie-secret-cookie-secret";
const STRONG_SERVICE_SECRET = "service-secret-service-secret-service-secret";

describe("assertSecretStrength", () => {
  it("exposes a 32 character minimum", () => {
    expect(MIN_SECRET_LENGTH).toBe(32);
  });

  it("accepts a secret at the minimum length", () => {
    expect(() =>
      assertSecretStrength("cookieSecret", "a".repeat(MIN_SECRET_LENGTH)),
    ).not.toThrow();
  });

  it("rejects a secret one character below the minimum", () => {
    expect(() =>
      assertSecretStrength("cookieSecret", "a".repeat(MIN_SECRET_LENGTH - 1)),
    ).toThrow(/cookieSecret must be at least 32 characters/);
  });

  it("reports a missing secret separately from a weak one", () => {
    expect(() => assertSecretStrength("cookieSecret", undefined)).toThrow(
      /Missing cookieSecret/,
    );
    expect(() => assertSecretStrength("cookieSecret", "")).toThrow(
      /Missing cookieSecret/,
    );
    expect(() => assertSecretStrength("cookieSecret", 12345)).toThrow(
      /Missing cookieSecret/,
    );
  });

  it("names the option that failed", () => {
    expect(() => assertSecretStrength("serviceSecret", "short")).toThrow(
      /serviceSecret must be at least/,
    );
  });
});

describe("assertSecrets", () => {
  it("accepts a strong pair", () => {
    expect(() =>
      assertSecrets({
        cookieSecret: STRONG_COOKIE_SECRET,
        serviceSecret: STRONG_SERVICE_SECRET,
      }),
    ).not.toThrow();
  });

  it("throws on either weak secret", () => {
    expect(() =>
      assertSecrets({
        cookieSecret: "weak",
        serviceSecret: STRONG_SERVICE_SECRET,
      }),
    ).toThrow(/cookieSecret must be at least/);

    expect(() =>
      assertSecrets({
        cookieSecret: STRONG_COOKIE_SECRET,
        serviceSecret: "weak",
      }),
    ).toThrow(/serviceSecret must be at least/);
  });
});

describe("core entry points enforce secret strength", () => {
  it("createServiceToken throws on a weak serviceSecret", () => {
    expect(() =>
      createServiceToken({
        subject: "user-123",
        issuer: "seamless-portal-api",
        audience: "seamless-auth",
        serviceSecret: "weak",
        keyId: "test-main",
      }),
    ).toThrow(/serviceSecret must be at least/);
  });

  it("createServiceToken signs with a strong serviceSecret", () => {
    const token = createServiceToken({
      subject: "user-123",
      issuer: "seamless-portal-api",
      audience: "seamless-auth",
      serviceSecret: STRONG_SERVICE_SECRET,
      keyId: "test-main",
    });

    expect(typeof token).toBe("string");
  });

  it("getSeamlessUser rejects a weak cookieSecret", async () => {
    await expect(
      getSeamlessUser(
        { "seamless-access": "some-token" },
        {
          authServerUrl: "https://auth.example.com",
          cookieSecret: "weak",
          authorization: "Bearer token",
        },
      ),
    ).rejects.toThrow(/cookieSecret must be at least/);
  });

  it("refreshAccessToken rejects a weak cookieSecret", async () => {
    await expect(
      refreshAccessToken("refresh-cookie", {
        authServerUrl: "https://auth.example.com",
        cookieSecret: "weak",
        serviceSecret: STRONG_SERVICE_SECRET,
        issuer: "seamless-portal-api",
        audience: "seamless-auth",
        keyId: "test-main",
      }),
    ).rejects.toThrow(/cookieSecret must be at least/);
  });

  it("ensureCookies rejects a weak serviceSecret", async () => {
    await expect(
      ensureCookies(
        { path: "/users/me", cookies: {} },
        {
          authServerUrl: "https://auth.example.com",
          accessCookieName: "seamless-access",
          registrationCookieName: "seamless-ephemeral",
          refreshCookieName: "seamless-refresh",
          preAuthCookieName: "seamless-ephemeral",
          cookieSecret: STRONG_COOKIE_SECRET,
          serviceSecret: "weak",
          issuer: "seamless-portal-api",
          audience: "seamless-auth",
          keyId: "test-main",
        },
      ),
    ).rejects.toThrow(/serviceSecret must be at least/);
  });
});

describe("placeholder secrets", () => {
  const PLACEHOLDERS = [
    "dev-only-cookie-signing-key-replace-me",
    "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV",
    "my-own-long-secret-value-REPLACE-ME-please",
  ];

  it.each(PLACEHOLDERS)("assertSecretStrength refuses %s", (value) => {
    expect(() => assertSecretStrength("cookieSecret", value)).toThrow(
      /cookieSecret is a published placeholder value/,
    );
  });

  it.each(PLACEHOLDERS)("assertSecretStrength accepts %s when allowed", (value) => {
    expect(() =>
      assertSecretStrength("cookieSecret", value, { allowPlaceholder: true }),
    ).not.toThrow();
  });

  it.each([
    ["cookieSecret", { cookieSecret: PLACEHOLDERS[0], serviceSecret: STRONG_SERVICE_SECRET }],
    ["serviceSecret", { cookieSecret: STRONG_COOKIE_SECRET, serviceSecret: PLACEHOLDERS[1] }],
  ])("assertSecrets refuses a placeholder %s", (name, secrets) => {
    expect(() => assertSecrets(secrets)).toThrow(
      new RegExp(`${name} is a published placeholder value`),
    );
    expect(() => assertSecrets({ ...secrets, cookieSecure: true })).toThrow(
      /published placeholder/,
    );
  });

  it("assertSecrets accepts a placeholder in insecure local mode", () => {
    expect(() =>
      assertSecrets({
        cookieSecret: PLACEHOLDERS[0],
        serviceSecret: PLACEHOLDERS[1],
        cookieSecure: false,
      }),
    ).not.toThrow();
  });

  it("still refuses a short secret in insecure local mode", () => {
    expect(() =>
      assertSecrets({
        cookieSecret: "replace-me",
        serviceSecret: STRONG_SERVICE_SECRET,
        cookieSecure: false,
      }),
    ).toThrow(/at least 32 characters/);
  });
});

describe("startup configuration", () => {
  const originalEnv = process.env.NODE_ENV;
  const AUTH = "https://auth.example.com";
  const CONFIG = {
    authServerUrl: AUTH,
    audience: AUTH,
    cookieSecret: STRONG_COOKIE_SECRET,
    serviceSecret: STRONG_SERVICE_SECRET,
  };
  let warn;

  beforeEach(() => {
    warn = jest.fn();
    setSeamlessLogger({ warn, error: jest.fn() });
  });

  afterEach(() => {
    process.env.NODE_ENV = originalEnv;
    setSeamlessLogger(undefined);
  });

  it("accepts an https auth server with an audience", () => {
    process.env.NODE_ENV = "production";
    expect(() => assertAdapterConfig(CONFIG)).not.toThrow();
    expect(warn).not.toHaveBeenCalled();
  });

  it.each([
    "http://localhost:5312",
    "http://127.0.0.1:5312",
    "http://[::1]:5312",
  ])("accepts loopback %s over http, even in production", (authServerUrl) => {
    process.env.NODE_ENV = "production";
    expect(() =>
      assertAuthServerConfig({ authServerUrl, audience: authServerUrl }),
    ).not.toThrow();
  });

  it.each([
    "http://auth-api:5312",
    "http://api.localhost:5312",
    "http://localhost@evil.example.com",
    "http://127.0.0.2:5312",
  ])("refuses non-loopback %s over http in production", (authServerUrl) => {
    process.env.NODE_ENV = "production";
    expect(() => assertAdapterConfig({ ...CONFIG, authServerUrl })).toThrow(
      /authServerUrl must be https/,
    );
  });

  it("warns about a non-loopback http auth server outside production", () => {
    process.env.NODE_ENV = "development";
    expect(() =>
      assertAdapterConfig({ ...CONFIG, authServerUrl: "http://auth-api:5312" }),
    ).not.toThrow();
    expect(warn).toHaveBeenCalledWith(expect.stringMatching(/plain http/));
  });

  it.each([undefined, "", "not a url", "ftp://auth.example.com"])(
    "refuses authServerUrl %p",
    (authServerUrl) => {
      expect(() => assertAdapterConfig({ ...CONFIG, authServerUrl })).toThrow(
        /authServerUrl/,
      );
    },
  );

  it.each([undefined, "", "   ", 42])("refuses audience %p", (audience) => {
    expect(() => assertAdapterConfig({ ...CONFIG, audience })).toThrow(
      /Missing audience/,
    );
  });

  it("refuses cookieSecure: false in production", () => {
    process.env.NODE_ENV = "production";
    expect(() => assertAdapterConfig({ ...CONFIG, cookieSecure: false })).toThrow(
      /cookieSecure: false is refused/,
    );
    expect(() =>
      assertSecrets({
        cookieSecret: "dev-only-cookie-signing-key-replace-me",
        serviceSecret: "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV",
        cookieSecure: false,
      }),
    ).toThrow(/cookieSecure: false is refused/);
  });

  it("allows cookieSecure: false outside production", () => {
    process.env.NODE_ENV = "development";
    expect(() =>
      assertAdapterConfig({ ...CONFIG, cookieSecure: false }),
    ).not.toThrow();
  });
});
