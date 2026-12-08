import { jest } from "@jest/globals";

const verifyCookieJwtMock = jest.fn();
const refreshAccessTokenMock = jest.fn();
const verifySignedAuthResponseMock = jest.fn();

jest.unstable_mockModule("../dist/verifyCookieJwt.js", () => ({
  verifyCookieJwt: verifyCookieJwtMock,
}));

// A null session stands for the auth API refusing the token; `{ outcome }`
// stands for any other refresh outcome.
jest.unstable_mockModule("../dist/refreshAccessToken.js", () => ({
  refreshAccessToken: refreshAccessTokenMock,
  refreshCookieSession: async (...args) => {
    const session = await refreshAccessTokenMock(...args);
    if (session?.outcome) return session.outcome;
    return session ? { type: "session", session } : { type: "rejected" };
  },
}));

jest.unstable_mockModule("../dist/verifySignedAuthResponse.js", () => ({
  verifySignedAuthResponse: verifySignedAuthResponseMock,
}));

// Unsigned: the adapter only reads the inner token's type, the auth API verifies it.
const ACCESS_TOKEN = `e30.${Buffer.from(JSON.stringify({ typ: "access" })).toString("base64url")}.sig`;

const BASE_OPTS = {
  authServerUrl: "https://auth.example.com",
  cookieDomain: "example.com",
  accessCookieName: "access",
  registrationCookieName: "registration",
  refreshCookieName: "refresh",
  preAuthCookieName: "preauth",
  cookieSecret: "cookie-secret-cookie-secret-cookie-secret",
  serviceSecret: "service-secret-service-secret-service-secret",
  issuer: "https://frontend.example.com",
  audience: "https://auth.example.com",
  keyId: "dev-main",
};

describe("ensureCookies", () => {
  beforeEach(() => {
    verifyCookieJwtMock.mockReset();
    refreshAccessTokenMock.mockReset();
    verifySignedAuthResponseMock.mockReset();
  });

  it("returns ok when route does not require cookies", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      { path: "/health", cookies: {} },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
  });

  it("returns ok and user when required cookie exists and is valid", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: ACCESS_TOKEN,
      roles: ["user"],
    });

    const result = await ensureCookies(
      {
        path: "/users/me",
        cookies: { access: "valid.jwt.token" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      token: ACCESS_TOKEN,
      roles: ["user"],
    });
  });

  // Nobody is signed in, which is 401. The request itself is perfectly well
  // formed, so 400 both misreported it and buried real 400s in adopter logs.
  it("answers 401 when required cookie missing and no refresh cookie", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      {
        path: "/users/me",
        cookies: {},
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("error");
    expect(result.status).toBe(401);
    expect(result.errorCode).toBe('Missing required cookie "access"');
  });

  it("answers 401 for a pre-auth route reached with no cookies", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      { path: "/webAuthn/login/start", cookies: {} },
      BASE_OPTS,
    );

    expect(result.status).toBe(401);
  });

  // The neighbouring signed-out branches already answered 401. This pins that
  // all three now agree, so the status no longer depends on which way the
  // session happened to be absent.
  it("answers 401 when the refresh cookie is present but refreshing fails", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    refreshAccessTokenMock.mockResolvedValue(null);

    const result = await ensureCookies(
      { path: "/users/me", cookies: { refresh: "refresh.jwt" } },
      BASE_OPTS,
    );

    expect(result.status).toBe(401);
  });

  it("refreshes session when required cookie missing but refresh cookie exists", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifySignedAuthResponseMock.mockResolvedValue({
      typ: "access",
      sub: "user-123",
      sid: "session-123",
    });
    refreshAccessTokenMock.mockResolvedValue({
      sub: "user-123",
      token: "new-access",
      refreshToken: "new-refresh",
      roles: ["user"],
      email: "test@example.com",
      phone: "+14155552671",
      organizationId: "org-123",
      ttl: 300,
      refreshTtl: 3600,
    });

    const result = await ensureCookies(
      {
        path: "/users/me",
        cookies: { refresh: "refresh.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user?.sub).toBe("user-123");
    expect(result.user?.sessionId).toBe("session-123");
    expect(result.user?.token).toBe("new-access");

    expect(result.setCookies).toHaveLength(2);

    const [accessCookie, refreshCookie] = result.setCookies;
    expect(accessCookie.name).toBe("access");
    expect(accessCookie.value).toEqual({
      sub: "user-123",
      sessionId: "session-123",
      token: "new-access",
      roles: ["user"],
      email: "test@example.com",
      phone: "+14155552671",
      organizationId: "org-123",
    });
    expect(refreshCookie.name).toBe("refresh");
  });

  // fells-code/seamless-auth-server#154: a refresh only mints an access token, so
  // using it here spent the refresh token and stored an access token under the
  // pre-auth cookie, which the auth API then refused as the wrong token type.
  it.each([
    ["/webAuthn/login/start", "preauth"],
    ["/webAuthn/login/finish", "preauth"],
    ["/otp/verify-login-email-otp", "preauth"],
    ["/otp/verify-email-otp", "registration"],
  ])(
    "answers 401 without refreshing when %s is missing its %s cookie",
    async (path, cookieName) => {
      const { ensureCookies } = await import("../dist/ensureCookies.js");

      const result = await ensureCookies(
        { path, cookies: { refresh: "refresh.jwt" } },
        BASE_OPTS,
      );

      expect(result.type).toBe("error");
      expect(result.status).toBe(401);
      expect(result.errorCode).toBe(`Missing required cookie "${cookieName}"`);
      expect(result.setCookies).toBeUndefined();
      expect(result.clearCookies).toBeUndefined();
      expect(refreshAccessTokenMock).not.toHaveBeenCalled();
    },
  );

  // Every adapter cookie is signed with the same secret, so a pre-auth cookie
  // copied into the access slot verifies. Its token type gives it away.
  it.each([
    ["an ephemeral token", `e30.${Buffer.from(JSON.stringify({ typ: "ephemeral" })).toString("base64url")}.sig`],
    ["a token with no type", `e30.${Buffer.from("{}").toString("base64url")}.sig`],
    ["an opaque string", "access-token"],
  ])("refuses an access cookie holding %s", async (_label, token) => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({ sub: "user-123", token });

    const result = await ensureCookies(
      { path: "/users/me", cookies: { access: "signed.cookie.jwt" } },
      BASE_OPTS,
    );

    expect(result).toEqual({
      type: "error",
      status: 401,
      errorCode: "Invalid or expired access cookie",
      clearCookies: ["access"],
    });
    expect(refreshAccessTokenMock).not.toHaveBeenCalled();
  });

  it("still accepts an ephemeral token in the pre-auth cookie", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");
    const token = `e30.${Buffer.from(JSON.stringify({ typ: "ephemeral" })).toString("base64url")}.sig`;

    verifyCookieJwtMock.mockReturnValue({ sub: "user-123", token });

    const result = await ensureCookies(
      { path: "/webAuthn/login/start", cookies: { preauth: "signed.cookie.jwt" } },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user.token).toBe(token);
  });

  it("refreshes old access cookies that do not contain a stored auth token", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      sessionId: "session-123",
      roles: ["user"],
    });
    verifySignedAuthResponseMock.mockResolvedValue({
      typ: "access",
      sub: "user-123",
      sid: "session-456",
    });
    refreshAccessTokenMock.mockResolvedValue({
      sub: "user-123",
      token: "new-access",
      refreshToken: "new-refresh",
      roles: ["user"],
      email: "test@example.com",
      phone: "+14155552671",
      organizationId: null,
      ttl: 300,
      refreshTtl: 3600,
    });

    const result = await ensureCookies(
      {
        path: "/internal/auth-events/summary",
        cookies: { access: "old.access.jwt", refresh: "refresh.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      sessionId: "session-456",
      token: "new-access",
      roles: ["user"],
      refreshed: true,
    });
  });

  describe("verifying the refreshed access token", () => {
    const REFRESHED = {
      sub: "user-123",
      token: "new-access",
      refreshToken: "new-refresh",
      roles: ["admin"],
      email: "test@example.com",
      phone: null,
      ttl: 300,
      refreshTtl: 3600,
    };

    async function silentRefresh(opts = BASE_OPTS) {
      const { ensureCookies } = await import("../dist/ensureCookies.js");
      refreshAccessTokenMock.mockResolvedValue(REFRESHED);

      return ensureCookies(
        { path: "/users/me", cookies: { refresh: "refresh.jwt" } },
        opts,
      );
    }

    // The access cookie is signed with the adopter's own secret and its roles
    // are trusted on every later request, so an unverified refresh response
    // would become a trusted session.
    it("issues no cookie when the token fails JWKS verification", async () => {
      verifySignedAuthResponseMock.mockResolvedValue(null);

      const result = await silentRefresh();

      // Not a refusal from the auth API, so the session cookies stay.
      expect(result.type).toBe("error");
      expect(result.status).toBe(502);
      expect(result.errorCode).toBe("upstream_unavailable");
      expect(result.setCookies).toBeUndefined();
      expect(result.user).toBeUndefined();
      expect(result.clearCookies).toBeUndefined();
    });

    it("issues no cookie when the token names a different subject than the body", async () => {
      verifySignedAuthResponseMock.mockResolvedValue({ typ: "access", sub: "someone-else" });

      const result = await silentRefresh();

      expect(result.status).toBe(502);
      expect(result.setCookies).toBeUndefined();
      expect(result.clearCookies).toBeUndefined();
    });

    it("verifies against the access token audience, not the service token's", async () => {
      verifySignedAuthResponseMock.mockResolvedValue({ typ: "access", sub: "user-123" });

      await silentRefresh({
        ...BASE_OPTS,
        issuer: "seamless-portal-api",
        audience: "seamless-auth",
        accessTokenAudience: "https://app.example.com",
      });

      expect(verifySignedAuthResponseMock).toHaveBeenCalledWith(
        "new-access",
        "https://auth.example.com",
        "https://app.example.com",
        undefined,
      );
    });

    it("defaults the access token audience to the auth server URL", async () => {
      verifySignedAuthResponseMock.mockResolvedValue({ typ: "access", sub: "user-123" });

      await silentRefresh({ ...BASE_OPTS, audience: "seamless-auth" });

      expect(verifySignedAuthResponseMock).toHaveBeenCalledWith(
        "new-access",
        "https://auth.example.com",
        "https://auth.example.com",
        undefined,
      );
    });

    it("verifies against the configured auth server issuer", async () => {
      verifySignedAuthResponseMock.mockResolvedValue({ typ: "access", sub: "user-123" });

      await silentRefresh({
        ...BASE_OPTS,
        authServerUrl: "http://localhost:5312",
        authServerIssuer: "http://auth:5312",
        accessTokenAudience: "http://auth:5312",
      });

      expect(verifySignedAuthResponseMock).toHaveBeenCalledWith(
        "new-access",
        "http://localhost:5312",
        "http://auth:5312",
        "http://auth:5312",
      );
    });

    it("takes the session id from the signed token rather than the body", async () => {
      verifySignedAuthResponseMock.mockResolvedValue({
        typ: "access",
        sub: "user-123",
        sid: "signed-session",
      });
      refreshAccessTokenMock.mockResolvedValue({
        ...REFRESHED,
        sessionId: "body-session",
      });
      const { ensureCookies } = await import("../dist/ensureCookies.js");

      const result = await ensureCookies(
        { path: "/users/me", cookies: { refresh: "refresh.jwt" } },
        BASE_OPTS,
      );

      expect(result.user?.sessionId).toBe("signed-session");
      expect(result.setCookies[0].value.sessionId).toBe("signed-session");
    });
  });

  it("returns error and clears cookies when refresh fails", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    refreshAccessTokenMock.mockResolvedValue(null);

    const result = await ensureCookies(
      {
        path: "/users/me",
        cookies: { refresh: "bad.refresh.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("error");
    expect(result.status).toBe(401);
    expect(result.clearCookies).toEqual(["access", "registration", "refresh"]);
  });

  it("returns error when cookie exists but JWT is invalid", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue(null);

    const result = await ensureCookies(
      {
        path: "/users/me",
        cookies: { access: "invalid.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("error");
    expect(result.status).toBe(401);
  });

  it.each([
    ["DELETE", "/logout"],
    ["DELETE", "/logout/all"],
    [undefined, "/LOGOUT/"],
  ])("lets %s %s through with an invalid access cookie", async (method, path) => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue(null);

    const result = await ensureCookies(
      { method, path, cookies: { access: "invalid.jwt" } },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
  });

  it("lets logout through after a failed refresh, keeping the clears", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    refreshAccessTokenMock.mockResolvedValue(null);

    const result = await ensureCookies(
      { method: "DELETE", path: "/logout", cookies: { refresh: "bad.refresh.jwt" } },
      BASE_OPTS,
    );

    expect(result).toEqual({
      type: "ok",
      clearCookies: ["access", "registration", "refresh"],
    });
  });

  it.each([
    ["an outage", { type: "unavailable" }, 502],
    ["rate limiting", { type: "answered", status: 429, body: { error: "rate_limited" } }, 429],
  ])("keeps the error and the cookies when logout's refresh fails on %s", async (_name, outcome, status) => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    refreshAccessTokenMock.mockResolvedValue({ outcome });

    const result = await ensureCookies(
      { method: "DELETE", path: "/logout/all", cookies: { refresh: "refresh.jwt" } },
      BASE_OPTS,
    );

    expect(result.type).toBe("error");
    expect(result.status).toBe(status);
    expect(result.clearCookies).toBeUndefined();
  });

  it("still refuses an invalid access cookie on a logout path for another method", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue(null);

    const result = await ensureCookies(
      { method: "POST", path: "/logout", cookies: { access: "invalid.jwt" } },
      BASE_OPTS,
    );

    expect(result.type).toBe("error");
  });

  it("requires the pre-auth cookie for magic-link continuation routes", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: "ephemeral-token",
      roles: ["user"],
    });

    const result = await ensureCookies(
      {
        path: "/magic-link",
        cookies: { preauth: "valid.preauth.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      token: "ephemeral-token",
      roles: ["user"],
    });
  });

  it("does not gate magic-link verify when no cookies are present (#60)", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      {
        path: "/magic-link/verify/token-abc",
        cookies: {},
      },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
    expect(verifyCookieJwtMock).not.toHaveBeenCalled();
    expect(refreshAccessTokenMock).not.toHaveBeenCalled();
  });

  it("does not gate the magic-link confirm step without a manifest", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      {
        path: "/magic-link/verify/token-abc/confirm",
        method: "POST",
        cookies: {},
      },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
    expect(verifyCookieJwtMock).not.toHaveBeenCalled();
  });

  it("does not gate magic-link verify even with a stale pre-auth cookie (#60)", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue(null);

    const result = await ensureCookies(
      {
        path: "/magic-link/verify/token-abc",
        cookies: { preauth: "stale.preauth.jwt" },
      },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
    expect(verifyCookieJwtMock).not.toHaveBeenCalled();
  });

  it("requires the pre-auth cookie for login OTP routes", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: "ephemeral-token",
      roles: ["user"],
    });

    const result = await ensureCookies(
      {
        path: "/otp/generate-login-email-otp",
        cookies: { preauth: "valid.preauth.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      token: "ephemeral-token",
      roles: ["user"],
    });
  });

  it("requires the access cookie for step-up routes", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: ACCESS_TOKEN,
      sessionId: "session-123",
      roles: ["user"],
    });

    const result = await ensureCookies(
      {
        path: "/step-up/webauthn/start",
        cookies: { access: "valid.access.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      sessionId: "session-123",
      token: ACCESS_TOKEN,
      roles: ["user"],
    });
  });

  it("requires the access cookie for auth event summary metrics", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "admin-123",
      token: ACCESS_TOKEN,
      sessionId: "session-123",
      roles: ["admin"],
    });

    const result = await ensureCookies(
      {
        path: "/internal/auth-events/summary",
        cookies: { access: "valid.access.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "admin-123",
      sessionId: "session-123",
      token: ACCESS_TOKEN,
      roles: ["admin"],
    });
  });

  it("requires the access cookie for TOTP routes", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: ACCESS_TOKEN,
      sessionId: "session-123",
      roles: ["user"],
    });

    for (const path of [
      "/totp/status",
      "/totp/enroll/start",
      "/totp/enroll/verify",
      "/totp/disable",
      "/totp/verify-mfa",
    ]) {
      const result = await ensureCookies(
        { path, cookies: { access: "valid.access.jwt" } },
        BASE_OPTS,
      );

      expect(result.type).toBe("ok");
      expect(result.user?.token).toBe(ACCESS_TOKEN);
    }
  });

  it("matches cookie requirements case-insensitively", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: "ephemeral-token",
      roles: ["user"],
    });

    // A client may send "/webauthn/..." even though the requirement is keyed
    // "/webAuthn/..."; the pre-auth cookie requirement must still apply.
    const result = await ensureCookies(
      {
        path: "/webauthn/login/finish",
        cookies: { preauth: "valid.preauth.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user?.token).toBe("ephemeral-token");
  });

  it("requires the access cookie for organization routes", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    verifyCookieJwtMock.mockReturnValue({
      sub: "user-123",
      token: ACCESS_TOKEN,
      sessionId: "session-123",
      roles: ["user"],
    });

    const result = await ensureCookies(
      {
        path: "/organizations/org-123/members",
        cookies: { access: "valid.access.jwt" },
      },
      BASE_OPTS,
    );

    expect(result.type).toBe("ok");
    expect(result.user).toEqual({
      sub: "user-123",
      sessionId: "session-123",
      token: ACCESS_TOKEN,
      roles: ["user"],
    });
  });
});

describe("ensureCookies with a manifest", () => {
  const manifest = {
    schemaVersion: 1,
    apiVersion: "1.0.0",
    session: {},
    routes: [
      { method: "POST", path: "/totp/verify-login", credential: "preAuth" },
      { method: "POST", path: "/registration/phone", credential: "access" },
      { method: "GET", path: "/oauth/providers", credential: "none" },
      { method: "POST", path: "/refresh", credential: "refresh" },
      { method: "GET", path: "/magic-link/verify/{token}", credential: "none" },
      { method: "POST", path: "/magic-link/verify/{token}/confirm", credential: "none" },
    ],
  };

  beforeEach(() => {
    verifyCookieJwtMock.mockReset();
    refreshAccessTokenMock.mockReset();
    verifySignedAuthResponseMock.mockReset();
  });

  it("loads the cookie the manifest names for a route the table does not list", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");
    verifyCookieJwtMock.mockReturnValue({ sub: "user-1", token: "pre-auth" });

    const result = await ensureCookies(
      {
        path: "/totp/verify-login",
        method: "POST",
        manifest,
        cookies: { preauth: "signed" },
      },
      BASE_OPTS,
    );

    expect(verifyCookieJwtMock).toHaveBeenCalledWith("signed", BASE_OPTS.cookieSecret);
    expect(result).toMatchObject({ type: "ok", user: { sub: "user-1", token: "pre-auth" } });
  });

  it("answers 401 when the manifest's cookie is missing", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      { path: "/totp/verify-login", method: "POST", manifest, cookies: {} },
      BASE_OPTS,
    );

    expect(result).toMatchObject({ type: "error", status: 401 });
  });

  it("refreshes a missing access cookie for an access route", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");
    verifySignedAuthResponseMock.mockResolvedValue({ typ: "access", sub: "user-1", sid: "s-1" });
    refreshAccessTokenMock.mockResolvedValue({
      sub: "user-1",
      token: "new-access",
      refreshToken: "new-refresh",
      ttl: 300,
      refreshTtl: 3600,
    });

    const result = await ensureCookies(
      {
        path: "/registration/phone",
        method: "POST",
        manifest,
        cookies: { refresh: "refresh-cookie" },
      },
      BASE_OPTS,
    );

    expect(refreshAccessTokenMock).toHaveBeenCalled();
    expect(result).toMatchObject({ type: "ok", user: { token: "new-access" } });
  });

  it.each([
    ["GET", "/oauth/providers"],
    ["POST", "/refresh"],
    ["GET", "/magic-link/verify/token-abc"],
    ["POST", "/magic-link/verify/token-abc/confirm"],
  ])("requires nothing for %s %s", async (method, path) => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      { path, method, manifest, cookies: {} },
      BASE_OPTS,
    );

    expect(result).toEqual({ type: "ok" });
  });

  it("falls back to the table for a route the manifest does not list", async () => {
    const { ensureCookies } = await import("../dist/ensureCookies.js");

    const result = await ensureCookies(
      { path: "/users/me", method: "GET", manifest, cookies: {} },
      BASE_OPTS,
    );

    expect(result).toMatchObject({ type: "error", status: 401 });
  });
});
