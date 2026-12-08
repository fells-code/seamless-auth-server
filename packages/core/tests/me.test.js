import { jest } from "@jest/globals";

const authFetchMock = jest.fn();

jest.unstable_mockModule("../dist/authFetch.js", () => ({
  authFetch: authFetchMock,
}));

describe("meHandler", () => {
  beforeEach(() => authFetchMock.mockReset());

  it("returns user and clears pre-auth cookie", async () => {
    const { meHandler } = await import("../dist/handlers/me.js");

    authFetchMock.mockResolvedValue({
      json: async () => ({ user: { id: "123" }, credentials: [] }),
    });

    const result = await meHandler({
      authServerUrl: "http://auth",
      preAuthCookieName: "pre-auth",
    });

    expect(result.status).toBe(200);
    expect(result.clearCookies).toContain("pre-auth");
  });

  it.each([429, 500, 502, 503])(
    "passes an upstream %i through instead of signing the user out",
    async (status) => {
      const { meHandler } = await import("../dist/handlers/me.js");
      authFetchMock.mockResolvedValue({
        status,
        ok: false,
        json: async () => ({ error: "upstream_unavailable" }),
      });

      const result = await meHandler({
        authServerUrl: "http://auth",
        preAuthCookieName: "pre-auth",
      });

      expect(result.status).toBe(status);
      expect(result.errorBody).toEqual({ error: "upstream_unavailable" });
    },
  );

  it("still answers 401 when the auth API does not know the session", async () => {
    const { meHandler } = await import("../dist/handlers/me.js");
    authFetchMock.mockResolvedValue({
      status: 401,
      ok: false,
      json: async () => ({ error: "unauthorized" }),
    });

    const result = await meHandler({
      authServerUrl: "http://auth",
      preAuthCookieName: "pre-auth",
    });

    expect(result).toMatchObject({ status: 401, errorCode: "unauthenticated" });
  });
});
