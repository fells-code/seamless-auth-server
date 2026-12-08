import { jest } from "@jest/globals";
import express from "express";
import jwt from "jsonwebtoken";
import request from "supertest";

const { default: createSeamlessAuthServer } = await import("../dist/index.js");

// Unsigned: the adapter only reads the inner token's type, the auth API verifies it.
const ACCESS_TOKEN = `e30.${Buffer.from(JSON.stringify({ typ: "access" })).toString("base64url")}.sig`;

function createResponse(status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
  };
}

function createAccessCookie(subject = "user-123") {
  const token = jwt.sign(
    {
      sub: subject,
      roles: ["user"],
      sessionId: "session-123",
      token: ACCESS_TOKEN,
    },
    "cookie-secret-cookie-secret-cookie-secret",
    {
      algorithm: "HS256",
      expiresIn: "300s",
    },
  );

  return `seamless-access=${token}`;
}

function createPreAuthCookie(subject = "user-123") {
  const token = jwt.sign(
    { sub: subject, token: "ephemeral-token" },
    "cookie-secret-cookie-secret-cookie-secret",
    { algorithm: "HS256", expiresIn: "300s" },
  );

  return `seamless-ephemeral=${token}`;
}

function createApp(overrides = {}) {
  const app = express();

  app.use(
    "/auth",
    createSeamlessAuthServer({
      ...overrides,
      fetchManifest: false,
      authServerUrl: "https://auth.example.com",
      cookieSecret: "cookie-secret-cookie-secret-cookie-secret",
      serviceSecret: "service-secret-service-secret-service-secret",
      audience: "https://auth.example.com",
      jwksKid: "test-main",
    }),
  );

  return app;
}

describe("logout routes", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    global.fetch = jest.fn().mockResolvedValue(createResponse());
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  it("logs out the current session with DELETE /logout", async () => {
    const res = await request(createApp())
      .delete("/auth/logout")
      .set("Cookie", createAccessCookie());

    expect(res.status).toBe(204);
    expect(global.fetch).toHaveBeenCalledWith(
      "https://auth.example.com/logout",
      expect.objectContaining({
        method: "DELETE",
        headers: expect.objectContaining({
          Authorization: `Bearer ${ACCESS_TOKEN}`,
          "x-seamless-service-token": expect.not.stringContaining(ACCESS_TOKEN),
        }),
      }),
    );
  });

  it.each([
    ["a tampered access cookie", "seamless-access=not-a-signed-cookie"],
    ["no cookie at all", undefined],
  ])("clears every auth cookie with %s, calling nothing upstream", async (_name, cookie) => {
    let req = request(
      createApp({ preAuthCookieName: "seamless-preauth" }),
    ).delete("/auth/logout");
    if (cookie) req = req.set("Cookie", cookie);
    const res = await req;

    expect(res.status).toBe(204);
    expect(global.fetch).not.toHaveBeenCalled();
    const cleared = (res.headers["set-cookie"] ?? []).map((header) =>
      header.slice(0, header.indexOf("=")),
    );
    expect(cleared.sort()).toEqual(
      [
        "seamless-access",
        "seamless-ephemeral",
        "seamless-preauth",
        "seamless-refresh",
      ].sort(),
    );
  });

  it("no longer exposes GET /logout", async () => {
    const res = await request(createApp())
      .get("/auth/logout")
      .set("Cookie", createAccessCookie());

    expect([404, 405]).toContain(res.status);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  // Carries the pre-auth cookie on purpose: without it the cookie middleware
  // answers 400 before routing, which would pass whether or not the route exists.
  it("no longer exposes GET /magic-link", async () => {
    const res = await request(createApp())
      .get("/auth/magic-link")
      .set("Cookie", createPreAuthCookie());

    expect([404, 405]).toContain(res.status);
    expect(global.fetch).not.toHaveBeenCalled();
  });

  it("still serves the magic-link request over POST", async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ message: "sent" }),
    });

    const res = await request(createApp())
      .post("/auth/magic-link")
      .set("Content-Type", "application/json")
      .set("Cookie", createPreAuthCookie());

    expect(res.status).toBe(200);
    expect(global.fetch).toHaveBeenCalledWith(
      "https://auth.example.com/magic-link",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("logs out all sessions with DELETE /logout/all", async () => {
    const res = await request(createApp())
      .delete("/auth/logout/all")
      .set("Cookie", createAccessCookie());

    expect(res.status).toBe(204);
    expect(global.fetch).toHaveBeenCalledWith(
      "https://auth.example.com/logout/all",
      expect.objectContaining({
        method: "DELETE",
      }),
    );
  });
});
