import { Request, Response, NextFunction } from "express";
import {
  assertAuthServerConfig,
  assertSecretStrength,
  authenticateRequest,
  checkOrigin,
  getSeamlessLogger,
} from "@seamless-auth/core";

export interface RequireAuthOptions {
  cookieName?: string;
  cookieSecret: string;
  /**
   * The auth API whose JWKS the guard verifies access tokens against: the one
   * inside the session cookie, and one sent as `Authorization: Bearer`, which is
   * how a native client with no cookie jar authenticates. Required, so a cookie
   * signed with a leaked `cookieSecret` cannot carry an identity, roles or
   * permissions of its own.
   */
  authServerUrl: string;
  /**
   * Expected `aud` on the access token. The auth API sets it to its ISSUER, so
   * this is `authServerUrl`, or `authServerIssuer` when that is set. Required.
   */
  audience: string;
  /**
   * Expected `iss` on a bearer access token. Defaults to `authServerUrl`. Set
   * it when this server reaches the auth server at a different URL from the
   * one the auth server advertises as its issuer, for example a host-run app
   * against the Docker stack. The auth API sets `aud` to its ISSUER too, so
   * pass the same value as `audience`.
   */
  authServerIssuer?: string;
  /**
   * Accept a recovery session (`recovery: true` on the access token), which can only
   * enroll a new passkey or authenticator app. Off by default, so such a session gets
   * 403 `enrollment_required`; turn it on only for routes that drive that enrollment.
   */
  allowRecoverySession?: boolean;
  /**
   * `Origin` allowlist for a state-changing request on a cookie session that is
   * `same-site` or carries no `Sec-Fetch-Site`, as on the auth router. Pass the
   * same list. Set, even to `[]`, it is enforced; left out, such a request
   * must name an `Origin` whose host is the request's `Host`. A `cross-site`
   * one or a literal `null` `Origin` is refused either way.
   */
  allowedOrigins?: string[];
}

/**
 * Express middleware that enforces authentication using an already-issued
 * Seamless Auth session: the signed access cookie, or a bearer access token from
 * the auth API. Either way the access token is verified against the auth API's
 * JWKS, and the session's roles, permissions and organization come from it.
 *
 * Attaches the decoded session to `req.user` and responds 401 when the
 * credential is missing or invalid. A cookie takes precedence when present.
 *
 * This guard does NOT attempt token refresh. Silent refresh is handled upstream
 * by the ensureCookies() middleware mounted on the `/auth` router; a bearer
 * client refreshes through `POST /auth/refresh` itself.
 *
 * ### Example
 * ```ts
 * const guard = requireAuth({
 *   cookieSecret: process.env.COOKIE_SECRET!,
 *   authServerUrl: process.env.AUTH_SERVER_URL!,
 *   audience: process.env.AUTH_SERVER_URL!,
 * });
 *
 * app.get("/api/me", guard, (req, res) => {
 *   res.json({ user: req.user });
 * });
 * ```
 *
 * @param opts - `cookieSecret` (required, must match createSeamlessAuthServer),
 *   `cookieName` (defaults to `"seamless-access"`), `authServerUrl` and
 *   `audience` (required, to verify access tokens against the auth API's JWKS),
 *   and `authServerIssuer` when the auth server signs under a different issuer.
 *
 * @returns An Express middleware function that enforces authentication.
 */
export function requireAuth(opts: RequireAuthOptions) {
  const {
    cookieName = "seamless-access",
    cookieSecret,
    authServerUrl,
    audience,
    authServerIssuer,
    allowRecoverySession,
    allowedOrigins,
  } = opts;

  // Eagerly, so a weak secret fails at setup rather than on the first request.
  // A guard has no local-mode setting, so only the adapter refuses a placeholder.
  assertSecretStrength("requireAuth: cookieSecret", cookieSecret, {
    allowPlaceholder: true,
  });

  if (!authServerUrl || !audience) {
    throw new Error(
      "requireAuth: authServerUrl and audience are required to verify access tokens",
    );
  }

  assertAuthServerConfig({ authServerUrl, audience });

  const bearer = { authServerUrl, audience, authServerIssuer };

  const hint =
    "Ensure you are using `cookieParser` in your express server, or that the client sends an `Authorization: Bearer` access token";

  return async function (req: Request, res: Response, next: NextFunction) {
    const token = req.cookies?.[cookieName];

    // A cookie rides a forged request on its own; a bearer token never does.
    if (token) {
      const blocked = checkOrigin({
        method: req.method,
        secFetchSite: firstHeader(req.headers["sec-fetch-site"]),
        origin: firstHeader(req.headers.origin),
        host: req.host,
        allowedOrigins,
      });

      if (blocked) {
        res.status(blocked.status).json({ error: blocked.errorCode });
        return;
      }
    }

    const { user, rejection } = await authenticateRequest({
      token,
      cookieSecret,
      authorization: req.headers.authorization,
      bearer,
      allowRecoverySession,
    });

    if (rejection) {
      if (rejection.warn) {
        getSeamlessLogger().warn(
          `[SEAMLESS-AUTH-EXPRESS] - (requireAuth) - ${rejection.warn} ${hint}`,
        );
      }

      res.status(rejection.status).json({ error: rejection.errorCode });
      return;
    }

    req.user = user;
    next();
  };
}

function firstHeader(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}
