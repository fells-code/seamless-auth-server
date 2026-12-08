import { Request, Response, NextFunction } from "express";
import {
  type AdapterManifestSource,
  ensureCookies,
  type EnsureCookiesOptions,
  EnsureCookiesResult,
  failureBody,
  refreshAfterRecoveryEnrollment,
} from "@seamless-auth/core";

import {
  buildForwardedClientIp,
  ClientIpResolver,
} from "../internal/buildForwardedClientIp.js";
import { buildForwardedUserAgent } from "../internal/buildForwardedUserAgent.js";
import { assertAdapterConfig } from "../internal/validateSecrets.js";
import { applyCookies, type CookieSameSite } from "@seamless-auth/core";
import { expressResponseAdapter } from "../internal/respond.js";
import { transportOf } from "../internal/transport.js";
import type { RequestWithRecoveryRefresh } from "../internal/recoveryRefresh.js";

export interface EnsureCookiesMiddlewareOptions {
  authServerUrl: string;
  cookieDomain?: string;
  cookieSecure?: boolean;
  cookieSameSite?: CookieSameSite;

  accessCookieName: string;
  registrationCookieName: string;
  refreshCookieName: string;
  preAuthCookieName: string;
  cookieSecret: string;
  serviceSecret: string;
  issuer: string;
  audience: string;
  /**
   * Audience of the user access tokens the auth API issues, which a silently
   * refreshed token is verified against. Defaults to `authServerUrl`.
   */
  accessTokenAudience?: string;
  /**
   * Expected `iss` on a silently refreshed access token, when the auth server
   * signs under a different issuer from `authServerUrl`. Defaults to
   * `authServerUrl`.
   */
  authServerIssuer?: string;
  keyId: string;
  resolveClientIp?: ClientIpResolver;
  /** Supplies each route's credential. Without it only the built-in table applies. */
  manifestSource?: AdapterManifestSource;
}

const NO_STORE_HEADERS = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

export function createEnsureCookiesMiddleware(
  opts: EnsureCookiesMiddlewareOptions,
) {
  assertAdapterConfig(opts);

  return async function ensureCookiesMiddleware(
    req: Request,
    res: Response,
    next: NextFunction,
  ) {
    // A bearer client holds its own tokens and refreshes through /refresh, so
    // there is no cookie here to load or rotate.
    if (transportOf(req) === "bearer") {
      next();
      return;
    }

    const ensureOptions: EnsureCookiesOptions = {
      authServerUrl: opts.authServerUrl,
      cookieDomain: opts.cookieDomain,
      accessCookieName: opts.accessCookieName,
      registrationCookieName: opts.registrationCookieName,
      refreshCookieName: opts.refreshCookieName,
      preAuthCookieName: opts.preAuthCookieName,
      cookieSecret: opts.cookieSecret,
      serviceSecret: opts.serviceSecret,
      issuer: opts.issuer,
      audience: opts.audience,
      accessTokenAudience: opts.accessTokenAudience,
      authServerIssuer: opts.authServerIssuer,
      keyId: opts.keyId,
      forwardedClientIp: buildForwardedClientIp(req, opts.resolveClientIp),
      forwardedUserAgent: buildForwardedUserAgent(req),
    };

    const result = await ensureCookies(
      {
        path: req.path,
        cookies: req.cookies ?? {},
        method: req.method,
        manifest: await opts.manifestSource?.get(),
      },
      ensureOptions,
    );

    applyMiddlewareResult(res, req, result, opts);
    if (result.type === "error") return;

    (req as RequestWithRecoveryRefresh).seamlessRecoveryRefresh = (status) =>
      refreshAfterRecoveryEnrollment(
        {
          method: req.method,
          path: req.path,
          status,
          accessToken: result.user?.token,
          queuedCookies: result.setCookies,
          refreshCookie: req.cookies?.[opts.refreshCookieName],
        },
        ensureOptions,
      );
    next();
  };
}

function applyMiddlewareResult(
  res: Response,
  req: any,
  result: EnsureCookiesResult,
  opts: EnsureCookiesMiddlewareOptions,
) {
  applyCookies(result, expressResponseAdapter(res), opts);

  if (result.user) {
    req.cookiePayload = result.user;
  }

  if (result.type === "error") {
    // Can carry the Set-Cookie headers above, so it is no-store like every
    // response applyResult writes.
    res
      .status(result.status ?? 401)
      .set(NO_STORE_HEADERS)
      .json(failureBody(result));
  }
}
