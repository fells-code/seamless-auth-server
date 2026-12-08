import type { FastifyReply, FastifyRequest } from "fastify";
import {
  type AdapterManifestSource,
  applyCookies,
  assertSecrets,
  ensureCookies,
  type EnsureCookiesOptions,
  failureBody,
  refreshAfterRecoveryEnrollment,
  SERVICE_TOKEN_AUDIENCE,
  SERVICE_TOKEN_ISSUER,
} from "@seamless-auth/core";

import { buildForwardedClientIp } from "../internal/buildForwardedClientIp.js";
import { buildForwardedUserAgent } from "../internal/buildForwardedUserAgent.js";
import { fastifyResponseAdapter } from "../internal/respond.js";
import { transportOf } from "../internal/transport.js";
import type { ResolvedOptions } from "../options.js";

/**
 * Verifies the session cookies on every request into the plugin, refreshing them
 * when the access cookie has expired but the refresh cookie is still good.
 *
 * Runs as `onRequest` so a refused request never reaches a route, and so the
 * refreshed payload is on the request before any handler reads it.
 */
/**
 * `ensureCookies` matches the request path against its own route table, and
 * those entries are mount-relative. Express hands a mounted router a `req.path`
 * that already has the mount point stripped; Fastify's `req.url` keeps the
 * prefix, so it has to come off here or nothing matches and every route silently
 * loses its cookie payload.
 */
export function mountRelativePath(url: string, prefix: string): string {
  const path = url.split("?")[0];

  if (!prefix || prefix === "/") {
    return path;
  }

  return path.startsWith(prefix) ? path.slice(prefix.length) || "/" : path;
}

export function createEnsureCookiesHook(
  opts: ResolvedOptions,
  prefix: string,
  manifestSource?: AdapterManifestSource,
) {
  assertSecrets(opts);

  return async function ensureCookiesHook(
    req: FastifyRequest,
    reply: FastifyReply,
  ) {
    // A bearer client holds its own tokens and refreshes through /refresh, so
    // there is no cookie here to load or rotate.
    if (transportOf(req) === "bearer") {
      return;
    }

    const path = mountRelativePath(req.url, prefix);
    const ensureOptions: EnsureCookiesOptions = {
      authServerUrl: opts.authServerUrl,
      cookieDomain: opts.cookieDomain,
      accessCookieName: opts.accessCookieName,
      registrationCookieName: opts.registrationCookieName,
      refreshCookieName: opts.refreshCookieName,
      preAuthCookieName: opts.preAuthCookieName,
      cookieSecret: opts.cookieSecret,
      serviceSecret: opts.serviceSecret,
      // The silent-refresh path mints an M2M service token, which the auth API
      // validates against a fixed issuer and audience rather than the
      // adopter-configured one.
      issuer: SERVICE_TOKEN_ISSUER,
      audience: SERVICE_TOKEN_AUDIENCE,
      accessTokenAudience: opts.audience,
      authServerIssuer: opts.authServerIssuer,
      keyId: opts.jwksKid,
      forwardedClientIp: buildForwardedClientIp(req, opts.resolveClientIp),
      forwardedUserAgent: buildForwardedUserAgent(req),
    };

    const result = await ensureCookies(
      {
        path,
        cookies: req.cookies ?? {},
        method: req.method,
        manifest: await manifestSource?.get(),
      },
      ensureOptions,
    );

    applyCookies(result, fastifyResponseAdapter(reply), opts);

    if (result.user) {
      req.cookiePayload = result.user;
    }

    if (result.type === "error") {
      // Can carry the Set-Cookie headers above, so it is no-store like every
      // response applyResult writes.
      return reply
        .status(result.status ?? 401)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .send(failureBody(result));
    }

    // Fastify keeps one Set-Cookie per name, so the rotated cookies replace the
    // ones the silent refresh above wrote.
    req.seamlessRecoveryRefresh = (status) =>
      refreshAfterRecoveryEnrollment(
        {
          method: req.method,
          path,
          status,
          accessToken: result.user?.token,
          queuedCookies: result.setCookies,
          refreshCookie: req.cookies?.[opts.refreshCookieName],
        },
        ensureOptions,
      );
  };
}
