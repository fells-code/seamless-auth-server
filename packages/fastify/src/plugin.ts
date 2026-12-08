import cookie from "@fastify/cookie";
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from "fastify";
import {
  type AdapterManifestSource,
  applyExternalDelivery,
  assertAdapterConfig,
  createAdapterManifestSource,
  DEV_JWKS_KID,
  handleManifestRoute,
  matchManifestRoute,
  redactSensitiveText,
  getSeamlessLogger,
} from "@seamless-auth/core";

import { createEnsureCookiesHook, mountRelativePath } from "./hooks/ensureCookies.js";
import { createOriginGuardHook } from "./hooks/originGuard.js";
import {
  buildInternalServiceAuthorization,
  buildProxyServiceAuthorization,
} from "./internal/buildAuthorization.js";
import { buildForwardedClientIp } from "./internal/buildForwardedClientIp.js";
import { buildForwardedUserAgent } from "./internal/buildForwardedUserAgent.js";
import { respond } from "./internal/respond.js";
import { transportOf } from "./internal/transport.js";
import type { ResolvedOptions, SeamlessAuthServerOptions } from "./options.js";
import { registerAuthRoutes } from "./routes/authRoutes.js";
import { registerAdminRoutes } from "./routes/adminRoutes.js";
import { withRecoveryRefresh } from "./internal/recoveryRefresh.js";

function warnOnDevJwksKid(jwksKid: string | undefined): void {
  if (!jwksKid || jwksKid === DEV_JWKS_KID) {
    const state = jwksKid
      ? `is "${DEV_JWKS_KID}"`
      : `is not set and defaults to "${DEV_JWKS_KID}"`;
    getSeamlessLogger().warn(
      `[SEAMLESS-AUTH-FASTIFY] - jwksKid ${state}, a placeholder. It is the kid header on the HS256 service tokens this adapter signs with serviceSecret; set it to name that key explicitly.`,
    );
  }
}

function resolveOptions(opts: SeamlessAuthServerOptions): ResolvedOptions {
  return {
    ...opts,
    jwksKid: opts.jwksKid ?? DEV_JWKS_KID,
    cookieDomain: opts.cookieDomain ?? "",
    accessCookieName: opts.accessCookieName ?? "seamless-access",
    registrationCookieName: opts.registrationCookieName ?? "seamless-ephemeral",
    refreshCookieName: opts.refreshCookieName ?? "seamless-refresh",
    // Shares the registration cookie default on purpose: registration and login
    // initiation never hold an ephemeral cookie at the same time.
    preAuthCookieName: opts.preAuthCookieName ?? "seamless-ephemeral",
  };
}

/**
 * Fastify plugin that serves the Seamless Auth routes and manages the session
 * cookies they depend on.
 *
 * Register it under a prefix. Fastify's encapsulation keeps the cookie and
 * origin hooks scoped to these routes, so nothing else in the application is
 * affected.
 *
 * ### Example
 * ```ts
 * await app.register(seamlessAuth, {
 *   prefix: "/auth",
 *   authServerUrl: "https://identifier.seamlessauth.com",
 *   cookieSecret: process.env.COOKIE_SECRET!,
 *   serviceSecret: process.env.SERVICE_SECRET!,
 *   audience: "https://identifier.seamlessauth.com",
 *   jwksKid: "2024-09-main",
 * });
 * ```
 */
export const seamlessAuth: FastifyPluginAsync<
  SeamlessAuthServerOptions
> = async (fastify, opts) => {
  assertAdapterConfig(opts);
  warnOnDevJwksKid(opts.jwksKid);

  const resolved = resolveOptions(opts);
  const manifestSource = createAdapterManifestSource({
    authServerUrl: resolved.authServerUrl,
    fetchManifest: resolved.fetchManifest,
  });

  await fastify.register(cookie);

  // A body-less POST declares JSON so the browser preflights it, which
  // express.json() reads as no body. Fastify's own parser refuses an empty one.
  // This plugin is encapsulated, so the adopter's other routes keep the default.
  const parseJson = fastify.getDefaultJsonParser(
    fastify.initialConfig.onProtoPoisoning ?? "error",
    fastify.initialConfig.onConstructorPoisoning ?? "error",
  );
  fastify.removeContentTypeParser("application/json");
  fastify.addContentTypeParser(
    "application/json",
    { parseAs: "string" },
    (request, body, done) => {
      const text = body.toString();
      if (text === "") {
        done(null, undefined);
        return;
      }
      parseJson(request, text, done);
    },
  );

  // Ordering matches the Express adapter: a blocked cross-site request must
  // never trigger a token refresh or reach a handler.
  fastify.addHook(
    "onRequest",
    createOriginGuardHook(resolved, fastify.prefix),
  );
  fastify.addHook(
    "onRequest",
    createEnsureCookiesHook(resolved, fastify.prefix, manifestSource),
  );

  registerAuthRoutes(fastify, resolved);
  registerAdminRoutes(fastify, resolved);
  registerManifestRoutes(fastify, resolved, manifestSource);

  fastify.setErrorHandler((error, request, reply) => {
    const status = clientErrorStatus(error);

    if (status !== null) {
      reply.status(status).send({ error: "bad_request" });
      return;
    }

    request.log.error(
      redactSensitiveText(String((error as Error)?.stack ?? error)),
    );
    reply.status(500).send({ error: "internal_error" });
  });
};

function clientErrorStatus(err: unknown): number | null {
  const candidate = err as { status?: unknown; statusCode?: unknown } | null;
  const status =
    typeof candidate?.status === "number"
      ? candidate.status
      : typeof candidate?.statusCode === "number"
        ? candidate.statusCode
        : null;

  return status !== null && status >= 400 && status < 500 ? status : null;
}

/**
 * Serves every manifest route the routes above do not. Fastify prefers a static
 * route over a wildcard, so a route with a handler of its own always wins. Only
 * the methods the manifest uses are claimed, leaving `OPTIONS` to whatever CORS
 * handling the application registers.
 */
function registerManifestRoutes(
  fastify: FastifyInstance,
  opts: ResolvedOptions,
  manifestSource: AdapterManifestSource,
): void {
  fastify.route({
    method: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    url: "/*",
    handler: async (req: FastifyRequest, reply: FastifyReply) => {
      const match = matchManifestRoute(
        await manifestSource.get(),
        req.method,
        mountRelativePath(req.url, fastify.prefix),
      );

      if (!match) {
        return reply.status(404).send({ error: "not_found" });
      }

      const result = await handleManifestRoute(
        {
          ...match,
          transport: transportOf(req),
          query: req.query as Record<string, unknown>,
          body: req.body,
          authorization: req.headers.authorization,
          cookiePayload: req.cookiePayload,
          cookies: req.cookies ?? {},
          forwardedClientIp: buildForwardedClientIp(req, opts.resolveClientIp),
          forwardedUserAgent: buildForwardedUserAgent(req),
        },
        {
          ...opts,
          serviceAuthorization: buildProxyServiceAuthorization(opts),
          deliveryAuthorization: opts.messaging
            ? buildInternalServiceAuthorization(opts)
            : undefined,
        },
      );

      respond(reply, await withRecoveryRefresh(req, result), opts);
      // Returned so Fastify waits for a streamed download rather than finishing the
      // reply when this handler resolves.
      return reply;
    },
  });
}

export { applyExternalDelivery, buildInternalServiceAuthorization };
export default seamlessAuth;
