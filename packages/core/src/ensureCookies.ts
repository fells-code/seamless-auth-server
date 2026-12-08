import { holdsAccessToken } from "./guards.js";
import { verifyCookieJwt } from "./verifyCookieJwt.js";
import type { ResultFailure } from "./result.js";
import { refreshCookieSession } from "./refreshAccessToken.js";
import { UPSTREAM_UNAVAILABLE_ERROR_CODE } from "./authFetch.js";
import { readPassthroughFailure } from "./upstreamError.js";
import { assertSecrets } from "./validateSecrets.js";
import {
  type AdapterManifest,
  matchManifestRoute,
} from "./manifest/adapterManifest.js";
import type { AuthServerIssuerOption } from "./authServerIssuer.js";
import {
  issueSessionCookies,
  type UpstreamSessionResponse,
} from "./upstreamSession.js";

export interface EnsureCookiesInput {
  path: string;
  cookies: Record<string, string | undefined>;
  /** With `manifest`, the route's credential comes from the manifest. */
  method?: string;
  manifest?: AdapterManifest;
}

export interface CookiePayload {
  sub: string;
  sessionId?: string;
  token?: string;
  refreshToken?: string;
  roles?: string[];
  email?: string;
  phone?: string | null;
  organizationId?: string | null;
}

export interface CookieInstruction {
  name: string;
  value: CookiePayload;
  ttl: number;
  domain?: string;
}

export interface EnsureCookiesResult extends ResultFailure {
  type: "ok" | "error";
  status?: number;
  user?: {
    sub: string;
    sessionId?: string;
    token?: string;
    roles?: string[];
    /** Set when this request's access session came from a silent refresh. */
    refreshed?: boolean;
  };
  setCookies?: CookieInstruction[];
  clearCookies?: string[];
}

export interface EnsureCookiesOptions extends AuthServerIssuerOption {
  authServerUrl: string;
  cookieDomain?: string;
  accessCookieName: string;
  registrationCookieName: string;
  refreshCookieName: string;
  preAuthCookieName: string;
  cookieSecret: string;
  serviceSecret: string;
  /** Issuer of the service token the silent refresh sends upstream. */
  issuer: string;
  /** Audience of the service token the silent refresh sends upstream. */
  audience: string;
  /**
   * Audience the auth API signs user access tokens for: the adopter's
   * configured `audience`, not the service token's. A refreshed access token is
   * verified against it before any cookie is issued. Defaults to
   * `authServerUrl`, the usual setup.
   */
  accessTokenAudience?: string;
  keyId: string;
  forwardedClientIp?: string;
  forwardedUserAgent?: string;
}

const COOKIE_REQUIREMENTS: Record<
  string,
  { name: keyof EnsureCookiesOptions; required: boolean }
> = {
  "/webAuthn/login/finish": { name: "preAuthCookieName", required: true },
  "/webAuthn/login/start": { name: "preAuthCookieName", required: true },
  // Enrollment takes the access cookie, not the registration one. The auth
  // API refuses an ephemeral token here: it mints one for an account that
  // already exists from an email address alone, so accepting it let anyone
  // who knew an address enroll a credential and take the account over.
  // Signup reaches this point holding a session already, because verifying
  // the email OTP issues one.
  "/webAuthn/register/start": {
    name: "accessCookieName",
    required: true,
  },
  "/webAuthn/register/finish": {
    name: "accessCookieName",
    required: true,
  },
  "/otp/verify-email-otp": {
    name: "registrationCookieName",
    required: true,
  },
  "/otp/verify-phone-otp": {
    name: "registrationCookieName",
    required: true,
  },
  "/otp/generate-email-otp": {
    name: "registrationCookieName",
    required: true,
  },
  "/otp/generate-phone-otp": {
    name: "registrationCookieName",
    required: true,
  },
  "/otp/verify-login-email-otp": {
    name: "preAuthCookieName",
    required: true,
  },
  "/otp/verify-login-phone-otp": {
    name: "preAuthCookieName",
    required: true,
  },
  "/otp/generate-login-email-otp": {
    name: "preAuthCookieName",
    required: true,
  },
  "/otp/generate-login-phone-otp": {
    name: "preAuthCookieName",
    required: true,
  },
  // The token in "/magic-link/verify/:token" is itself the credential, so a
  // link opened on a different device (no pre-auth or refresh cookie) must not
  // be gated. This entry must precede "/magic-link" so the prefix-match find()
  // below selects it first.
  "/magic-link/verify": {
    name: "preAuthCookieName",
    required: false,
  },
  // Must precede "/magic-link" for the same prefix-match reason; otherwise this
  // entry is shadowed and would silently stop applying if its config diverged.
  "/magic-link/check": {
    name: "preAuthCookieName",
    required: true,
  },
  "/magic-link": {
    name: "preAuthCookieName",
    required: true,
  },
  "/logout/all": { name: "accessCookieName", required: true },
  "/logout": { name: "accessCookieName", required: true },
  "/users/me": { name: "accessCookieName", required: true },
  "/users/update": { name: "accessCookieName", required: true },
  "/users/delete": { name: "accessCookieName", required: true },
  "/users/credentials": { name: "accessCookieName", required: true },
  "/sessions": { name: "accessCookieName", required: true },
  "/organizations": { name: "accessCookieName", required: true },
  "/step-up/status": { name: "accessCookieName", required: true },
  "/step-up/webauthn/start": { name: "accessCookieName", required: true },
  "/step-up/webauthn/finish": { name: "accessCookieName", required: true },
  "/totp/status": { name: "accessCookieName", required: true },
  "/totp/enroll/start": { name: "accessCookieName", required: true },
  "/totp/enroll/verify": { name: "accessCookieName", required: true },
  "/totp/disable": { name: "accessCookieName", required: true },
  "/totp/verify-mfa": { name: "accessCookieName", required: true },
  "/internal/metrics/dashboard": { name: "accessCookieName", required: true },
  "/internal/metrics/funnel": { name: "accessCookieName", required: true },
  "/internal/metrics/sign-ins": { name: "accessCookieName", required: true },
  "/internal/auth-events/summary": {
    name: "accessCookieName",
    required: true,
  },
  "/internal/auth-events/timeseries": {
    name: "accessCookieName",
    required: true,
  },

  "/internal/auth-events/grouped": { name: "accessCookieName", required: true },
  "/internal/auth-events/login-stats": {
    name: "accessCookieName",
    required: true,
  },

  "/internal/security/anomalies": { name: "accessCookieName", required: true },

  "/admin/user": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/credential-count": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/sessions": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/auth-events": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/organizations": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/review-accounts": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/reports": {
    name: "accessCookieName",
    required: true,
  },
  "/admin/enrollment": {
    name: "accessCookieName",
    required: true,
  },

  "/system-config/admin": {
    name: "accessCookieName",
    required: true,
  },

  // Prefix match covers both the collection and the id-scoped provider routes.
  "/system-config/oauth-providers": {
    name: "accessCookieName",
    required: true,
  },

  "/system-config/roles": {
    name: "accessCookieName",
    required: true,
  },
};

const MANIFEST_CREDENTIAL_COOKIES = {
  preAuth: "preAuthCookieName",
  registration: "registrationCookieName",
  access: "accessCookieName",
} as const;

/**
 * Which cookie a request needs, if any.
 *
 * The manifest wins for any route it lists. The table remains for requests the
 * manifest cannot place, such as one made without a method or a manifest.
 */
function cookieRequirement(
  input: EnsureCookiesInput,
): { name: keyof EnsureCookiesOptions; required: boolean } | undefined {
  if (input.manifest && input.method) {
    const match = matchManifestRoute(input.manifest, input.method, input.path);

    if (match) {
      const { credential } = match.route;

      return credential === "none" || credential === "refresh"
        ? undefined
        : { name: MANIFEST_CREDENTIAL_COOKIES[credential], required: true };
    }
  }

  // Match case-insensitively: Express route matching is case-insensitive by
  // default, so a client may send a path whose casing differs from the mounted
  // route (e.g. "/webauthn/..." vs "/webAuthn/..."). A case-sensitive miss here
  // would silently skip cookie loading and break the request downstream, so the
  // comparison is normalized to lower case on both sides.
  const requestPath = input.path.toLowerCase();
  const match = Object.entries(COOKIE_REQUIREMENTS).find(([path]) =>
    requestPath.startsWith(path.toLowerCase()),
  );

  return match?.[1];
}

async function refreshRequiredCookie(
  cookieName: string,
  refreshCookie: string | undefined,
  opts: EnsureCookiesOptions,
): Promise<EnsureCookiesResult | null> {
  if (!refreshCookie) {
    return null;
  }

  const outcome = await refreshCookieSession(refreshCookie, {
    authServerUrl: opts.authServerUrl,
    cookieSecret: opts.cookieSecret,
    serviceSecret: opts.serviceSecret,
    issuer: opts.issuer,
    audience: opts.audience,
    keyId: opts.keyId,
    forwardedClientIp: opts.forwardedClientIp,
    forwardedUserAgent: opts.forwardedUserAgent,
  });

  if (outcome.type === "rejected") {
    return {
      type: "error",
      status: 401,
      errorCode: "Refresh failed",
      clearCookies: [
        cookieName,
        opts.registrationCookieName,
        opts.refreshCookieName,
      ],
    };
  }

  // The token may still be good, or rotated with the answer lost, so the
  // cookies stay for the next attempt.
  if (outcome.type === "answered") {
    return {
      type: "error",
      status: outcome.status,
      ...readPassthroughFailure(outcome.body),
    };
  }

  const unavailable: EnsureCookiesResult = {
    type: "error",
    status: 502,
    errorCode: UPSTREAM_UNAVAILABLE_ERROR_CODE,
  };

  if (outcome.type === "unavailable") {
    return unavailable;
  }

  // The cookie signs whatever goes into it with the adopter's own secret, and
  // every later request trusts its roles without asking the auth API again. So
  // the refreshed token is held to the same JWKS check as every other flow that
  // issues a session, or a forged refresh response would become a trusted
  // cookie.
  let setCookies: CookieInstruction[];
  try {
    setCookies = await issueSessionCookies(
      outcome.session as UpstreamSessionResponse,
      {
        authServerUrl: opts.authServerUrl,
        audience: opts.accessTokenAudience || opts.authServerUrl,
        authServerIssuer: opts.authServerIssuer,
        accessCookieName: cookieName,
        refreshCookieName: opts.refreshCookieName,
        cookieDomain: opts.cookieDomain,
      },
    );
  } catch {
    return unavailable;
  }

  const access = setCookies[0].value;

  return {
    type: "ok",
    user: {
      sub: access.sub,
      ...(access.sessionId === undefined
        ? {}
        : { sessionId: access.sessionId }),
      token: access.token,
      roles: access.roles,
      refreshed: true,
    },
    setCookies,
  };
}

const LOGOUT_PATHS = new Set(["/logout", "/logout/all"]);

function isLogout(input: EnsureCookiesInput): boolean {
  if (input.method && input.method.toUpperCase() !== "DELETE") return false;

  const path = input.path.split("?")[0].toLowerCase().replace(/\/+$/, "");
  return LOGOUT_PATHS.has(path);
}

export async function ensureCookies(
  input: EnsureCookiesInput,
  opts: EnsureCookiesOptions,
): Promise<EnsureCookiesResult> {
  const result = await loadCookies(input, opts);

  // Logout must reach its handler, which clears the cookies, when the session is
  // definitely gone: a missing or invalid access cookie, or a refresh the auth
  // API rejected (all 401). Refusing it would leave the browser holding the very
  // cookies the user asked to drop; the handler then has no token to revoke and
  // only clears. A refresh that failed because the API was down or rate limited
  // is not exempt: the session may still be live, so the error stands and the
  // cookies stay for a retry that can revoke it.
  if (result.type === "error" && result.status === 401 && isLogout(input)) {
    return result.clearCookies
      ? { type: "ok", clearCookies: result.clearCookies }
      : { type: "ok" };
  }

  return result;
}

async function loadCookies(
  input: EnsureCookiesInput,
  opts: EnsureCookiesOptions,
): Promise<EnsureCookiesResult> {
  // The adapter refused a placeholder at startup, where it knows whether it
  // runs in local mode; these options do not say.
  assertSecrets(opts, { allowPlaceholder: true });

  const requirement = cookieRequirement(input);

  if (!requirement) {
    return { type: "ok" };
  }

  const { name, required } = requirement;

  // A not-required entry marks a route that is explicitly ungated: it must pass
  // through regardless of which cookies are (or are not) present, so a stale or
  // absent cookie never blocks it.
  if (!required) {
    return { type: "ok" };
  }

  const cookieName = opts[name];

  if (!cookieName) {
    return {
      type: "error",
      status: 400,
      errorCode: "Missing required cookie",
    };
  }
  const cookieValue = input.cookies[cookieName];
  const refreshCookie = input.cookies[opts.refreshCookieName];

  if (required && !cookieValue) {
    // A refresh only ever yields an access token, so only the access cookie can be
    // restored from it. For a pre-auth or registration route it would spend the
    // refresh token and store an access token under that route's cookie, which the
    // auth API then refuses as the wrong token type. Nothing the adapter holds can
    // produce the token those routes need, so the answer is 401.
    const refreshed =
      cookieName === opts.accessCookieName
        ? await refreshRequiredCookie(cookieName, refreshCookie, opts)
        : undefined;

    // 401, not 400: the request is well formed, there is simply nobody signed
    // in. Answering 400 made every signed-out page view look like a malformed
    // request in the adopter's logs, and left consumers unable to tell "sign in
    // again" from "that request was not understood".
    if (!refreshed) {
      return {
        type: "error",
        status: 401,
        errorCode: `Missing required cookie "${cookieName}"`,
      };
    }

    return refreshed;
  }

  if (cookieValue) {
    const payload = verifyCookieJwt(cookieValue, opts.cookieSecret);
    if (!payload) {
      return {
        type: "error",
        status: 401,
        errorCode: `Invalid or expired ${cookieName} cookie`,
      };
    }

    // Every adapter cookie is signed with the same secret, so the signature
    // does not tell a pre-auth cookie from a session. The token type does.
    const token =
      typeof payload.token === "string" &&
      (cookieName !== opts.accessCookieName || holdsAccessToken(payload.token))
        ? payload.token
        : undefined;

    if (required && !token && cookieName === opts.accessCookieName) {
      const refreshed = await refreshRequiredCookie(
        cookieName,
        refreshCookie,
        opts,
      );

      if (refreshed) {
        return refreshed;
      }
    }

    if (required && !token) {
      return {
        type: "error",
        status: 401,
        errorCode: `Invalid or expired ${cookieName} cookie`,
        clearCookies: [cookieName],
      };
    }

    return {
      type: "ok",
      user: {
        sub: payload.sub as string,
        ...(typeof payload.sessionId === "string"
          ? { sessionId: payload.sessionId }
          : {}),
        ...(token === undefined ? {} : { token }),
        roles: payload.roles as string[] | undefined,
      },
    };
  }

  return { type: "ok" };
}
