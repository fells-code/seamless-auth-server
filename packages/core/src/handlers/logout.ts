import { authFetch } from "../authFetch.js";

export interface LogoutOptions {
  authServerUrl: string;
  accessCookieName: string;
  registrationCookieName: string;
  refreshCookieName: string;
  /** Cleared too. Optional so existing callers keep compiling. */
  preAuthCookieName?: string;
  authorization?: string;
  serviceAuthorization?: string;
  forwardedClientIp?: string;
  forwardedUserAgent?: string;
  scope?: LogoutScope;
}

export interface LogoutResult {
  status: number;
  clearCookies: string[];
}

export type LogoutScope = "current_session" | "all_sessions";

function getLogoutPath(scope: LogoutScope) {
  return scope === "all_sessions" ? "/logout/all" : "/logout";
}

export async function logoutHandler(
  opts: LogoutOptions,
): Promise<LogoutResult> {
  // Every name the adapter may have set, so nothing outlives a logout. The
  // pre-auth and registration names can be the same cookie.
  const clearCookies = [
    ...new Set(
      [
        opts.accessCookieName,
        opts.registrationCookieName,
        opts.refreshCookieName,
        opts.preAuthCookieName,
      ].filter((name): name is string => Boolean(name)),
    ),
  ];

  // No access token reached the handler (no cookie, or one that failed
  // verification), so there is no session this request can revoke. Clearing is
  // all that is left to do.
  if (!opts.authorization) {
    return { status: 204, clearCookies };
  }

  const scope = opts.scope ?? "all_sessions";
  const upstream = await authFetch(
    `${opts.authServerUrl}${getLogoutPath(scope)}`,
    {
      method: "DELETE",
      authorization: opts.authorization,
      serviceAuthorization: opts.serviceAuthorization,
      forwardedClientIp: opts.forwardedClientIp,
      forwardedUserAgent: opts.forwardedUserAgent,
    },
  );

  return {
    status: upstream.ok ? 204 : upstream.status,
    clearCookies,
  };
}

export function logoutCurrentSessionHandler(
  opts: Omit<LogoutOptions, "scope">,
) {
  return logoutHandler({ ...opts, scope: "current_session" });
}

export function logoutAllSessionsHandler(opts: Omit<LogoutOptions, "scope">) {
  return logoutHandler({ ...opts, scope: "all_sessions" });
}
