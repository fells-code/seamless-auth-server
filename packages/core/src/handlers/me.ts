import { authFetch } from "../authFetch.js";
import type { ResultFailure } from "../result.js";
import { readPassthroughFailure } from "../upstreamError.js";

export interface MeOptions {
  authServerUrl: string;
  preAuthCookieName: string;
  authorization?: string;
  serviceAuthorization?: string;
  forwardedClientIp?: string;
  forwardedUserAgent?: string;
}

export interface MeResult extends ResultFailure {
  status: number;
  body?: {
    user: unknown;
    credentials?: unknown;
  };
  clearCookies?: string[];
}

export async function meHandler(opts: MeOptions): Promise<MeResult> {
  const up = await authFetch(`${opts.authServerUrl}/users/me`, {
    method: "GET",
    authorization: opts.authorization,
    serviceAuthorization: opts.serviceAuthorization,
    forwardedClientIp: opts.forwardedClientIp,
    forwardedUserAgent: opts.forwardedUserAgent,
  });

  const data = await up.json();
  const clearCookies = [opts.preAuthCookieName];

  // Rate limiting or an outage says nothing about the session. Turning either
  // into a 401 made clients sign the user out whenever the API was unavailable.
  if (up.status === 429 || up.status >= 500) {
    return {
      status: up.status,
      ...readPassthroughFailure(data),
      clearCookies,
    };
  }

  if (!data?.user) {
    return {
      status: 401,
      errorCode: "unauthenticated",
      clearCookies,
    };
  }

  return {
    status: 200,
    body: {
      user: data.user,
      credentials: data.credentials,
    },
    clearCookies,
  };
}
