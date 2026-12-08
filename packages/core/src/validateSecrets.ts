import { getSeamlessLogger } from "./logger.js";

export const MIN_SECRET_LENGTH = 32;

/**
 * Example values that have shipped in starters and docs. Each is long enough to
 * pass the length check, so a deployment that kept one would otherwise boot.
 */
export const KNOWN_PLACEHOLDER_SECRETS: readonly string[] = [
  "dev-only-cookie-signing-key-replace-me",
  "GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV",
];

export interface SecretStrengthOptions {
  /**
   * Accept a known placeholder value. Only the adapter's insecure local mode
   * (`cookieSecure: false`) sets this.
   */
  allowPlaceholder?: boolean;
}

export function isPlaceholderSecret(value: string): boolean {
  return (
    KNOWN_PLACEHOLDER_SECRETS.includes(value) ||
    value.toLowerCase().includes("replace-me")
  );
}

export function assertSecretStrength(
  name: string,
  value: unknown,
  options: SecretStrengthOptions = {},
): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Missing ${name}`);
  }

  if (value.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `${name} must be at least ${MIN_SECRET_LENGTH} characters. A short secret can be brute forced offline, letting an attacker forge cookie sessions and service tokens. Generate one with: openssl rand -base64 48`,
    );
  }

  if (!options.allowPlaceholder && isPlaceholderSecret(value)) {
    throw new Error(
      `${name} is a published placeholder value. Anyone who has read the example can forge cookie sessions and service tokens with it. Generate one with: openssl rand -base64 48 (a placeholder is accepted only with cookieSecure: false, for local HTTP development)`,
    );
  }
}

function isProduction(): boolean {
  return (
    typeof process !== "undefined" && process.env?.NODE_ENV === "production"
  );
}

/**
 * Checks both adapter secrets. A placeholder is refused unless the adapter runs
 * in its insecure local mode, `cookieSecure: false`, or `options` allows it.
 *
 * The insecure mode itself is refused when `NODE_ENV` is `production`: it
 * drops the `Secure` attribute and unlocks placeholder secrets, neither of which
 * belongs in a deployment.
 */
export function assertSecrets(
  opts: {
    cookieSecret: unknown;
    serviceSecret: unknown;
    cookieSecure?: boolean;
  },
  options: SecretStrengthOptions = {},
): void {
  if (opts.cookieSecure === false && isProduction()) {
    throw new Error(
      "cookieSecure: false is refused when NODE_ENV is production. It sends session cookies without the Secure attribute and accepts placeholder secrets; it is for local HTTP development only.",
    );
  }

  const strength = {
    allowPlaceholder: options.allowPlaceholder || opts.cookieSecure === false,
  };

  assertSecretStrength("cookieSecret", opts.cookieSecret, strength);
  assertSecretStrength("serviceSecret", opts.serviceSecret, strength);
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

// Literal names only. A `*.localhost` name is resolved by the system resolver,
// which on many hosts sends it to DNS rather than pinning it to loopback.
function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname);
}

/**
 * Checks the auth server settings an adapter cannot run safely without.
 *
 * `authServerUrl` carries the service tokens, the JWKS and the adapter manifest,
 * so it must be https. Plain http is accepted for a loopback host, and for any
 * other host only outside production, with a warning, for a local stack that
 * reaches the API by its container name.
 *
 * `audience` must be set: jose skips the `aud` check for an empty expected
 * value, which would accept a token minted for any audience.
 */
export function assertAuthServerConfig(opts: {
  authServerUrl: unknown;
  audience: unknown;
}): void {
  if (typeof opts.authServerUrl !== "string" || !opts.authServerUrl) {
    throw new Error("Missing authServerUrl");
  }

  let url: URL;
  try {
    url = new URL(opts.authServerUrl);
  } catch {
    throw new Error("authServerUrl is not a valid URL");
  }

  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("authServerUrl must be an https URL");
  }

  if (url.protocol === "http:" && !isLoopbackHost(url.hostname)) {
    if (isProduction()) {
      throw new Error(
        "authServerUrl must be https when NODE_ENV is production. Service tokens, the JWKS and the adapter manifest travel over it, and plain http lets anyone on the path read or replace them.",
      );
    }
    getSeamlessLogger().warn(
      "[SeamlessAuth] authServerUrl uses plain http. This is accepted only outside production; use https in any deployment.",
    );
  }

  if (typeof opts.audience !== "string" || !opts.audience.trim()) {
    throw new Error(
      "Missing audience. Set it to the auth server's ISSUER (usually authServerUrl); an empty audience would accept tokens minted for any audience.",
    );
  }
}

/**
 * Runs every startup check an adapter needs: the secrets, the insecure mode
 * guard, and the auth server settings.
 */
export function assertAdapterConfig(opts: {
  authServerUrl: unknown;
  audience: unknown;
  cookieSecret: unknown;
  serviceSecret: unknown;
  cookieSecure?: boolean;
}): void {
  assertSecrets(opts);
  assertAuthServerConfig(opts);
}
