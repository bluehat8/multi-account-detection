// Identity + request signals: OAuth subject, client IP, device id header.
import type { SignalInput } from "../src/signals.ts";

/**
 * Stable OAuth subject. GitHub: numeric `id` (logins can be renamed). Google/OIDC: `sub`.
 * Never use the username or the email as the identity key.
 * The email is added only when the provider says it is verified.
 */
export function oauthSignals(
  provider: string,
  profile: { id?: string | number; sub?: string; email?: string; email_verified?: boolean; verified?: boolean },
): Pick<SignalInput, "oauth" | "email"> {
  const id = profile.sub ?? profile.id;
  if (id === undefined || id === null || String(id).trim() === "") {
    throw new Error(`${provider} profile has no stable id`);
  }
  const verified = profile.email_verified ?? profile.verified ?? false;
  return { oauth: { provider, id }, email: verified ? profile.email ?? null : null };
}

export type ProxyTrust = "none" | "cloudflare" | "x-forwarded-for";

/**
 * Client IP. Only trust a forwarding header when the app really sits behind that proxy;
 * otherwise any client can spoof it.
 */
export function clientIp(
  headers: Record<string, string | string[] | undefined>,
  remoteAddress: string | undefined,
  trust: ProxyTrust,
): string | null {
  const h = (name: string) => {
    const v = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(v) ? v[0] : v;
  };
  if (trust === "cloudflare") return h("cf-connecting-ip") ?? remoteAddress ?? null;
  if (trust === "x-forwarded-for") {
    // Right-most = appended by your proxy; left entries are client-controlled.
    // shortcut: assumes exactly one trusted proxy; with N proxies take the N-th from the right.
    const last = h("x-forwarded-for")?.split(",").at(-1)?.trim();
    return last || remoteAddress || null;
  }
  return remoteAddress ?? null;
}

/** Header the client sends (see device-id.client.ts). Validated again in buildSignals. */
export function deviceIdFromHeaders(headers: Record<string, string | string[] | undefined>): string | null {
  const v = headers["x-device-id"];
  return (Array.isArray(v) ? v[0] : v) ?? null;
}
