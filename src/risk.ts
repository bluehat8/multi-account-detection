// Account risk flags from the public lists. Flags never link accounts; they only stop
// shared infrastructure from counting as a link and can send benefit claims to review.
import { isIP } from "node:net";

export type IpKind = "tor" | "vpn" | "datacenter";
export type RiskFlag = "disposable_email" | "tor_ip" | "vpn_ip" | "datacenter_ip";

/** Flags that send a free-benefit claim to review. VPN/datacenter are left out: iCloud Private Relay, corporate VPNs. */
export const DEFAULT_REVIEW_FLAGS: RiskFlag[] = ["disposable_email", "tor_ip"];

export interface RiskLists {
  ipKind(ip: string): Promise<IpKind | null>; // most specific: tor > vpn > datacenter
  isDisposableDomain(domain: string): Promise<boolean>; // also matches subdomains of a listed domain
}

/** Never flagged as disposable, whatever a list says: one bad upstream entry must not flag millions of users. */
export const NEVER_DISPOSABLE = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
  "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net",
  "gmx.de", "web.de", "mail.com", "zoho.com", "yandex.com", "yandex.ru", "mail.ru", "qq.com", "163.com",
  "fastmail.com", "tutanota.com", "tuta.io", "outlook.es", "hotmail.es", "yahoo.es", "live.com.mx",
  "hotmail.com.mx", "yahoo.com.mx", "outlook.com.br", "hotmail.com.br", "yahoo.com.br", "uol.com.br",
]);

/** "a.b.mailinator.com" → ["a.b.mailinator.com", "b.mailinator.com", "mailinator.com"] */
export function domainSuffixes(domain: string): string[] {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".");
  const out: string[] = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join("."));
  return out;
}

/**
 * Classify signup/login inputs. Store `flags` with store.addFlags and pass `linkIp` (null for Tor/VPN/datacenter:
 * thousands of strangers share those) to buildSignals instead of the raw IP.
 */
export async function assessSignup(
  lists: RiskLists,
  input: { email?: string | null; ip?: string | null },
): Promise<{ flags: RiskFlag[]; linkIp: string | null }> {
  const flags: RiskFlag[] = [];
  const ip = input.ip?.trim() ?? "";
  let linkIp: string | null = isIP(ip) ? ip : null; // garbage from headers never reaches the DB cast
  if (linkIp) {
    const kind = await lists.ipKind(linkIp);
    if (kind) {
      flags.push(`${kind}_ip`);
      linkIp = null;
    }
  }
  const domain = input.email?.trim().toLowerCase().split("@")[1];
  if (domain && !NEVER_DISPOSABLE.has(domain) && (await lists.isDisposableDomain(domain))) flags.push("disposable_email");
  return { flags, linkIp };
}
