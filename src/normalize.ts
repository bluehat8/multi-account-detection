// Normalizers: turn raw identity values into a canonical form before hashing,
// so trivial variations (case, dots, +tags, dashes, IPv6 rotation) still match.

/** gmail ignores dots; almost every provider ignores "+tag". */
export function normalizeEmail(raw: string): string {
  const s = raw.trim().toLowerCase();
  const at = s.lastIndexOf("@");
  if (at <= 0) return s;
  let local = s.slice(0, at);
  let domain = s.slice(at + 1);
  if (domain === "googlemail.com") domain = "gmail.com";
  local = local.split("+")[0];
  if (domain === "gmail.com") local = local.replace(/\./g, "");
  return `${local}@${domain}`;
}

/**
 * Canonical "+<digits>" phone. Numbers without "+"/"00" get defaultCountryCode.
 * shortcut: no per-country length validation; use libphonenumber-js if the project already has it.
 */
export function normalizePhone(raw: string, defaultCountryCode: string): string {
  const trimmed = raw.trim();
  let digits = trimmed.replace(/\D/g, "");
  if (!digits) return "";
  if (trimmed.startsWith("+")) return `+${digits}`;
  if (digits.startsWith("00")) return `+${digits.slice(2)}`;
  digits = digits.replace(/^0+/, ""); // trunk prefix
  const cc = defaultCountryCode.replace(/\D/g, "");
  const alreadyHasCc = digits.startsWith(cc) && digits.length >= cc.length + 8;
  return alreadyHasCc ? `+${digits}` : `+${cc}${digits}`;
}

/** ID documents (cédula, DNI, passport): uppercase, no spaces/dashes/dots. */
export function normalizeDocument(raw: string): string {
  return raw.toUpperCase().replace(/[\s.\-_/]/g, "");
}

/** Billing identity: accent-free lowercase name + postal code. */
export function normalizeBilling(name: string, postalCode = ""): string {
  const n = name
    .normalize("NFD")
    .replace(/\p{Diacritic}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9 ]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return `${n}|${postalCode.replace(/\s/g, "").toUpperCase()}`;
}

/** IPv4 as is; IPv6 reduced to its /64 (one home/phone rotates inside it). */
export function normalizeIp(raw: string): string {
  let ip = raw.trim().toLowerCase();
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return mapped[1];
  if (!ip.includes(":")) return ip;
  ip = ip.split("%")[0];
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = ip.includes("::") && tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  return groups.slice(0, 4).map((g) => parseInt(g || "0", 16).toString(16)).join(":") + "::/64";
}
