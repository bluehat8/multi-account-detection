// Turn raw request/payment/auth data into hashed signals. Raw values never leave this file.
import { createHmac } from "node:crypto";
import { emailStem, normalizeBilling, normalizeDocument, normalizeEmail, normalizeIp, normalizePhone } from "./normalize.ts";

export type SignalKind =
  | "card" // payment provider card fingerprint (Stripe card.fingerprint)
  | "card_partial" // BIN + last4 + expiry, for providers without a fingerprint
  | "oauth" // provider:stable-user-id
  | "document" // national ID / passport
  | "phone"
  | "email"
  | "email_stem" // near-duplicate email blocking key (derived from email)
  | "device" // first-party device id
  | "billing" // billing name + postal code
  | "ip";

export interface Signal {
  kind: SignalKind;
  valueHash: string;
}

// email, phone and document must be VERIFIED (confirmed email, OTP, KYC). Unverified values let an
// attacker plant a victim's identifiers and get the real person denied a benefit.
export interface SignalInput {
  email?: string | null;
  phone?: string | null;
  defaultCountryCode?: string; // e.g. "505", "52", "1"; required when phone is given without "+"
  document?: string | null;
  oauth?: { provider: string; id: string | number } | null;
  cardFingerprint?: string | null;
  cardPartial?: { bin: string; last4: string; expMonth: number; expYear: number } | null;
  billing?: { name: string; postalCode?: string } | null;
  deviceId?: string | null;
  ip?: string | null;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function hashSignal(secret: string, kind: SignalKind, normalized: string): Signal {
  if (!secret || secret.length < 32) throw new Error("SIGNALS_SECRET must be at least 32 characters");
  return { kind, valueHash: createHmac("sha256", secret).update(`${kind}:${normalized}`).digest("hex") };
}

/** Builds every signal it can from the input; empty or malformed values are skipped. */
export function buildSignals(secret: string, input: SignalInput): Signal[] {
  const out: Signal[] = [];
  const add = (kind: SignalKind, value: string | null | undefined) => {
    if (value) out.push(hashSignal(secret, kind, value));
  };

  if (input.email) {
    add("email", normalizeEmail(input.email));
    add("email_stem", emailStem(input.email));
  }
  if (input.phone) {
    if (!input.phone.trim().startsWith("+") && !input.defaultCountryCode) {
      throw new Error("defaultCountryCode is required for phones without a country code");
    }
    add("phone", normalizePhone(input.phone, input.defaultCountryCode ?? ""));
  }
  if (input.document) add("document", normalizeDocument(input.document));
  if (input.oauth && String(input.oauth.id).trim()) {
    add("oauth", `${input.oauth.provider.toLowerCase()}:${String(input.oauth.id).trim()}`);
  }
  if (input.cardFingerprint) add("card", input.cardFingerprint.trim());
  if (input.cardPartial) {
    const c = input.cardPartial;
    const yy = String(c.expYear).slice(-2);
    add("card_partial", `${c.bin.slice(0, 6)}|${c.last4}|${String(c.expMonth).padStart(2, "0")}/${yy}`);
  }
  if (input.billing?.name) add("billing", normalizeBilling(input.billing.name, input.billing.postalCode));
  // Client-supplied: accept only the format we issue (see integrations/device-id.client.ts).
  if (input.deviceId && UUID.test(input.deviceId)) add("device", input.deviceId.toLowerCase());
  if (input.ip) add("ip", normalizeIp(input.ip));
  return out;
}
