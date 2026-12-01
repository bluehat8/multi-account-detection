// Pre-signup bot gate: a signed form token (issued when the form renders), a minimum fill time and a
// honeypot field. Runs before any account exists, so scripted bulk signups never reach detection.
// Complements a CAPTCHA (e.g. Turnstile) and IP rate limits; it doesn't replace them.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export interface FormCheck {
  ok: boolean;
  reason?: "honeypot" | "bad_token" | "too_fast" | "expired";
}

const sign = (secret: string, payload: string) => createHmac("sha256", secret).update(`form:${payload}`).digest("base64url");

/** Put the result in a hidden input when rendering the signup form. */
export function issueFormToken(secret: string, now = Date.now()): string {
  if (!secret || secret.length < 32) throw new Error("form secret must be at least 32 characters");
  const payload = `${now}.${randomBytes(12).toString("base64url")}`;
  return `${payload}.${sign(secret, payload)}`;
}

/**
 * Check a submitted signup form. honeypot = value of a field hidden from humans (CSS off-screen,
 * aria-hidden, tabindex=-1, autocomplete=off); bots fill it, people don't.
 * shortcut: tokens are not single-use (no storage); a bot can replay one within maxAgeMs.
 * Keep the CAPTCHA and rate limits; store used nonces if replay becomes a problem.
 */
export function checkSignupForm(
  secret: string,
  form: { token?: string | null; honeypot?: string | null },
  { minFillMs = 3_000, maxAgeMs = 2 * 3_600_000, now = Date.now() } = {},
): FormCheck {
  if (form.honeypot) return { ok: false, reason: "honeypot" };
  const parts = (form.token ?? "").split(".");
  if (parts.length !== 3) return { ok: false, reason: "bad_token" };
  const [issued, nonce, mac] = parts;
  const expected = Buffer.from(sign(secret, `${issued}.${nonce}`));
  const given = Buffer.from(mac);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return { ok: false, reason: "bad_token" };
  const age = now - Number(issued);
  if (!Number.isFinite(age) || age < 0 || age > maxAgeMs) return { ok: false, reason: "expired" };
  if (age < minFillMs) return { ok: false, reason: "too_fast" };
  return { ok: true };
}

// On failure, answer like a success ("check your email") and create nothing: telling a bot why it
// failed teaches it. Log the reason. Accessibility: the honeypot must be invisible to screen readers too,
// and minFillMs must stay low (password managers and autofill are fast).
