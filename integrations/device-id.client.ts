// Browser: one random id per browser, kept in localStorage + a first-party cookie.
// Send it as the "x-device-id" header (or a field) on signup, login and checkout.
// It is a medium signal only: users can clear it. Disclose it in the privacy policy / cookie notice.
// React Native / Flutter: same idea with secure storage instead of localStorage.

const KEY = "did";
const MAX_AGE_DAYS = 400; // browsers cap cookie lifetime at ~400 days

export function getDeviceId(): string {
  let id: string | null = null;
  try {
    id = localStorage.getItem(KEY);
  } catch {
    /* storage blocked: fall back to cookie */
  }
  id ??= document.cookie.match(/(?:^|;\s*)did=([0-9a-f-]{36})/i)?.[1] ?? null;
  id ??= crypto.randomUUID();
  try {
    localStorage.setItem(KEY, id);
  } catch {
    /* ignore */
  }
  document.cookie = `${KEY}=${id}; Max-Age=${MAX_AGE_DAYS * 86400}; Path=/; SameSite=Lax; Secure`;
  return id;
}

// Usage:
// await fetch("/api/signup", { method: "POST", headers: { "x-device-id": getDeviceId(), ... }, body });
