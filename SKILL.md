---
name: multi-account-detection
description: Add one-account-per-person enforcement to an app so a person can't farm free tiers, trials, promo/referral credits or subsidized plans with several accounts. Ships stack-agnostic TypeScript (normalizers, HMAC signals, scoring, benefit gate, Postgres + in-memory stores), a Postgres migration, Stripe/other-gateway/OAuth/IP/device-id adapters, tests, ES/EN Terms + Privacy clauses and user emails. Use when the user asks for "one account per user", multi-account or duplicate account detection, trial/free-tier/referral abuse prevention, linked accounts, "detectar cuentas múltiples", "cuentas duplicadas", "abuso de prueba gratis", "una cuenta por persona".
---

# Multi-account detection

Know when several accounts belong to one person, and stop that person from collecting **free or subsidized** value twice. Paid usage is never the problem; giveaways are. Never block login or paid usage automatically.

## When to Activate

- Adding or changing a free trial, free credits/quota, referral bonus, intro price or any subsidized plan.
- "One account per person", duplicate/linked accounts, multi-accounting, trial or promo abuse.
- Signup/checkout hardening against bulk account creation.
- Writing Terms/Privacy clauses or user emails about duplicate accounts.
- Not for: KYC/identity verification, payment fraud scoring (chargebacks, stolen cards), bot detection alone.

## Kit

Everything below lives next to this file. Copy what the project needs; adapt, don't vendor blindly.

| Path | What |
|---|---|
| `src/normalize.ts` | email (gmail dots, +tags), phone (E.164-ish), ID document, billing name, IP (IPv6 → /64) |
| `src/signals.ts` | `buildSignals(secret, input)` → HMAC-hashed signals; raw values never stored |
| `src/detect.ts` | noisy-OR confidences, crowding decay, share caps, velocity rules, `scoreLinks`, `linkedAccounts`, `samePersonCluster`, `checkBenefit`, `claimBenefit` |
| `src/store.ts` | `SignalStore` port, `MemoryStore`, `PgStore(query)` for any Postgres driver |
| `sql/001_multi_account.sql` | tables, `find_signal_matches()`, permanent grants, terms acceptance, retention purge |
| `src/lists.ts` | `refreshLists()`: disposable-email, Tor exit, VPN and datacenter lists → Postgres, validated, fail-safe |
| `src/risk.ts` | `assessSignup()`: account flags + which IP may link; `NEVER_DISPOSABLE` guard |
| `src/botgate.ts` | pre-signup gate: signed form token, minimum fill time, honeypot |
| `src/sweep.ts` | `sweep()` cohort clusters (union-find) + markdown report; `calibrate()` confidences from support verdicts |
| `references/operations.md` | scheduled jobs, graded responses, reward holds, ban/unban checklists, metrics |
| `integrations/payments.ts` | Stripe (PaymentMethod / Charge / PaymentIntent) and BIN+last4+expiry for gateways without fingerprints |
| `integrations/identity.ts` | OAuth stable id, client IP with explicit proxy trust, device-id header |
| `integrations/device-id.client.ts` | browser device id (localStorage + cookie) |
| `test/detect.test.ts` | `node --test "test/*.test.ts"` (Node ≥ 23.6) |
| `references/patterns.md` | field-tested patterns: review UX, families, DB enforcement, offer switch, CAPTCHA, rate limits, webhooks, evidence |
| `templates/legal.{es,en}.md` | Terms + Privacy clauses |
| `templates/emails.{es,en}.md` | notice, benefit denied, review resolved, closure |
| `ports/` | AGENTS.md snippet and Cursor rule, for agents that don't load skills |

## Workflow

### 1. Read the project first
- Stack: language, DB and migration style, auth (OAuth? email/password? OTP?), payment provider and its webhook handler, admin/backoffice, email sender.
- **What is given away**: trial, free credits/quota, referral bonus, intro price, plan subsidy. Those are the only enforcement points.
- What already exists: per-account trial guards, unique indexes, CAPTCHA, rate limiting, audit tables, terms checkbox. Extend them; don't duplicate.
- Non-TS backend (C#, Python, Go, Dart): port `normalize` + `detect` (≈150 lines) to the project's language, keep the SQL as is. Keep normalization identical in code and SQL.

### 2. Storage
- Add `sql/001_multi_account.sql` as a migration in the project's format. Change `user_id text` to the real id type and add FKs.
- Lock the tables to the backend (RLS with no client policies on Supabase/InsForge; no grants to app roles that clients use).
- Secret: `SIGNALS_SECRET` (≥ 32 chars) in the project's secret store. Rotating it breaks links with old rows — rehash or accept.

### 3. Capture signals (server side, after the action succeeds)
| Moment | Signals |
|---|---|
| Signup | device id, IP, OAuth id (+ provider-verified email) |
| Email confirmed / phone OTP passed / ID verified | that email / phone / document — **never before** |
| Login | device id, IP (cheap upsert; updates `last_seen_at`) |
| Payment webhook (signature verified) | card fingerprint / BIN+last4+expiry, billing name + postal |
| Admin edits identity fields | re-capture the edited fields |

`await store.addSignals(userId, buildSignals(secret, input))`. Capture failures must not break signup or payment: log and continue.

At signup/login, classify first with the risk lists, store the flags, and link with `linkIp` instead of the raw IP:
```ts
const { flags, linkIp } = await assessSignup(store, { email, ip });   // PgStore/MemoryStore implement RiskLists
await store.addFlags(userId, flags);                                   // disposable_email, tor_ip, vpn_ip, datacenter_ip
await store.addSignals(userId, buildSignals(secret, { ip: linkIp, deviceId }));  // Tor/VPN/datacenter IPs never link
```
Schedule `refreshLists(query)` (`src/lists.ts`) daily, hourly if Tor matters. It validates every line and skips a source that looks truncated, garbled or oversized, keeping its previous rows. Use the non-"strict" disposable lists: the strict ones include outlook.com/proton.me on purpose; `NEVER_DISPOSABLE` is a second guard.

Why verified only: a typed, unverified phone (80) + ID number (100) lets an attacker register with a victim's identifiers, claim the trial first, and get the real person denied later. Unverified values may feed review queues, never `same_person`.

**Multi-tenant apps** (each tenant's end users are detected separately): derive the secret per tenant (`HMAC(SIGNALS_SECRET, tenantId)`) so values never match across tenants, and make user ids globally unique (`tenantId:userId`). Otherwise tenants link and reveal each other's users.

### 4. Enforce at the benefit
Right before granting a trial/credit/bonus:
```ts
const r = await claimBenefit(store, userId, "trial");
if (r.decision === "deny")   -> no trial, show "already used by a linked account" + support contact
if (r.decision === "review") -> hold the benefit, put it in the support queue
if (r.decision === "grant")  -> grant as usual (claimBenefit already recorded it)
```
- Keep any existing per-account guard (e.g. a unique index on one trial per owner); this adds the per-person layer.
- Map decisions to reason codes (`LINKED_ACCOUNT_USED_TRIAL`) and to user copy in one place.
- Concurrent claims are already safe (record-then-recheck); no transaction needed.
- Prefer a graded response over all-or-nothing: `review` → short or card-required trial, small credit now (ladder in `references/operations.md`).
- Referral / cash-like rewards: `claimBenefit(store, userId, "referral_reward", { holdSeconds: 30 * 86400 })`, pay out only what `releaseDueBenefits` releases (it re-checks; new ties or a banned link revoke).

### 5. Support tooling
- Linked-accounts view in the existing admin: `linkedAccounts(store, userId)` with score, verdict, and **which kinds matched** (never the hashes).
- Actions: mark false positive / confirm (`account_link_overrides`), ban (`addFlags(id, ["banned"])` → accounts tied to it are denied benefits), start consolidation.
- Weekly `sweep(query, since)` → `sweepToMarkdown` for the queue; monthly `calibrate(...)` from support verdicts. Jobs, ban/unban checklists and metrics: `references/operations.md`.
- Consolidation flow (from `templates/emails.*`): notice with deadline (default 14 days) → other plans stop renewing → close the rest → refund or credit unused renewals. Immediate action only for fraud, bots, resale, chargebacks.
- Closing for abuse: soft-delete the account and keep its signals for the period stated in the privacy policy (default 12 months) so it can't just re-register; normal deletions cascade.

### 6. Stop bulk creation (if missing)
CAPTCHA verified server-side on signup, signup/login rate limit per IP, email confirmation before any benefit. Details in `references/patterns.md`.
Plus `src/botgate.ts`: `issueFormToken` when rendering the form, `checkSignupForm` on submit (signed token, ≥ 3 s fill time, honeypot); on failure answer like a success and create nothing.

### 7. Legal and evidence
- Merge `templates/legal.{es,en}.md` into the project's Terms and Privacy pages (fill `[BRACKETS]`, keep periods equal to the SQL purge).
- Record acceptance server-side (`terms_acceptances` with version); a checkbox alone is not evidence.
- Schedule `purge_account_signals()` daily.
- Regulated apps (lending, health, fintech): flag that local data-protection law and a lawyer must review device/IP collection and the clauses.

### 8. Tests
Port or run `test/detect.test.ts`. Add one integration test for the real enforcement point: two accounts with the same card → second one doesn't get the trial; a false-positive override restores it.

## Defaults (tune per product)
- **Scoring = noisy-OR**: each shared value is a probability that the pair is one person; P = 1 − Π(1 − pᵢ), shown as 0–100. Confidence: oauth .97, card .95, document .95, email .90, phone .85, card_partial .80, device .60, billing .45, email_stem .30, ip .15.
- **Crowding**: weak kinds (device, billing, email_stem, ip) fade as p/√(n−1) when n accounts share the value; strong kinds don't (one card on 6 accounts is more suspicious, not less).
- **Verdict**: ≥ 90 same person, 60–89 review, < 60 ignore. Weak signals alone can reach review, never same person. A shared phone alone is review (families share phones).
- **Clusters**: same-person links backed by a strong kind are followed transitively (A~B card, B~C email ⇒ A~C), max 25 accounts. A benefit held anywhere in the cluster denies it.
- **Near-duplicate emails**: `email_stem` (first alphabetic token ≥ 4 letters of the local part) links agustin.amaya / agustin.catarsis without un-hashing anything.
- **Velocity**: > 3 accounts first seen on one device in 24h, > 10 on one IP in 1h, > 3 on one card in 7 days → review, even with no holder. `velocity: []` disables.
- **Share caps** (cost + noise): ip 20, device 10, billing 5, email_stem 50.
- **Risk flags**: `disposable_email` and `tor_ip` send a claim to review; `vpn_ip` and `datacenter_ip` only stop the IP from linking (iCloud Private Relay and corporate VPNs live there). Flags never link accounts.
- Where families legitimately share a phone/ID/card (schools, clinics, household plans), lower that confidence or keep it at review.

## Anti-Patterns

```ts
// FAIL: left-most X-Forwarded-For is client-controlled; anyone can plant another user's IP
const ip = req.headers["x-forwarded-for"].split(",")[0];
// PASS: explicit proxy trust, proxy-appended entry
const ip = clientIp(req.headers, req.socket.remoteAddress, "x-forwarded-for");

// FAIL: raw identity values in the table / logs (a breach leaks every card and phone)
await db.insert({ user_id, kind: "phone", value: "+50588881234" });
// PASS: normalized + HMAC, raw values never leave signals.ts
await store.addSignals(userId, buildSignals(secret, { phone, defaultCountryCode: "505" }));

// FAIL: blocking the account
if (links.length) throw new Error("banned");
// PASS: gate only the free benefit
const { decision } = await claimBenefit(store, userId, "trial");
```

- Keying links or rate limits on attacker-chosen values alone (email, username).
- Auto-banning, blocking paid usage, or "without notice" for honest duplicates.
- Acting on IP alone; treating shared family phones/cards as fraud without review.
- Adding a fraud SaaS or new dependency unless asked; upgrade the device signal to the payment gateway's fingerprint SDK only when it is already available.

## Verification checklist

- [ ] Migration applied; tables unreachable from client roles (RLS / grants).
- [ ] `SIGNALS_SECRET` ≥ 32 chars in the secret store, not in code or logs.
- [ ] Signals captured at signup, login and in the signature-verified payment webhook; capture errors don't break those flows.
- [ ] Every free/subsidized grant goes through `claimBenefit`; existing per-account guards kept.
- [ ] Support can see linked accounts (kinds, not hashes) and mark false positives.
- [ ] Terms + Privacy updated, acceptance recorded with version, retention = `purge_account_signals()` schedule.
- [ ] Test: two accounts, same card → second doesn't get the benefit; override restores it.
- [ ] `refreshLists` scheduled; its report is logged/alerted when a source keeps being skipped.
- [ ] Code ported/copied type-checks (`npm run typecheck` here) and tests pass (`npm test`).

## Related Skills

- `security-audit`: review the signup/checkout surface after wiring this in.
- Backend skills for the project's stack (e.g. `insforge`, `insforge-cli`): migrations, RLS and functions.
