# multi-account-detection

A [Claude Code](https://claude.com/claude-code) skill and reference code for **one account per person**: detect when several accounts belong to the same person and stop them from collecting free trials, free credits, referral bonuses or subsidized plans more than once, without blocking paid usage.

Stack-agnostic: TypeScript with zero dependencies, plain Postgres, adapters you can port to any backend.

## Install

```bash
git clone https://github.com/bluehat8/multi-account-detection ~/.claude/skills/multi-account-detection
```

Then, in any project, ask Claude something like *"add one-account-per-person detection to the trial"* or run `/multi-account-detection`.

## How it works

```
signup / login / payment webhook
        │  raw email, phone, card fingerprint, OAuth id, device id, IP
        ▼
buildSignals()  ── normalize + HMAC ──►  account_signals (hashes only)
                                              │
benefit (trial, credits, referral)            ▼
        │                         find_signal_matches(user)
        ▼                                     │
claimBenefit() ◄── scoreLinks(): weights, share caps, false-positive overrides
        │
   grant │ review │ deny   ──►  account_link_decisions (audit)
```

| Signal | Weight | Source |
|---|---|---|
| Card fingerprint | 100 | Stripe `card.fingerprint` |
| OAuth id | 100 | GitHub `id`, Google `sub` |
| ID document | 100 | if the app collects it |
| Phone | 80 | normalized to `+<digits>` |
| BIN + last4 + expiry | 70 | gateways without fingerprints |
| Device id | 50 | first-party browser id |
| Email | 50 | gmail dots / `+tags` folded |
| Billing name + postal | 40 | payment provider |
| IP | 10 | IPv6 reduced to /64 |

Score ≥ 100 → same person (deny the repeated benefit) · 50–99 → review · < 50 → ignore. Values shared by too many accounts (office Wi-Fi, CGNAT) are ignored.

## Example

```ts
import { buildSignals } from "./src/signals.ts";
import { claimBenefit } from "./src/detect.ts";
import { PgStore } from "./src/store.ts";
import { stripeSignals } from "./integrations/payments.ts";
import { clientIp, deviceIdFromHeaders } from "./integrations/identity.ts";

const store = new PgStore((text, params) => pool.query(text, params)); // node-postgres
const secret = process.env.SIGNALS_SECRET!;

// signup
await store.addSignals(user.id, buildSignals(secret, {
  email: user.email,
  phone: user.phone, defaultCountryCode: "505",
  deviceId: deviceIdFromHeaders(req.headers),
  ip: clientIp(req.headers, req.socket.remoteAddress, "cloudflare"),
}));

// Stripe webhook (after stripe.webhooks.constructEvent)
await store.addSignals(userIdFromCustomer, buildSignals(secret, stripeSignals(event.data.object)));

// before granting the trial
const { decision } = await claimBenefit(store, user.id, "trial");
if (decision === "deny") return startWithoutTrial("LINKED_ACCOUNT_USED_TRIAL");
if (decision === "review") return holdTrialForReview();
```

## Repository layout

```
SKILL.md                         instructions Claude follows
src/                             normalize, signals, detect (scoring + gate), store (memory + Postgres)
sql/001_multi_account.sql        migration: signals, grants, overrides, decisions, terms, purge
integrations/                    Stripe & other gateways, OAuth, IP, browser device id
test/detect.test.ts              node --test (Node ≥ 23.6)
references/patterns.md           field-tested patterns (review UX, DB enforcement, CAPTCHA, webhooks…)
templates/legal.{es,en}.md       Terms + Privacy clauses
templates/emails.{es,en}.md      user emails: notice, benefit denied, review resolved, closure
```

## Tests

```bash
npm test
```

## Notes

- Not legal advice. Have the clauses reviewed for your jurisdiction, especially in regulated apps.
- Disclose the signals in your privacy policy and keep retention periods aligned with `purge_account_signals()`.
