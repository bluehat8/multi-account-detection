# multi-account-detection

An agent skill and reference kit for **one account per person**: detect when several accounts belong to the same person and stop them from collecting free trials, free credits, referral bonuses or subsidized plans more than once, without blocking paid usage.

- **Agent-agnostic**: `SKILL.md` follows the open [Agent Skills](https://agentskills.io) format (Claude Code, Codex, GitHub Copilot, Cursor, Gemini CLI, OpenCode and others), plus drop-in ports for agents that only read rules files.
- **Stack-agnostic**: TypeScript with zero dependencies, plain Postgres, a storage port (`SignalStore`) you can implement for any database, and logic small enough to port to C#, Python, Go or Dart.
- **Usable without any agent**: it's also a plain library + migration + templates.

## Install

### Any agent, one command
```bash
npx skills add bluehat8/multi-account-detection
```
The [skills CLI](https://github.com/vercel-labs/skills) detects your installed agents and links the skill into each one.

### Manual (global, all agents on the machine)
```bash
git clone https://github.com/bluehat8/multi-account-detection ~/.agents/skills/multi-account-detection
```
Then link it where each agent looks for skills, e.g. `~/.claude/skills/`, `~/.codex/skills/` (symlink on macOS/Linux, `New-Item -ItemType Junction` on Windows).

### Per project (shared with the team)
Vendor the folder at `.agents/skills/multi-account-detection/` (copy or `git submodule add`), then:

| Agent | Add |
|---|---|
| Reads `SKILL.md` natively (Claude Code, Codex, Copilot, Gemini CLI, OpenCode…) | nothing else, or also link it into the agent's project skills folder (`.claude/skills/`, `.github/skills/`…) |
| Reads `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `copilot-instructions.md` | paste [`ports/AGENTS.snippet.md`](ports/AGENTS.snippet.md) |
| Cursor | link the folder into `.cursor/skills/`, or copy [`ports/cursor/multi-account-detection.mdc`](ports/cursor/multi-account-detection.mdc) to `.cursor/rules/` |

Pick one install method per agent: installing globally and per project at the same time loads the skill twice.

Then ask your agent something like *"add one-account-per-person detection to the trial"*.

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
claimBenefit() ◄── noisy-OR scoring, clusters, velocity, false-positive overrides
        │
   grant │ review │ deny   ──►  account_link_decisions (audit)
```

| Signal | Confidence | Source |
|---|---|---|
| OAuth id | .97 | GitHub `id`, Google `sub` |
| Card fingerprint | .95 | Stripe `card.fingerprint` |
| ID document | .95 | verified only |
| Email | .90 | verified; gmail dots / `+tags` folded |
| Phone | .85 | verified; normalized to `+<digits>` |
| BIN + last4 + expiry | .80 | gateways without fingerprints |
| Device id | .60 | first-party browser id |
| Billing name + postal | .45 | payment provider, name order ignored |
| Email stem | .30 | near-duplicate emails (`agustin.amaya` ~ `agustin.catarsis`) |
| IP | .15 | IPv6 reduced to /64 |

- **Noisy-OR**: P = 1 − Π(1 − pᵢ) per pair → ≥ 90 same person (deny the repeated benefit) · 60–89 review · < 60 ignore. Weak signals alone never reach same person.
- **Crowding**: weak signals fade as p/√(n−1) when n accounts share the value; strong ones don't. Values past the share cap (office Wi-Fi, CGNAT, common names) are skipped in SQL.
- **Clusters**: strong same-person links are followed transitively (A~B card, B~C email ⇒ C can't get A's trial).
- **Velocity**: signup bursts on one device / IP / card go to review.
- **Risk lists**: disposable email and Tor flag the account (review); VPN/datacenter IPs never link.
- **Operations**: banned accounts poison their cluster, referral rewards are held and re-checked before payout, a pre-signup bot gate, weekly cohort sweeps and calibration from support verdicts.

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
  deviceId: deviceIdFromHeaders(req.headers),
  ip: clientIp(req.headers, req.socket.remoteAddress, "cloudflare"),
}));

// only after the email is confirmed / the phone passed OTP (unverified values enable framing)
await store.addSignals(user.id, buildSignals(secret, {
  email: user.email,
  phone: user.phone, defaultCountryCode: "505",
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
SKILL.md                         agent instructions (Agent Skills format)
ports/                           AGENTS.md snippet and Cursor rule for agents without skills support
src/                             normalize, signals, detect (scoring + gate), store (memory + Postgres),
                                 lists (risk-list loader), risk (signup assessment), botgate (pre-signup),
                                 sweep (cohort clusters + calibration)
sql/001_multi_account.sql        migration: signals, grants, overrides, decisions, terms, risk lists, flags, purge
integrations/                    Stripe & other gateways, OAuth, IP, browser device id
test/                            node --test (Node ≥ 23.6), Postgres tests on PGlite
references/patterns.md           field-tested patterns (review UX, DB enforcement, CAPTCHA, webhooks…)
references/operations.md         jobs, graded responses, reward holds, ban/unban, metrics
templates/legal.{es,en}.md       Terms + Privacy clauses
templates/emails.{es,en}.md      user emails: notice, benefit denied, review resolved, closure
```

## Tests

```bash
npm install        # dev only: typescript + @types/node
npm test           # node --test, Node >= 23.6
npm run typecheck  # tsc --noEmit, strict
```

## Notes

- Not legal advice. Have the clauses reviewed for your jurisdiction, especially in regulated apps.
- Disclose the signals in your privacy policy and keep retention periods aligned with `purge_account_signals()`.

## Risk list sources

Downloaded at runtime by `refreshLists()` into your database; not redistributed here.

| List | Source | License |
|---|---|---|
| Disposable email domains | [disposable/disposable-email-domains](https://github.com/disposable/disposable-email-domains) (`domains_mx.txt`, not the strict lists) | MIT |
| Disposable email domains | [disposable-email-domains/disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) | CC0 |
| Tor exit nodes | [Tor Project bulk exit list](https://check.torproject.org/torbulkexitlist) | public |
| VPN and datacenter ranges | [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn) | MIT; built from IPLocate data (CC BY-SA 4.0, attribution required) |

## License

[MIT](LICENSE). The legal templates are starting points, not legal advice. Risk lists keep their own licenses (table above) and are downloaded by you, not shipped here.
